// SPDX-License-Identifier: Apache-2.0

//! Real PostgreSQL tests for record hierarchies (tree invariants).
//!
//! Uses a non-place organisational-unit fixture (`org-unit`: ministry ->
//! department -> unit) plus referencing `budget-item` (countable by
//! `org-admin`) and `audit-note` (not readable/countable by `org-admin`).

#![cfg(all(feature = "postgres-test", feature = "tooling", unix))]

#[path = "support/postgres_harness.rs"]
#[allow(dead_code)]
mod postgres_harness;

#[path = "support/client_http.rs"]
#[allow(dead_code)]
mod client_http;

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use axum::body::{to_bytes, Body};
use axum::http::{Method, Request, StatusCode};
use postgres_harness::TestDatabase;
use registry_breg::access::explain_access;
use registry_breg::api::VerifiedRequestClaims;
use registry_breg::compiler::{compile_project, module_digest, CompileProfile};
use registry_breg::contract::{parse_module_yaml, parse_project_json, parse_project_yaml};
use registry_breg::hierarchy::{closure_table_name, MAX_CLOSURE_REWRITE_ROWS, MAX_HIERARCHY_DEPTH};
use registry_breg::history_erasure::{
    erase_record_history, preview_record_history, HistoryErasureError, HistoryErasureRequest,
    HistoryErasureTimeouts, RecordHistoryErasureTarget,
};
use registry_breg::migration::{
    apply_verified_package, plan_verified_package, ActivationDeployment, ApplyPrecondition,
    ApplyRoles, ApplyTimeouts, ApplyVerifiedPackageRequest, MigrationError,
};
use registry_breg::package::{
    load_package, prepare_package, PackageBuildRequest, PackageLoadContext,
    PackageMigrationPlanInput, PackageModuleSource, PackageSourceFile, VerifiedPackage,
};
use registry_breg::postgres::{
    managed_schema_fingerprint, ExpectedManagedCatalog, ExpectedRegistryIdentity,
};
use registry_breg::CompiledRegistry;
use registry_platform_audit::AuditProfile;
use serde_json::{json, Value};
use tokio::sync::Barrier;
use tower::Service;
use uuid::Uuid;

const ENVIRONMENT: &str = "local";
const INSTANCE: &str = "hier-instance";
const DATABASE: &str = "hier-database";
const SOURCE_REVISION: &str = "hier-source";
const APPLY_STATEMENT_TIMEOUT: Duration = Duration::from_secs(30);
const ACCESS_REASON_HEADER: &str = "registry-access-reason";
const ACCESS_REASON_B64: &str = "cmV2aWV3";

const FIXTURE_JOURNEYS: &[u8] = br#"apiVersion: id.registrystack.org/formats/breg/journeys/v1
kind: BRegJourneys
journeys:
  - id: org-unit-list
    steps:
      - id: list-org-units
        recordType: org-unit
        accessProfile: org-admin
        claims: {sub: org-admin-user}
        request: {type: list}
        expect: {outcome: success, status: 200, count: 0}
"#;

fn module_json(with_hierarchy: bool) -> Value {
    let mut org_unit = json!({
        "primaryDataset": "org-dataset",
        "route": "org-units",
        "mutationMode": "mutable",
        "tombstone": true,
        "classification": "internal",
        "accessLog": {"subjectField": "name"},
        "batch": {"maximumItems": 5, "maximumBytes": 65536},
        "fields": [
            {
                "id": "name",
                "type": "string",
                "maximumLength": 64,
                "required": true,
                "classification": "internal"
            },
            {
                "id": "parent-unit",
                "type": "reference",
                "target": "org-unit",
                "required": false,
                "classification": "internal"
            }
        ]
    });
    if with_hierarchy {
        org_unit["hierarchy"] = json!({"parent": "parent-unit"});
    }
    json!({
        "apiVersion": "id.registrystack.org/formats/breg/module/v1",
        "kind": "BRegModule",
        "id": "org",
        "version": "1",
        "recordTypes": {
            "org-unit": org_unit,
            "budget-item": {
                "primaryDataset": "org-dataset",
                "route": "budget-items",
                "mutationMode": "mutable",
                "classification": "internal",
                "fields": [
                    {
                        "id": "label",
                        "type": "string",
                        "maximumLength": 64,
                        "required": true,
                        "classification": "internal"
                    },
                    {
                        "id": "unit",
                        "type": "reference",
                        "target": "org-unit",
                        "required": true,
                        "classification": "internal"
                    }
                ]
            },
            "audit-note": {
                "primaryDataset": "org-dataset",
                "route": "audit-notes",
                "mutationMode": "mutable",
                "classification": "internal",
                "fields": [
                    {
                        "id": "note",
                        "type": "string",
                        "maximumLength": 64,
                        "required": true,
                        "classification": "internal"
                    },
                    {
                        "id": "unit",
                        "type": "reference",
                        "target": "org-unit",
                        "required": true,
                        "classification": "internal"
                    }
                ]
            },
            "case-file": {
                "primaryDataset": "org-dataset",
                "route": "case-files",
                "mutationMode": "mutable",
                "classification": "internal",
                "fields": [
                    {
                        "id": "status",
                        "type": "string",
                        "maximumLength": 64,
                        "required": true,
                        "classification": "internal"
                    },
                    {
                        "id": "unit",
                        "type": "reference",
                        "target": "org-unit",
                        "required": true,
                        "classification": "internal"
                    }
                ],
                "disclosureConditions": {
                    "sealed": {
                        "when": {"field": "status", "equals": "sealed"},
                        "withhold": "record",
                        "exemptProfiles": ["org-reader"]
                    }
                }
            }
        },
        "actions": {
            "move-two-units": {
                "execution": {"mode": "immediate"},
                "inputs": [
                    {"id": "first", "apiName": "first", "type": "reference", "target": "org-unit", "required": true, "classification": "internal"},
                    {"id": "second", "apiName": "second", "type": "reference", "target": "org-unit", "required": true, "classification": "internal"},
                    {"id": "parent-unit", "apiName": "parentUnit", "type": "reference", "target": "org-unit", "required": true, "classification": "internal"}
                ],
                "plan": {
                    "type": "fixed",
                    "effects": [
                        {
                            "id": "set-first",
                            "target": {"fromInput": "first"},
                            "operation": "patch",
                            "set": {"parent-unit": {"fromInput": "parent-unit"}}
                        },
                        {
                            "id": "set-second",
                            "target": {"fromInput": "second"},
                            "operation": "patch",
                            "set": {"parent-unit": {"fromInput": "parent-unit"}}
                        }
                    ]
                }
            },
            "move-org-unit": {
                "execution": {"mode": "immediate"},
                "inputs": [
                    {
                        "id": "target",
                        "apiName": "target",
                        "type": "reference",
                        "target": "org-unit",
                        "required": true,
                        "classification": "internal"
                    },
                    {
                        "id": "parent-unit",
                        "apiName": "parentUnit",
                        "type": "reference",
                        "target": "org-unit",
                        "required": false,
                        "classification": "internal"
                    }
                ],
                "plan": {
                    "type": "fixed",
                    "effects": [{
                        "id": "set-parent",
                        "target": {"fromInput": "target"},
                        "operation": "patch",
                        "set": {"parent-unit": {"fromInput": "parent-unit"}}
                    }]
                }
            }
        }
    })
}

fn project_json(digest: &str) -> Value {
    json!({
        "apiVersion": "id.registrystack.org/formats/breg/project/v1",
        "kind": "BRegProject",
        "project": {
            "id": "org-registry",
            "version": "1",
            "defaultLanguage": "en",
            "canonicalBaseIri": "https://org.example.test"
        },
        "package": {"sourceRevision": SOURCE_REVISION},
        "manifestProjection": {
            "accessProfile": "org-admin",
            "classificationCeiling": "internal",
            "catalog": {
                "baseUrl": "https://org.example.test",
                "title": "Org Registry",
                "publisher": {"id": "org-authority", "name": "Org Publisher"}
            },
            "authorities": [{"id": "org-authority", "name": "Org Publisher"}],
            "publicServices": [{
                "id": "org-service",
                "title": "Org Registry",
                "competentAuthority": "org-authority"
            }],
            "datasets": [{
                "id": "org-dataset",
                "title": "Org Dataset",
                "owner": "Org Publisher",
                "status": "active"
            }],
            "dataServices": [{
                "id": "org-data-service",
                "title": "Org Registry",
                "endpointUrl": "https://org.example.test",
                "servesDatasets": ["org-dataset"]
            }]
        },
        "datasets": {"org-dataset": {}},
        "modules": {"org": {"version": "1", "digest": digest}},
        "accessProfiles": {
            "org-admin": {
                "default": true,
                "requiredScopes": ["org:write"],
                "principalClaim": "sub",
                "requireAccessReason": true,
                "permissions": {
                    "records": [
                        {
                            "recordType": "org-unit",
                            "operations": ["get", "list", "create", "patch", "tombstone", "batch"],
                            "rowBoundaries": "unrestricted",
                            "readableFields": ["name", "parent-unit"],
                            "writableFields": ["name", "parent-unit"],
                            "allowCount": true
                        },
                        {
                            "recordType": "budget-item",
                            "operations": ["get", "list", "create"],
                            "rowBoundaries": "unrestricted",
                            "readableFields": ["label", "unit"],
                            "writableFields": ["label", "unit"],
                            "allowCount": true
                        },
                        {
                            "recordType": "audit-note",
                            "operations": ["get", "list"],
                            "rowBoundaries": [{"field": "note", "claim": "sub", "operator": "equals"}],
                            "readableFields": ["note", "unit"],
                            "allowCount": true
                        },
                        {
                            "recordType": "case-file",
                            "operations": ["get", "list"],
                            "rowBoundaries": "unrestricted",
                            "readableFields": ["status", "unit"],
                            "allowCount": true
                        }
                    ],
                    "actions": [
                        {
                            "action": "move-two-units",
                            "operations": ["invoke"],
                            "targets": [
                                {"recordType": "org-unit", "rowBoundaries": "unrestricted"}
                            ],
                            "results": ["set-first"]
                        },
                        {
                            "action": "move-org-unit",
                            "operations": ["invoke"],
                            "targets": [
                                {
                                    "recordType": "org-unit",
                                    "rowBoundaries": "unrestricted"
                                }
                            ],
                            "results": ["set-parent"]
                        }
                    ]
                }
            },
            "org-reader": {
                "requiredScopes": ["org:read"],
                "principalClaim": "sub",
                "permissions": {
                    "records": [
                        {
                            "recordType": "org-unit",
                            "operations": ["get", "list"],
                            "rowBoundaries": "unrestricted",
                            "readableFields": ["name", "parent-unit"]
                        }
                    ]
                }
            }
        }
    })
}

fn compile_org_registry(with_hierarchy: bool) -> CompiledRegistry {
    compile_org(&module_json(with_hierarchy), &|_| {})
}

fn compile_org(module: &Value, edit_project: &dyn Fn(&mut Value)) -> CompiledRegistry {
    let mb = serde_json::to_vec(module).expect("module JSON");
    let module = parse_module_yaml(&mb).expect("module parses");
    let mut project = project_json(&module_digest(&module));
    edit_project(&mut project);
    let pb = serde_json::to_vec(&project).expect("project JSON");
    let project = parse_project_yaml(&pb).expect("project parses");
    compile_project(&project, &[module], CompileProfile::Production).expect("org registry compiles")
}

fn admin_claims() -> VerifiedRequestClaims {
    VerifiedRequestClaims::authenticated_with_actor_kind(
        "sub",
        "org-admin-user",
        BTreeSet::from(["org:write".to_owned()]),
        None,
        Default::default(),
        registry_platform_oidc::ActorKind::Human,
    )
    .expect("claims")
}

async fn measure_fingerprint(registry: &CompiledRegistry) -> String {
    let temp = TestDatabase::create(1).await;
    let (client, task) = temp.connect_migration().await;
    temp.provision_policy_roles(registry).await;
    registry_breg::postgres::install_compiled_schema(&client, registry, &temp.runtime_role)
        .await
        .expect("schema installs");
    let catalog = ExpectedManagedCatalog::compiled(registry);
    let fp = managed_schema_fingerprint(&client, &temp.runtime_role, &catalog)
        .await
        .expect("fingerprint measures");
    drop(client);
    task.abort();
    temp.cleanup().await;
    fp
}

fn build_package(
    with_hierarchy: bool,
    prior: Option<(&CompiledRegistry, &str)>,
    fingerprint: &str,
) -> (VerifiedPackage, tempfile::TempDir) {
    build_org_package(&module_json(with_hierarchy), &|_| {}, prior, fingerprint)
}

fn build_org_package(
    module: &Value,
    edit_project: &dyn Fn(&mut Value),
    prior: Option<(&CompiledRegistry, &str)>,
    fingerprint: &str,
) -> (VerifiedPackage, tempfile::TempDir) {
    let mb = serde_json::to_vec(module).expect("module JSON");
    let module = parse_module_yaml(&mb).expect("module parses");
    let mut project = project_json(&module_digest(&module));
    edit_project(&mut project);
    let pb = serde_json::to_vec(&project).expect("project JSON");
    let (from_digest, plan_input) = match prior {
        None => (None, PackageMigrationPlanInput::InitialCompiledDdl),
        Some((prior_reg, prior_digest)) => (
            Some(prior_digest.to_owned()),
            PackageMigrationPlanInput::Successor {
                prior_registry: Box::new(prior_reg.clone()),
            },
        ),
    };
    let prepared = prepare_package(PackageBuildRequest {
        from_package_digest: from_digest,
        compiler_source_revision: SOURCE_REVISION.to_owned(),
        schema_fingerprint: fingerprint.to_owned(),
        project: PackageSourceFile {
            path: "source/registry.yaml".to_owned(),
            bytes: pb,
        },
        modules: vec![PackageModuleSource {
            id: "org".to_owned(),
            path: "source/modules/org/module.yaml".to_owned(),
            bytes: mb,
            assets: Vec::new(),
        }],
        fixture_journeys: PackageSourceFile {
            path: "tests/journeys.yaml".to_owned(),
            bytes: FIXTURE_JOURNEYS.to_vec(),
        },
        migration_plan: plan_input,
    })
    .expect("package prepares");
    let temp = tempfile::Builder::new()
        .prefix("breg-hier-pkg-")
        .tempdir_in(
            std::env::temp_dir()
                .canonicalize()
                .expect("canonical temp dir"),
        )
        .expect("tempdir creates");
    let dir = temp.path().join("pkg");
    prepared.publish_to_directory(&dir).expect("publishes");
    let loaded = load_package(
        &dir,
        &PackageLoadContext {
            posture: registry_platform_config::Posture::Development,
        },
    )
    .expect("loads");
    (loaded, temp)
}

async fn apply_pkg(
    database: &TestDatabase,
    package: &VerifiedPackage,
    precondition: ApplyPrecondition<'_>,
) -> Result<ExpectedRegistryIdentity, MigrationError> {
    let audit = database.activation_audit();
    database.provision_policy_roles(package.registry()).await;
    apply_verified_package(ApplyVerifiedPackageRequest::new(
        &database.migration_config,
        package,
        ActivationDeployment::new(ENVIRONMENT, INSTANCE, DATABASE),
        precondition,
        ApplyRoles::new(&database.migration_role, &database.runtime_role),
        ApplyTimeouts::new(Duration::from_secs(10), APPLY_STATEMENT_TIMEOUT).expect("timeouts"),
        audit,
    ))
    .await
}

async fn plan_pkg(
    database: &TestDatabase,
    package: &VerifiedPackage,
    precondition: ApplyPrecondition<'_>,
) -> Result<registry_breg::migration::ActivationPlan, MigrationError> {
    plan_verified_package(ApplyVerifiedPackageRequest::plan(
        &database.migration_config,
        package,
        ActivationDeployment::new(ENVIRONMENT, INSTANCE, DATABASE),
        precondition,
        ApplyRoles::new(&database.migration_role, &database.runtime_role),
        ApplyTimeouts::new(Duration::from_secs(10), APPLY_STATEMENT_TIMEOUT).expect("timeouts"),
    ))
    .await
}

struct Reply {
    status: StatusCode,
    etag: Option<String>,
    body: Value,
}

async fn send(
    router: &mut axum::Router,
    method: Method,
    path: &str,
    if_match: Option<&str>,
    body: Option<Value>,
) -> Reply {
    let content_type = if method == Method::PATCH {
        "application/json-patch+json"
    } else {
        "application/json"
    };
    let mut req = Request::builder()
        .method(method)
        .uri(format!("{path}?accessProfile=org-admin"))
        .header("idempotency-key", Uuid::new_v4().to_string())
        .header(ACCESS_REASON_HEADER, ACCESS_REASON_B64);
    if body.is_some() {
        req = req.header("content-type", content_type);
    }
    if let Some(etag) = if_match {
        req = req.header("if-match", etag);
    }
    let mut req = req
        .body(Body::from(body.map(|v| v.to_string()).unwrap_or_default()))
        .expect("request");
    req.extensions_mut().insert(admin_claims());
    let resp = router.call(req).await.expect("router call");
    let status = resp.status();
    let etag = resp
        .headers()
        .get("etag")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let bytes = to_bytes(resp.into_body(), usize::MAX).await.expect("body");
    let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    Reply { status, etag, body }
}

async fn create_unit(
    router: &mut axum::Router,
    name: &str,
    parent: Option<&str>,
) -> (String, String) {
    let mut data = json!({"name": name});
    if let Some(parent_id) = parent {
        data["parentUnit"] = json!(parent_id);
    }
    let reply = send(
        router,
        Method::POST,
        "/v1/records/org-units",
        None,
        Some(json!({"data": data})),
    )
    .await;
    assert_eq!(
        reply.status,
        StatusCode::CREATED,
        "create {name} failed: {}",
        reply.body
    );
    let id = reply.body["data"]["recordId"]
        .as_str()
        .unwrap_or_else(|| panic!("missing recordId in {}", reply.body))
        .to_owned();
    let etag = reply.etag.expect("etag");
    (id, etag)
}

async fn patch_parent(
    router: &mut axum::Router,
    id: &str,
    etag: &str,
    parent: Option<&str>,
) -> Reply {
    let value = parent.map_or(Value::Null, |p| json!(p));
    let body = json!([{
        "op": "replace",
        "path": "/data/parentUnit",
        "value": value
    }]);
    send(
        router,
        Method::PATCH,
        &format!("/v1/records/org-units/{id}"),
        Some(etag),
        Some(body),
    )
    .await
}

async fn start_fixture(pool_size: usize) -> (client_http::ClientFixture, axum::Router) {
    let registry = compile_org_registry(true);
    let fixture =
        client_http::ClientFixture::start_with_pool(registry, admin_claims(), pool_size, |m| m)
            .await;
    let router = registry_breg::api::router(fixture.service());
    (fixture, router)
}

#[test]
fn compiler_rejects_invalid_hierarchy_declarations_and_missing_reason() {
    let compile = |mutate: &dyn Fn(&mut Value)| {
        let mut src = json!({
            "apiVersion": "id.registrystack.org/formats/breg/project/v1",
            "kind": "BRegProject",
            "project": {
                "id": "diag-test",
                "version": "1",
                "defaultLanguage": "en",
                "canonicalBaseIri": "https://diag.example.test"
            },
            "datasets": {"d": {}},
            "recordTypes": {
                "org-unit": {
                    "primaryDataset": "d",
                    "route": "org-units",
                    "mutationMode": "mutable",
                    "classification": "internal",
                    "hierarchy": {"parent": "parent-unit"},
                    "accessLog": {"subjectField": "name"},
                    "fields": [
                        {"id": "name", "type": "string", "maximumLength": 32, "classification": "internal"},
                        {"id": "parent-unit", "type": "reference", "target": "org-unit", "required": false, "classification": "internal"},
                        {"id": "is-active", "type": "boolean", "required": true, "classification": "internal"}
                    ]
                }
            },
            "accessProfiles": {
                "admin": {
                    "requiredScopes": ["org:write"],
                    "principalClaim": "sub",
                    "requireAccessReason": true,
                    "permissions": {
                        "records": [{
                            "recordType": "org-unit",
                            "operations": ["get", "create", "patch"],
                            "rowBoundaries": "unrestricted",
                            "readableFields": ["name", "parent-unit"],
                            "writableFields": ["name", "parent-unit"]
                        }]
                    }
                }
            }
        });
        mutate(&mut src);
        let project = parse_project_json(&serde_json::to_vec(&src).unwrap()).expect("parses");
        compile_project(&project, &[], CompileProfile::Authoring)
    };
    let base = |mutate: &dyn Fn(&mut Value)| {
        compile(mutate)
            .expect_err("must fail")
            .diagnostics()
            .iter()
            .map(|d| d.code.clone())
            .collect::<Vec<_>>()
    };

    let codes = base(&|src| {
        src["recordTypes"]["org-unit"]["membership"] = json!({
            "key": "parent-unit",
            "principal": "name",
            "active": "is-active",
            "profiles": ["admin"]
        });
    });
    assert!(
        codes
            .iter()
            .any(|c| c == "breg.hierarchy.membership-source"),
        "expected membership-source, got {codes:?}"
    );

    let codes = base(&|src| {
        src["recordTypes"]["org-unit"]["fields"][1]["required"] = json!(true);
    });
    assert!(
        codes.iter().any(|c| c == "breg.hierarchy.parent-invalid"),
        "expected parent-invalid for required parent, got {codes:?}"
    );

    let codes = base(&|src| {
        src["recordTypes"]["org-unit"]["fields"][1]["classification"] = json!("restricted");
    });
    assert!(
        codes.iter().any(|c| c == "breg.hierarchy.parent-protected"),
        "expected parent-protected for restricted parent, got {codes:?}"
    );

    let codes = base(&|src| {
        src["accessProfiles"]["admin"]["requireAccessReason"] = json!(false);
    });
    assert!(
        codes
            .iter()
            .any(|c| c == "breg.hierarchy.parent-write-reason-required"),
        "expected parent-write-reason-required for direct patch, got {codes:?}"
    );

    let codes = base(&|src| {
        src["accessProfiles"]["admin"]["permissions"]["records"][0]["operations"] = json!(["get"]);
        src["accessProfiles"]["admin"]["permissions"]["records"][0]
            .as_object_mut()
            .unwrap()
            .remove("writableFields");
        src["accessProfiles"]["admin"]["requireAccessReason"] = json!(false);
        src["actions"] = json!({
            "move-unit": {
                "execution": {"mode": "immediate"},
                "inputs": [
                    {"id": "target", "apiName": "target", "type": "reference", "target": "org-unit", "required": true, "classification": "internal"},
                    {"id": "parent-unit", "apiName": "parentUnit", "type": "reference", "target": "org-unit", "required": false, "classification": "internal"}
                ],
                "plan": {
                    "type": "fixed",
                    "effects": [{
                        "id": "set-parent",
                        "target": {"fromInput": "target"},
                        "operation": "patch",
                        "set": {"parent-unit": {"fromInput": "parent-unit"}}
                    }]
                }
            }
        });
        src["accessProfiles"]["admin"]["permissions"]["actions"] = json!([{
            "action": "move-unit",
            "operations": ["invoke"],
            "targets": [{"recordType": "org-unit", "rowBoundaries": "unrestricted"}],
            "results": ["set-parent"]
        }]);
    });
    assert!(
        codes
            .iter()
            .any(|c| c == "breg.hierarchy.parent-write-reason-required"),
        "expected parent-write-reason-required for immediate action, got {codes:?}"
    );

    let codes = base(&|src| {
        src["accessProfiles"]["admin"]["permissions"]["records"][0]["operations"] = json!(["get"]);
        src["accessProfiles"]["admin"]["permissions"]["records"][0]
            .as_object_mut()
            .unwrap()
            .remove("writableFields");
        src["accessProfiles"]["admin"]["requireAccessReason"] = json!(false);
        src["actions"] = json!({
            "propose-move-unit": {
                "execution": {
                    "mode": "proposal",
                    "proposal": {
                        "review": {"type": "none"},
                        "application": {"mode": "manual"},
                        "retention": {"mode": "operator-erase"}
                    }
                },
                "inputs": [
                    {"id": "target", "apiName": "target", "type": "reference", "target": "org-unit", "required": true, "classification": "internal"},
                    {"id": "parent-unit", "apiName": "parentUnit", "type": "reference", "target": "org-unit", "required": false, "classification": "internal"}
                ],
                "plan": {
                    "type": "fixed",
                    "effects": [{
                        "id": "set-parent",
                        "target": {"fromInput": "target"},
                        "operation": "patch",
                        "set": {"parent-unit": {"fromInput": "parent-unit"}}
                    }]
                }
            }
        });
        src["accessProfiles"]["admin"]["permissions"]["actions"] = json!([{
            "action": "propose-move-unit",
            "operations": ["start"],
            "targets": [{"recordType": "org-unit", "rowBoundaries": "unrestricted"}]
        }]);
        src["accessProfiles"]["admin"]["permissions"]["proposals"] = json!([{
            "action": "propose-move-unit",
            "operations": ["submit", "apply"],
            "targets": [{"recordType": "org-unit", "rowBoundaries": "unrestricted"}]
        }]);
    });
    assert!(
        codes
            .iter()
            .any(|c| c == "breg.hierarchy.parent-write-reason-required"),
        "expected parent-write-reason-required for proposal action, got {codes:?}"
    );

    // A move asks for a reason, and only the access log of the type keeps it.
    const NOT_KEPT: &str = "breg.hierarchy.move-reason-not-kept";
    let without_log = |src: &mut Value| {
        src["recordTypes"]["org-unit"]
            .as_object_mut()
            .unwrap()
            .remove("accessLog");
    };
    let unkept = |mutate: &dyn Fn(&mut Value)| {
        compile(mutate)
            .expect("the project compiles")
            .findings()
            .iter()
            .filter(|finding| finding.code == NOT_KEPT)
            .cloned()
            .collect::<Vec<_>>()
    };
    let findings = unkept(&without_log);
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert_eq!(findings[0].path, "recordTypes.org-unit.hierarchy");
    for named in ["`org-unit`", "reason", "accessLog", "reads"] {
        assert!(findings[0].message.contains(named), "{findings:?}");
    }
    assert_eq!(unkept(&|_| {}), [], "an access log keeps the reason");
    let parent_is_fixed = |src: &mut Value| {
        without_log(src);
        let grant = &mut src["accessProfiles"]["admin"]["permissions"]["records"][0];
        grant["writableFields"] = json!(["name"]);
        grant["operations"] = json!(["get", "patch"]);
    };
    assert_eq!(unkept(&parent_is_fixed), [], "no profile moves a unit");
}

#[test]
fn explain_access_lists_hierarchy_and_parent_writers() {
    let registry = compile_org_registry(true);
    let explanation = explain_access(&registry);
    assert_eq!(explanation.hierarchies.len(), 1);
    let item = &explanation.hierarchies[0];
    assert_eq!(item.entity, "org-unit");
    assert_eq!(item.parent_field, "parent-unit");
    assert_eq!(item.maximum_depth, MAX_HIERARCHY_DEPTH);
    assert_eq!(item.maximum_closure_rewrite_rows, MAX_CLOSURE_REWRITE_ROWS);
    assert_eq!(item.parent_write_profiles, vec!["org-admin".to_owned()]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn depth_limit_cycles_and_isolation_are_enforced() {
    let (fixture, mut router) = start_fixture(4).await;
    let entity = &fixture.registry.entities()["org-unit"];
    let table = &entity.physical_table;
    let parent_col = &entity.fields["parent-unit"].physical_name;

    // Build a chain of depth 12 (13 nodes: 0..=12).
    let (mut prev, mut _prev_etag) = create_unit(&mut router, "level-0", None).await;
    let root_id = prev.clone();
    let mut level_etags = vec![(prev.clone(), _prev_etag.clone())];
    for depth in 1..=12 {
        let (id, etag) = create_unit(&mut router, &format!("level-{depth}"), Some(&prev)).await;
        level_etags.push((id.clone(), etag));
        prev = id;
    }

    // Depth 13 must fail with 409 hierarchy.too-deep.
    let too_deep = send(
        &mut router,
        Method::POST,
        "/v1/records/org-units",
        None,
        Some(json!({"data": {"name": "level-13", "parentUnit": prev}})),
    )
    .await;
    assert_eq!(too_deep.status, StatusCode::CONFLICT, "{}", too_deep.body);
    assert_eq!(too_deep.body["code"], "hierarchy.too-deep");

    // Self-parent cycle must fail with 409 hierarchy.cycle.
    let (root_id_str, root_etag) = &level_etags[0];
    let self_cycle = patch_parent(&mut router, root_id_str, root_etag, Some(root_id_str)).await;
    assert_eq!(
        self_cycle.status,
        StatusCode::CONFLICT,
        "{}",
        self_cycle.body
    );
    assert_eq!(self_cycle.body["code"], "hierarchy.cycle");

    // Ancestor-to-descendant cycle must fail with 409 hierarchy.cycle.
    let anc_cycle = patch_parent(&mut router, &root_id, root_etag, Some(&prev)).await;
    assert_eq!(anc_cycle.status, StatusCode::CONFLICT, "{}", anc_cycle.body);
    assert_eq!(anc_cycle.body["code"], "hierarchy.cycle");

    // Trigger must refuse writes outside READ COMMITTED (SQLSTATE 25001).
    fixture
        .database
        .admin
        .batch_execute("BEGIN ISOLATION LEVEL REPEATABLE READ")
        .await
        .unwrap();
    let err = fixture
        .database
        .admin
        .execute(
            &format!(
                "INSERT INTO registry_data.\"{table}\" (record_id, active_package_revision, \"{}\", \"{parent_col}\") VALUES ($1, 'test', 'rr-node', NULL)",
                entity.fields["name"].physical_name
            ),
            &[&Uuid::new_v4()],
        )
        .await
        .expect_err("REPEATABLE READ must be refused by hierarchy trigger");
    assert_eq!(
        err.code().map(|c| c.code()),
        Some("25001"),
        "expected SQLSTATE 25001, got {err:?}"
    );
    let _ = fixture.database.admin.batch_execute("ROLLBACK").await;

    fixture.database.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_writes_cannot_create_cycle_or_exceed_depth() {
    let (fixture, mut router) = start_fixture(8).await;
    let entity = &fixture.registry.entities()["org-unit"];
    let closure = closure_table_name(&entity.id);

    // 1. Concurrent cycle race: A.parent = B and B.parent = A simultaneously.
    let (a_id, a_etag) = create_unit(&mut router, "node-a", None).await;
    let (b_id, b_etag) = create_unit(&mut router, "node-b", None).await;
    let barrier = Arc::new(Barrier::new(2));
    let mut r1 = router.clone();
    let mut r2 = router.clone();
    let (a_id_1, b_id_1, a_etag_1, bar1) = (
        a_id.clone(),
        b_id.clone(),
        a_etag.clone(),
        Arc::clone(&barrier),
    );
    let (a_id_2, b_id_2, b_etag_2, bar2) = (
        a_id.clone(),
        b_id.clone(),
        b_etag.clone(),
        Arc::clone(&barrier),
    );
    let (res1, res2) = tokio::join!(
        async move {
            bar1.wait().await;
            patch_parent(&mut r1, &a_id_1, &a_etag_1, Some(&b_id_1)).await
        },
        async move {
            bar2.wait().await;
            patch_parent(&mut r2, &b_id_2, &b_etag_2, Some(&a_id_2)).await
        }
    );
    let ok_count =
        usize::from(res1.status == StatusCode::OK) + usize::from(res2.status == StatusCode::OK);
    let cycle_count = usize::from(res1.body["code"] == "hierarchy.cycle")
        + usize::from(res2.body["code"] == "hierarchy.cycle");
    assert_eq!(ok_count, 1, "res1={} res2={}", res1.body, res2.body);
    assert_eq!(cycle_count, 1, "res1={} res2={}", res1.body, res2.body);

    // 2. Concurrent depth race: chain1 (depth 6) and chain2 (depth 6).
    // Moving chain2 under chain1 gives depth 13 (>12), moving chain1 under chain2 gives 13 (>12).
    let (mut c1_tail, _) = create_unit(&mut router, "c1-0", None).await;
    let c1_root_etag;
    let c1_root = c1_tail.clone();
    {
        let get = send(
            &mut router,
            Method::GET,
            &format!("/v1/records/org-units/{c1_root}"),
            None,
            None,
        )
        .await;
        c1_root_etag = get.etag.unwrap();
    }
    for d in 1..=6 {
        let (id, _) = create_unit(&mut router, &format!("c1-{d}"), Some(&c1_tail)).await;
        c1_tail = id;
    }
    let (mut c2_tail, c2_root_etag) = create_unit(&mut router, "c2-0", None).await;
    let c2_root = c2_tail.clone();
    for d in 1..=5 {
        let (id, _) = create_unit(&mut router, &format!("c2-{d}"), Some(&c2_tail)).await;
        c2_tail = id;
    }
    // Reparenting c1 (height 6) under c2_tail (depth 5) gives depth 12 (OK).
    // Simultaneously reparenting c2 (height 5) under c1_tail (depth 6) gives depth 12 (OK)
    // alone, but together they would form a cycle AND exceed depth 12.
    let barrier = Arc::new(Barrier::new(2));
    let mut r1 = router.clone();
    let mut r2 = router.clone();
    let bar1 = Arc::clone(&barrier);
    let bar2 = Arc::clone(&barrier);
    let (d1, d2) = tokio::join!(
        async move {
            bar1.wait().await;
            patch_parent(&mut r1, &c1_root, &c1_root_etag, Some(&c2_tail)).await
        },
        async move {
            bar2.wait().await;
            patch_parent(&mut r2, &c2_root, &c2_root_etag, Some(&c1_tail)).await
        }
    );
    let ok_d = usize::from(d1.status == StatusCode::OK) + usize::from(d2.status == StatusCode::OK);
    let conflict_d = usize::from(d1.status == StatusCode::CONFLICT)
        + usize::from(d2.status == StatusCode::CONFLICT);
    assert_eq!(ok_d, 1, "d1={} d2={}", d1.body, d2.body);
    assert_eq!(conflict_d, 1, "d1={} d2={}", d1.body, d2.body);

    // 3. Non-cycle concurrent depth-12 race: chain dA (depth 6), dB (depth 6), node dC (depth 0).
    // Moving dC under dA_tail (depth 6->7) while moving dB under dC (depth 6+1+6=13) cannot leave depth > 12.
    let (mut da_tail, _) = create_unit(&mut router, "da-0", None).await;
    for d in 1..=6 {
        let (id, _) = create_unit(&mut router, &format!("da-{d}"), Some(&da_tail)).await;
        da_tail = id;
    }
    let (mut db_tail, db_root_etag) = create_unit(&mut router, "db-0", None).await;
    let db_root = db_tail.clone();
    for d in 1..=6 {
        let (id, _) = create_unit(&mut router, &format!("db-{d}"), Some(&db_tail)).await;
        db_tail = id;
    }
    let (dc_id, dc_etag) = create_unit(&mut router, "dc-0", None).await;
    let barrier = Arc::new(Barrier::new(2));
    let mut r1 = router.clone();
    let mut r2 = router.clone();
    let bar1 = Arc::clone(&barrier);
    let bar2 = Arc::clone(&barrier);
    let dc_for_db = dc_id.clone();
    let (nd1, nd2) = tokio::join!(
        async move {
            bar1.wait().await;
            patch_parent(&mut r1, &dc_id, &dc_etag, Some(&da_tail)).await
        },
        async move {
            bar2.wait().await;
            patch_parent(&mut r2, &db_root, &db_root_etag, Some(&dc_for_db)).await
        }
    );
    let ok_nd =
        usize::from(nd1.status == StatusCode::OK) + usize::from(nd2.status == StatusCode::OK);
    let too_deep_nd = usize::from(nd1.body["code"] == "hierarchy.too-deep")
        + usize::from(nd2.body["code"] == "hierarchy.too-deep");
    assert_eq!(ok_nd, 1, "nd1={} nd2={}", nd1.body, nd2.body);
    assert_eq!(too_deep_nd, 1, "nd1={} nd2={}", nd1.body, nd2.body);

    let max_depth: i16 = fixture
        .database
        .admin
        .query_one(
            &format!("SELECT MAX(depth) FROM registry_derived.\"{closure}\""),
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert!(max_depth <= MAX_HIERARCHY_DEPTH, "max_depth={max_depth}");

    // Only the tree triggers place a node below another one.
    let (runtime, connection) = fixture
        .database
        .runtime_raw_config()
        .connect(tokio_postgres::NoTls)
        .await
        .unwrap();
    let connection = tokio::spawn(connection);
    for statement in [
        format!(
            "INSERT INTO registry_derived.\"{closure}\" (ancestor, descendant, depth)
             VALUES (gen_random_uuid(), gen_random_uuid(), 1)"
        ),
        format!("UPDATE registry_derived.\"{closure}\" SET depth = 0"),
        format!("DELETE FROM registry_derived.\"{closure}\""),
        format!("TRUNCATE registry_derived.\"{closure}\""),
        format!("SELECT ancestor FROM registry_derived.\"{closure}\" LIMIT 1"),
    ] {
        let refused = runtime
            .batch_execute(&statement)
            .await
            .expect_err("the runtime role can neither read nor write the closure");
        assert_eq!(refused.code().map(|code| code.code()), Some("42501"));
    }
    drop(runtime);
    connection.abort();

    fixture.database.cleanup().await;
}

/// The backends that wait for a lock `blocker` holds, once there are `count`.
async fn wait_for_waiters(
    fixture: &client_http::ClientFixture,
    blocker: i32,
    count: usize,
) -> Vec<i32> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    loop {
        let waiters = fixture
            .database
            .admin
            .query(
                "SELECT pid FROM pg_catalog.pg_stat_activity
                 WHERE datname = current_database()
                   AND $1 = ANY(pg_catalog.pg_blocking_pids(pid))",
                &[&blocker],
            )
            .await
            .unwrap();
        if waiters.len() >= count {
            return waiters.iter().map(|row| row.get(0)).collect();
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "{} of {count} requests waited for backend {blocker}",
            waiters.len()
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

async fn stored_parent(router: &mut axum::Router, unit: &str) -> Value {
    let read = send(
        router,
        Method::GET,
        &format!("/v1/records/org-units/{unit}"),
        None,
        None,
    )
    .await;
    assert_eq!(read.status, StatusCode::OK, "{}", read.body);
    read.body["data"]["domainData"]["parentUnit"].clone()
}

/// An Action locks its units before the tree. A direct move locks the tree
/// before its unit. PostgreSQL stops one of the two when each holds what the
/// other needs.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_action_and_a_direct_move_that_deadlock_lose_no_move_and_write_none_twice() {
    let (fixture, mut router) = start_fixture(4).await;
    let (top, _) = create_unit(&mut router, "Top", None).await;

    for action_first in [false, true] {
        // An Action locks its units in id order, so it takes `parent` first.
        let mut pair = [
            create_unit(&mut router, "One", None).await.0,
            create_unit(&mut router, "Two", None).await.0,
        ];
        pair.sort();
        let [parent, child] = pair;
        let etag = unit_etag(&mut router, &parent).await;
        let conditions = send(
            &mut router,
            Method::POST,
            "/v1/actions/move-org-unit/target-conditions",
            None,
            Some(json!({"input": {"target": child}})),
        )
        .await;
        assert_eq!(conditions.status, StatusCode::OK, "{}", conditions.body);
        let action = {
            let mut router = router.clone();
            let body = json!({
                "input": {"target": child, "parentUnit": parent},
                "preconditions": conditions.body["preconditions"]
            });
            async move {
                send(
                    &mut router,
                    Method::POST,
                    "/v1/actions/move-org-unit",
                    None,
                    Some(body),
                )
                .await
            }
        };
        let direct = {
            let mut router = router.clone();
            let (parent, etag, top) = (parent.clone(), etag.clone(), top.clone());
            async move { patch_parent(&mut router, &parent, &etag, Some(&top)).await }
        };

        let (held, connection) = fixture.database.connect_admin().await;
        held.batch_execute("BEGIN").await.unwrap();
        let pid: i32 = held
            .query_one("SELECT pg_backend_pid()", &[])
            .await
            .unwrap()
            .get(0);
        let (action, direct) = if action_first {
            // The Action holds `parent` and waits for `child`. The direct move
            // holds the tree and waits for `parent`.
            held.query_one(
                &format!(
                    "SELECT 1 FROM registry_data.\"{}\"
                     WHERE record_id = $1::text::uuid FOR UPDATE",
                    fixture.registry.entities()["org-unit"].physical_table
                ),
                &[&child],
            )
            .await
            .unwrap();
            let action = tokio::spawn(action);
            let holder = wait_for_waiters(&fixture, pid, 1).await[0];
            let direct = tokio::spawn(direct);
            wait_for_waiters(&fixture, holder, 1).await;
            (action, direct)
        } else {
            // Both wait for the tree, and the direct move is first in line.
            held.query_one(
                "SELECT pg_advisory_xact_lock(hashtext('breg-hierarchy'), hashtext('org-unit'))",
                &[],
            )
            .await
            .unwrap();
            let direct = tokio::spawn(direct);
            wait_for_waiters(&fixture, pid, 1).await;
            let action = tokio::spawn(action);
            wait_for_waiters(&fixture, pid, 2).await;
            (action, direct)
        };
        held.batch_execute("COMMIT").await.unwrap();
        connection.abort();

        let limit = Duration::from_secs(10);
        let action = tokio::time::timeout(limit, action).await.unwrap().unwrap();
        let direct = tokio::time::timeout(limit, direct).await.unwrap().unwrap();
        // The service sends a stopped Action again by itself.
        assert_eq!(action.status, StatusCode::OK, "{}", action.body);
        // PostgreSQL chooses which one it stops. A stopped direct move wrote
        // nothing, and the same request succeeds when the caller repeats it.
        if direct.status != StatusCode::OK {
            assert_eq!(
                direct.status,
                StatusCode::SERVICE_UNAVAILABLE,
                "{}",
                direct.body
            );
            assert_eq!(direct.body["code"], "service.unavailable");
            assert_eq!(unit_etag(&mut router, &parent).await, etag);
            let repeated = patch_parent(&mut router, &parent, &etag, Some(&top)).await;
            assert_eq!(repeated.status, StatusCode::OK, "{}", repeated.body);
        }
        assert_eq!(stored_parent(&mut router, &child).await, parent);
        assert_eq!(stored_parent(&mut router, &parent).await, top);
        let revisions: i64 = fixture
            .database
            .admin
            .query_one(
                "SELECT count(*) FROM registry_internal.registry_revisions
                 WHERE entity_id = 'org-unit' AND record_id::text = ANY($1)",
                &[&vec![parent, child]],
            )
            .await
            .unwrap()
            .get(0);
        assert_eq!(revisions, 4, "each unit is created once and moved once");
    }

    fixture.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn move_above_closure_row_limit_is_refused_and_changes_nothing() {
    let (fixture, mut router) = start_fixture(4).await;
    let entity = &fixture.registry.entities()["org-unit"];
    let table = &entity.physical_table;
    let name_col = &entity.fields["name"].physical_name;
    let parent_col = &entity.fields["parent-unit"].physical_name;
    let closure = closure_table_name(&entity.id);

    // Build a depth-5 target chain (leaf has 6 ancestors including itself).
    let (mut target_leaf, _) = create_unit(&mut router, "chain-0", None).await;
    for d in 1..=5 {
        let (id, _) = create_unit(&mut router, &format!("chain-{d}"), Some(&target_leaf)).await;
        target_leaf = id;
    }

    // Build a subtree with 20,001 nodes (root + 20,000 flat children).
    let (sub_root, sub_root_etag) = create_unit(&mut router, "sub-root", None).await;
    let sub_root_uuid = Uuid::parse_str(&sub_root).unwrap();
    fixture
        .database
        .admin
        .execute(
            &format!(
                "INSERT INTO registry_data.\"{table}\" (record_id, active_package_revision, \"{name_col}\", \"{parent_col}\")
                 SELECT md5('hier-bulk-' || g)::uuid, 'test', 'leaf-' || g, $1
                 FROM generate_series(1, 20000) AS g"
            ),
            &[&sub_root_uuid],
        )
        .await
        .expect("bulk insert of 20k flat children succeeds");

    let closure_before: i64 = fixture
        .database
        .admin
        .query_one(
            &format!("SELECT COUNT(*)::bigint FROM registry_derived.\"{closure}\""),
            &[],
        )
        .await
        .unwrap()
        .get(0);

    // Moving 20,001 nodes under depth 5 (6 ancestors) inserts 20,001 * 6 = 120,006 rows > 100,000.
    let refused = patch_parent(&mut router, &sub_root, &sub_root_etag, Some(&target_leaf)).await;
    assert_eq!(refused.status, StatusCode::CONFLICT, "{}", refused.body);
    assert_eq!(refused.body["code"], "hierarchy.move-too-large");

    let closure_after: i64 = fixture
        .database
        .admin
        .query_one(
            &format!("SELECT COUNT(*)::bigint FROM registry_derived.\"{closure}\""),
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(closure_before, closure_after);

    let after_get = send(
        &mut router,
        Method::GET,
        &format!("/v1/records/org-units/{sub_root}"),
        None,
        None,
    )
    .await;
    assert!(after_get.body["data"]["domainData"]["parentUnit"].is_null());

    fixture.database.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn move_summary_filters_response_counts_audits_all_and_tombstone_keeps_closure() {
    let (fixture, mut router) = start_fixture(4).await;
    let org_entity = &fixture.registry.entities()["org-unit"];
    let audit_entity = &fixture.registry.entities()["audit-note"];
    let closure = closure_table_name(&org_entity.id);

    let (ministry, _) = create_unit(&mut router, "Ministry", None).await;
    let (dept_a, dept_a_etag) = create_unit(&mut router, "Dept A", Some(&ministry)).await;
    let (dept_b, _) = create_unit(&mut router, "Dept B", Some(&ministry)).await;
    let (unit_x, _) = create_unit(&mut router, "Unit X", Some(&dept_a)).await;
    let unit_x_uuid = Uuid::parse_str(&unit_x).unwrap();

    // Seed 2 budget-items (countable by org-admin) under unit_x via HTTP.
    for label in ["Budget 1", "Budget 2"] {
        let r = send(
            &mut router,
            Method::POST,
            "/v1/records/budget-items",
            None,
            Some(json!({"data": {"label": label, "unit": unit_x}})),
        )
        .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.body);
    }

    // Seed 3 audit-notes outside org-admin's row boundary directly as admin.
    let note_col = &audit_entity.fields["note"].physical_name;
    let unit_col = &audit_entity.fields["unit"].physical_name;
    fixture
        .database
        .admin
        .execute(
            &format!(
                "INSERT INTO registry_data.\"{}\" (record_id, active_package_revision, \"{note_col}\", \"{unit_col}\")
                 SELECT md5('audit-note-' || g)::uuid, 'test', 'note-' || g, $1
                 FROM generate_series(1, 3) AS g",
                audit_entity.physical_table
            ),
            &[&unit_x_uuid],
        )
        .await
        .unwrap();

    // Seed 2 open case files and 1 sealed one, which org-admin cannot read.
    let case_entity = &fixture.registry.entities()["case-file"];
    let status_col = &case_entity.fields["status"].physical_name;
    let case_unit_col = &case_entity.fields["unit"].physical_name;
    fixture
        .database
        .admin
        .execute(
            &format!(
                "INSERT INTO registry_data.\"{}\" (record_id, active_package_revision, \"{status_col}\", \"{case_unit_col}\")
                 SELECT md5('case-file-' || g)::uuid, 'test', CASE g WHEN 3 THEN 'sealed' ELSE 'open' END, $1
                 FROM generate_series(1, 3) AS g",
                case_entity.physical_table
            ),
            &[&unit_x_uuid],
        )
        .await
        .unwrap();
    let visible_files = send(
        &mut router,
        Method::GET,
        "/v1/records/case-files",
        None,
        None,
    )
    .await;
    assert_eq!(
        visible_files.status,
        StatusCode::OK,
        "{}",
        visible_files.body
    );
    assert_eq!(visible_files.body["items"].as_array().unwrap().len(), 2);

    // Non-parent PATCH omits hierarchyMove.
    let rename = send(
        &mut router,
        Method::PATCH,
        &format!("/v1/records/org-units/{dept_a}"),
        Some(&dept_a_etag),
        Some(json!([{"op": "replace", "path": "/data/name", "value": "Dept A Renamed"}])),
    )
    .await;
    assert_eq!(rename.status, StatusCode::OK, "{}", rename.body);
    assert!(rename.body.get("hierarchyMove").is_none());

    // Parent PATCH counts only the types whose every record org-admin reads.
    let moved = patch_parent(
        &mut router,
        &dept_a,
        rename.etag.as_deref().unwrap(),
        Some(&dept_b),
    )
    .await;
    assert_eq!(moved.status, StatusCode::OK, "{}", moved.body);
    assert_published(
        &fixture,
        "/v1/records/org-units/{record_id}",
        "patch",
        &moved.body,
    );
    let hm = &moved.body["hierarchyMove"];
    assert_eq!(hm["movedNodes"], 2);
    assert_eq!(hm["records"]["budget-item"], 2);
    assert!(
        hm["records"].get("audit-note").is_none(),
        "a row boundary hides some notes, so their count is not told: {hm}"
    );
    assert!(
        hm["records"].get("case-file").is_none(),
        "one file is sealed from the writer, so the count is not told: {hm}"
    );
    assert!(
        hm.get("closureRows").is_none(),
        "the pairs rewritten give the depth above the node: {hm}"
    );

    // Terminal audit entry carries ALL referencing counts (both budget-item=2 and audit-note=3).
    let audited = fixture
        .audit_capture
        .entries()
        .into_iter()
        .find(|e| e["record"].get("hierarchyMove").is_some())
        .expect("terminal audit entry carries hierarchyMove");
    assert!(
        audited["record"]["hierarchyMove"]["closureRows"]
            .as_u64()
            .unwrap()
            > 0
    );
    assert_eq!(
        audited["record"]["hierarchyMove"]["records"]["budget-item"],
        2
    );
    assert_eq!(
        audited["record"]["hierarchyMove"]["records"]["audit-note"],
        3
    );

    assert_eq!(
        audited["record"]["hierarchyMove"]["records"]["case-file"],
        3
    );

    // Immediate Action without Registry-Access-Reason fails with 400 request.access-reason-required.
    let mut no_reason_req = Request::builder()
        .method(Method::POST)
        .uri("/v1/actions/move-org-unit?accessProfile=org-admin")
        .header("idempotency-key", Uuid::new_v4().to_string())
        .header("content-type", "application/json")
        .body(Body::from(
            json!({"input": {"target": dept_a, "parentUnit": ministry}}).to_string(),
        ))
        .unwrap();
    no_reason_req.extensions_mut().insert(admin_claims());
    let no_reason_resp = router.call(no_reason_req).await.unwrap();
    let no_reason_status = no_reason_resp.status();
    let no_reason_bytes = to_bytes(no_reason_resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let no_reason_body: Value = serde_json::from_slice(&no_reason_bytes).unwrap();
    assert_eq!(
        no_reason_status,
        StatusCode::BAD_REQUEST,
        "{no_reason_body}"
    );
    assert_eq!(no_reason_body["code"], "request.access-reason-required");

    // Immediate Action moving dept_a back to ministry also returns filtered hierarchyMove.
    let cond_route = fixture
        .registry
        .actions()
        .actions
        .iter()
        .find(|a| a.id == "move-org-unit")
        .and_then(|a| a.condition_route.as_deref())
        .expect("move-org-unit condition route")
        .to_owned();
    let cond_reply = send(
        &mut router,
        Method::POST,
        &cond_route,
        None,
        Some(json!({
            "input": {
                "target": dept_a
            }
        })),
    )
    .await;
    assert_eq!(cond_reply.status, StatusCode::OK, "{}", cond_reply.body);
    let cond_tag = cond_reply.body["preconditions"]["target"]["ifMatch"]
        .as_str()
        .unwrap_or_else(|| panic!("missing ifMatch in {}", cond_reply.body))
        .to_owned();
    let action_move = send(
        &mut router,
        Method::POST,
        "/v1/actions/move-org-unit",
        None,
        Some(json!({
            "input": {
                "target": dept_a,
                "parentUnit": ministry
            },
            "preconditions": {
                "target": {
                    "ifMatch": cond_tag
                }
            }
        })),
    )
    .await;
    assert_eq!(action_move.status, StatusCode::OK, "{}", action_move.body);
    assert_eq!(action_move.body["hierarchyMove"]["movedNodes"], 2);
    assert_eq!(
        action_move.body["hierarchyMove"]["records"]["budget-item"],
        2
    );
    assert!(action_move.body["hierarchyMove"]["records"]
        .get("audit-note")
        .is_none());

    // Each write of the unit keeps the reason the writer gave, whether it was
    // edited directly or moved by an Action.
    let reasons: Vec<(String, String, String)> = fixture
        .database
        .admin
        .query(
            "SELECT operation_id, requester, access_reason
             FROM registry_internal.registry_subject_access_log
             WHERE entity_id = 'org-unit' AND record_id = $1::text::uuid AND access_kind = 'write'
             ORDER BY accessed_at",
            &[&dept_a],
        )
        .await
        .unwrap()
        .iter()
        .map(|row| (row.get(0), row.get(1), row.get(2)))
        .collect();
    let written = |operation: &str| {
        (
            operation.to_owned(),
            "org-admin-user".to_owned(),
            "review".to_owned(),
        )
    };
    assert_eq!(
        reasons,
        [
            written("records.org-unit.create"),
            written("records.org-unit.patch"),
            written("records.org-unit.patch"),
            written("actions.move-org-unit.invoke"),
        ]
    );

    // Tombstoning a node with active children (ministry) or referencing records (unit_x) fails.
    let ministry_get = send(
        &mut router,
        Method::GET,
        &format!("/v1/records/org-units/{ministry}"),
        None,
        None,
    )
    .await;
    let del_parent = send(
        &mut router,
        Method::DELETE,
        &format!("/v1/records/org-units/{ministry}"),
        ministry_get.etag.as_deref(),
        None,
    )
    .await;
    assert!(
        !del_parent.status.is_success(),
        "tombstoning parent with active children must fail: {}",
        del_parent.body
    );

    let unit_x_get = send(
        &mut router,
        Method::GET,
        &format!("/v1/records/org-units/{unit_x}"),
        None,
        None,
    )
    .await;
    let del_referenced = send(
        &mut router,
        Method::DELETE,
        &format!("/v1/records/org-units/{unit_x}"),
        unit_x_get.etag.as_deref(),
        None,
    )
    .await;
    assert!(!del_referenced.status.is_success());

    // Tombstoning an unreferenced leaf node succeeds and KEEPS its closure rows.
    let (leaf, leaf_etag) = create_unit(&mut router, "Temp Leaf", Some(&dept_b)).await;
    let leaf_uuid = Uuid::parse_str(&leaf).unwrap();
    let del_leaf = send(
        &mut router,
        Method::DELETE,
        &format!("/v1/records/org-units/{leaf}"),
        Some(&leaf_etag),
        None,
    )
    .await;
    assert_eq!(del_leaf.status, StatusCode::OK, "{}", del_leaf.body);
    let kept_rows: i64 = fixture
        .database
        .admin
        .query_one(
            &format!(
                "SELECT COUNT(*)::bigint FROM registry_derived.\"{closure}\" WHERE descendant = $1"
            ),
            &[&leaf_uuid],
        )
        .await
        .unwrap()
        .get(0);
    assert!(
        kept_rows >= 2,
        "expected leaf closure rows retained, got {kept_rows}"
    );

    // history erase is refused both by package target check and DB to_regclass check.
    let target_err = RecordHistoryErasureTarget::new("org-unit", leaf_uuid, 1)
        .with_erase_files(&fixture.registry, &[])
        .expect_err("package-level history erase check must refuse hierarchy node");
    assert_eq!(target_err, HistoryErasureError::HierarchyNodeRefused);

    let (mut mig_client, mig_task) = fixture.database.connect_migration().await;
    let lock_key =
        registry_breg::postgres::RegistryLockKey::derive(fixture.registry.registry_id()).unwrap();
    let audit_profile =
        AuditProfile::production_from_secret_bytes(vec![0x42; 32].into()).expect("audit profile");
    let target = RecordHistoryErasureTarget::new("org-unit", leaf_uuid, 1);
    let preview_err = preview_record_history(
        &mut mig_client,
        HistoryErasureRequest {
            expected: &fixture.identity,
            migration_role: &fixture.database.migration_role,
            lock_key,
            timeouts: HistoryErasureTimeouts::new(Duration::from_secs(5), Duration::from_secs(10))
                .unwrap(),
            audit: &audit_profile,
            operator_reference: "operator:hier-test",
            reason: "test refusal",
            target: target.clone(),
        },
    )
    .await
    .expect_err("preview must refuse hierarchy node");
    assert_eq!(preview_err, HistoryErasureError::HierarchyNodeRefused);

    let audit = fixture.database.audit(audit_profile);
    let erase_err = erase_record_history(
        &mut mig_client,
        HistoryErasureRequest {
            expected: &fixture.identity,
            migration_role: &fixture.database.migration_role,
            lock_key,
            timeouts: HistoryErasureTimeouts::new(Duration::from_secs(5), Duration::from_secs(10))
                .unwrap(),
            audit: &audit,
            operator_reference: "operator:hier-test",
            reason: "test refusal",
            target,
        },
    )
    .await
    .expect_err("erase must refuse hierarchy node");
    assert_eq!(erase_err, HistoryErasureError::HierarchyNodeRefused);
    drop(mig_client);
    mig_task.abort();

    fixture.database.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn successor_plan_reports_fill_size_refuses_cycles_and_apply_fills_closure() {
    let base_reg = compile_org_registry(false);
    let next_reg = compile_org_registry(true);
    let base_fp = measure_fingerprint(&base_reg).await;
    let next_fp = measure_fingerprint(&next_reg).await;

    let (base_pkg, _base_dir) = build_package(false, None, &base_fp);
    let (next_pkg, _next_dir) =
        build_package(true, Some((&base_reg, base_pkg.package_digest())), &next_fp);

    let database = TestDatabase::create(4).await;
    let base_identity = apply_pkg(&database, &base_pkg, ApplyPrecondition::InitialActivation)
        .await
        .expect("base applies");

    let org_entity = &base_reg.entities()["org-unit"];
    let table = &org_entity.physical_table;
    let name_col = &org_entity.fields["name"].physical_name;
    let parent_col = &org_entity.fields["parent-unit"].physical_name;
    let a = Uuid::new_v4();
    let b = Uuid::new_v4();
    let c = Uuid::new_v4();

    // Seed a cycle: a -> b -> a.
    database
        .admin
        .execute(
            &format!(
                "INSERT INTO registry_data.\"{table}\" (record_id, active_package_revision, \"{name_col}\", \"{parent_col}\") VALUES ($1, 'v1', 'A', NULL), ($2, 'v1', 'B', $1)"
            ),
            &[&a, &b],
        )
        .await
        .unwrap();
    database
        .admin
        .execute(
            &format!(
                "UPDATE registry_data.\"{table}\" SET \"{parent_col}\" = $2 WHERE record_id = $1"
            ),
            &[&a, &b],
        )
        .await
        .unwrap();

    // plan must refuse existing cycle.
    let cycle_plan = plan_pkg(
        &database,
        &next_pkg,
        ApplyPrecondition::Successor {
            current: &base_identity,
        },
    )
    .await
    .expect_err("plan must refuse existing cycle");
    assert_eq!(
        cycle_plan,
        MigrationError::HierarchyCycle {
            entity_id: "org-unit".to_owned()
        }
    );

    // Repair to a valid 3-node chain: a (root) <- b <- c.
    // Expected closure rows: 3 self + 2 (a->b, b->c) + 1 (a->c) = 6.
    database
        .admin
        .execute(
            &format!(
                "UPDATE registry_data.\"{table}\" SET \"{parent_col}\" = NULL WHERE record_id = $1"
            ),
            &[&a],
        )
        .await
        .unwrap();
    database
        .admin
        .execute(
            &format!(
                "INSERT INTO registry_data.\"{table}\" (record_id, active_package_revision, \"{name_col}\", \"{parent_col}\") VALUES ($1, 'v1', 'C', $2)"
            ),
            &[&c, &b],
        )
        .await
        .unwrap();

    let plan = plan_pkg(
        &database,
        &next_pkg,
        ApplyPrecondition::Successor {
            current: &base_identity,
        },
    )
    .await
    .expect("plan succeeds on valid chain");
    assert_eq!(plan.hierarchy_fills.len(), 1);
    assert_eq!(plan.hierarchy_fills[0].entity_id, "org-unit");
    assert_eq!(plan.hierarchy_fills[0].closure_rows, 6);

    // Apply successor and verify closure table was populated with exact 6 rows.
    apply_pkg(
        &database,
        &next_pkg,
        ApplyPrecondition::Successor {
            current: &base_identity,
        },
    )
    .await
    .expect("successor apply succeeds and verifies catalog");

    let closure = closure_table_name("org-unit");
    let count: i64 = database
        .admin
        .query_one(
            &format!("SELECT COUNT(*)::bigint FROM registry_derived.\"{closure}\""),
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(count, 6);

    database.cleanup().await;
}

/// The current ETag of an org unit.
/// The published schema of one success answer, checked against the live body.
fn assert_published(fixture: &client_http::ClientFixture, path: &str, method: &str, body: &Value) {
    let document: Value = serde_json::from_slice(
        &fixture.registry.artifacts().entries()["generated/openapi.json"].bytes,
    )
    .unwrap();
    let content = &document["paths"][path][method]["responses"]["200"]["content"];
    let schema = content
        .as_object()
        .and_then(|content| content.values().next())
        .unwrap_or_else(|| panic!("{method} {path} publishes a success answer"))["schema"]
        .clone();
    let root = json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "allOf": [schema],
        "components": document["components"]
    });
    let validator = jsonschema::JSONSchema::options()
        .with_draft(jsonschema::Draft::Draft202012)
        .compile(&root)
        .expect("published schema compiles");
    let errors = match validator.validate(body) {
        Ok(()) => Vec::new(),
        Err(errors) => errors.map(|error| error.to_string()).collect::<Vec<_>>(),
    };
    assert!(errors.is_empty(), "{method} {path}: {errors:?}\n{body}");
}

async fn unit_etag(router: &mut axum::Router, id: &str) -> String {
    send(
        router,
        Method::GET,
        &format!("/v1/records/org-units/{id}"),
        None,
        None,
    )
    .await
    .etag
    .expect("etag")
}

fn audited_moves(fixture: &client_http::ClientFixture) -> Vec<Value> {
    fixture
        .audit_capture
        .entries()
        .into_iter()
        .filter_map(|entry| entry["record"].get("hierarchyMove").cloned())
        .filter(|summary| !summary.is_null())
        .collect()
}

/// The audit record of the last write that moved a unit.
fn last_move_record(fixture: &client_http::ClientFixture) -> Value {
    fixture
        .audit_capture
        .entries()
        .into_iter()
        .rfind(|entry| entry["record"]["hierarchyMove"].is_object())
        .expect("the audited move")["record"]
        .clone()
}

/// Moves units to the top of the tree in one batch.
async fn batch_to_top(router: &mut axum::Router, units: &[&String]) -> Reply {
    let mut items = Vec::new();
    for unit in units {
        items.push(json!({
            "operation": "patch",
            "recordId": unit,
            "ifMatch": unit_etag(router, unit).await,
            "patch": [{"op": "replace", "path": "/data/parentUnit", "value": null}]
        }));
    }
    send(
        router,
        Method::POST,
        "/v1/records/org-units:batch",
        None,
        Some(json!({"items": items})),
    )
    .await
}

/// The units and revisions one request wrote, found by the reference its
/// batch audit entry carries.
async fn revisions_of_request(
    fixture: &client_http::ClientFixture,
    reference: &str,
) -> BTreeSet<(String, i64)> {
    fixture
        .database
        .admin
        .query(
            "SELECT record_id::text, record_revision
             FROM registry_internal.registry_revisions WHERE request_reference = $1",
            &[&reference],
        )
        .await
        .unwrap()
        .iter()
        .map(|row| (row.get(0), row.get(1)))
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_audit_entry_of_a_direct_move_or_a_batch_finds_exactly_its_revisions() {
    let (fixture, mut router) = start_fixture(4).await;
    let (root, _) = create_unit(&mut router, "Root", None).await;
    let mut units = Vec::new();
    for name in ["First", "Second", "Third", "Fourth"] {
        units.push(create_unit(&mut router, name, Some(&root)).await.0);
    }

    // A direct move names its Record and revision under one key.
    let etag = unit_etag(&mut router, &units[3]).await;
    let direct = send(
        &mut router,
        Method::PATCH,
        &format!("/v1/records/org-units/{}", units[3]),
        Some(&etag),
        Some(json!([{"op": "replace", "path": "/data/parentUnit", "value": null}])),
    )
    .await;
    assert_eq!(direct.status, StatusCode::OK, "{}", direct.body);
    let record = last_move_record(&fixture);
    let found: Vec<String> = fixture
        .database
        .admin
        .query(
            "SELECT record_id::text FROM registry_internal.registry_revisions
             WHERE record_reference = $1 AND record_revision = $2",
            &[
                &record["recordReference"].as_str().expect("the Record"),
                &record["recordRevision"].as_i64().expect("the revision"),
            ],
        )
        .await
        .unwrap()
        .iter()
        .map(|row| row.get(0))
        .collect();
    assert_eq!(found, [units[3].clone()]);
    assert!(record.get("requestReference").is_none(), "{record}");

    // Two batches by one caller. Each entry finds its own revisions only.
    let first = batch_to_top(&mut router, &[&units[0], &units[1]]).await;
    assert_eq!(first.status, StatusCode::OK, "{}", first.body);
    let first = last_move_record(&fixture);
    let second = batch_to_top(&mut router, &[&units[2]]).await;
    assert_eq!(second.status, StatusCode::OK, "{}", second.body);
    let second = last_move_record(&fixture);
    let reference = |record: &Value| {
        record["requestReference"]
            .as_str()
            .expect("the batch entry names its request")
            .to_owned()
    };
    assert_eq!(first["principalReference"], second["principalReference"]);
    assert_eq!(
        revisions_of_request(&fixture, &reference(&first)).await,
        BTreeSet::from([(units[0].clone(), 2), (units[1].clone(), 2)])
    );
    assert_eq!(
        revisions_of_request(&fixture, &reference(&second)).await,
        BTreeSet::from([(units[2].clone(), 2)])
    );

    // A refused batch wrote no revision, so its entry names no request.
    let stale = send(
        &mut router,
        Method::POST,
        "/v1/records/org-units:batch",
        None,
        Some(json!({"items": [{
            "operation": "patch",
            "recordId": units[0],
            "ifMatch": etag,
            "patch": [{"op": "replace", "path": "/data/name", "value": "Stale"}]
        }]})),
    )
    .await;
    assert!(stale.status.is_client_error(), "{}", stale.body);
    let named = fixture
        .audit_capture
        .entries()
        .iter()
        .filter(|entry| entry["record"].get("requestReference").is_some())
        .count();
    assert_eq!(named, 2, "only the two committed batches name a request");

    fixture.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_move_in_one_request_is_counted_and_audited() {
    let (fixture, mut router) = start_fixture(4).await;
    let (root, _) = create_unit(&mut router, "Root", None).await;
    let (first, _) = create_unit(&mut router, "First", None).await;
    let (second, _) = create_unit(&mut router, "Second", None).await;
    for unit in [&first, &second] {
        create_unit(&mut router, "Child", Some(unit)).await;
    }
    let (third, _) = create_unit(&mut router, "Third", None).await;
    let budget = send(
        &mut router,
        Method::POST,
        "/v1/records/budget-items",
        None,
        Some(json!({"data": {"label": "Budget", "unit": first}})),
    )
    .await;
    assert_eq!(budget.status, StatusCode::CREATED, "{}", budget.body);

    // One Action moves two units of two nodes each.
    let conditions = send(
        &mut router,
        Method::POST,
        "/v1/actions/move-two-units/target-conditions",
        None,
        Some(json!({"input": {"first": first, "second": second}})),
    )
    .await;
    assert_eq!(conditions.status, StatusCode::OK, "{}", conditions.body);
    let moved = send(
        &mut router,
        Method::POST,
        "/v1/actions/move-two-units",
        None,
        Some(json!({
            "input": {"first": first, "second": second, "parentUnit": root},
            "preconditions": conditions.body["preconditions"]
        })),
    )
    .await;
    assert_eq!(moved.status, StatusCode::OK, "{}", moved.body);
    assert_eq!(
        moved.body["hierarchyMove"]["movedNodes"], 4,
        "{}",
        moved.body
    );
    assert_eq!(moved.body["hierarchyMove"]["records"]["budget-item"], 1);
    assert_published(&fixture, "/v1/actions/move-two-units", "post", &moved.body);
    let audited = audited_moves(&fixture);
    assert_eq!(audited.len(), 1);
    assert_eq!(audited[0]["movedNodes"], 4);
    assert_eq!(audited[0]["records"]["budget-item"], 1);
    // The entry names no unit. Its application reference finds the revisions
    // that do.
    let entry = fixture
        .audit_capture
        .entries()
        .into_iter()
        .find(|entry| entry["record"]["hierarchyMove"].is_object())
        .expect("the audited move");
    let application = entry["record"]["applicationReference"]
        .as_str()
        .expect("application reference");
    let moved_units: BTreeSet<String> = fixture
        .database
        .admin
        .query(
            "SELECT record_id::text FROM registry_internal.registry_revisions
             WHERE request_reference = $1 AND entity_id = 'org-unit'",
            &[&application],
        )
        .await
        .unwrap()
        .iter()
        .map(|row| row.get(0))
        .collect();
    assert_eq!(moved_units, BTreeSet::from([first.clone(), second.clone()]));

    // One batch moves two units and renames a third.
    let mut items = Vec::new();
    for (unit, path, value) in [
        (&first, "/data/parentUnit", Value::Null),
        (&second, "/data/parentUnit", Value::Null),
        (&third, "/data/name", json!("Third renamed")),
    ] {
        items.push(json!({
            "operation": "patch",
            "recordId": unit,
            "ifMatch": unit_etag(&mut router, unit).await,
            "patch": [{"op": "replace", "path": path, "value": value}]
        }));
    }
    let batch = send(
        &mut router,
        Method::POST,
        "/v1/records/org-units:batch",
        None,
        Some(json!({"items": items})),
    )
    .await;
    assert_eq!(batch.status, StatusCode::OK, "{}", batch.body);
    assert_published(&fixture, "/v1/records/org-units:batch", "post", &batch.body);
    let results = batch.body["results"].as_array().unwrap();
    assert_eq!(results[0]["hierarchyMove"]["movedNodes"], 2);
    assert_eq!(results[0]["hierarchyMove"]["records"]["budget-item"], 1);
    assert_eq!(results[1]["hierarchyMove"]["movedNodes"], 2);
    assert_eq!(results[1]["hierarchyMove"]["records"]["budget-item"], 0);
    assert!(results[2].get("hierarchyMove").is_none(), "{}", batch.body);
    let audited = audited_moves(&fixture);
    assert_eq!(audited.len(), 2);
    assert_eq!(audited[1]["movedNodes"], 4);
    assert_eq!(audited[1]["records"]["budget-item"], 1);

    fixture.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn first_fill_of_a_large_tree_is_reported_by_plan_and_applied() {
    const LEAVES: i64 = 9_000;
    let base_reg = compile_org_registry(false);
    let next_reg = compile_org_registry(true);
    let base_fp = measure_fingerprint(&base_reg).await;
    let next_fp = measure_fingerprint(&next_reg).await;
    let (base_pkg, _base_dir) = build_package(false, None, &base_fp);
    let (next_pkg, _next_dir) =
        build_package(true, Some((&base_reg, base_pkg.package_digest())), &next_fp);
    let database = TestDatabase::create(4).await;
    let base_identity = apply_pkg(&database, &base_pkg, ApplyPrecondition::InitialActivation)
        .await
        .expect("base applies");

    // A chain of twelve units with every other unit under the last of them.
    let org_entity = &base_reg.entities()["org-unit"];
    let table = &org_entity.physical_table;
    let name_col = &org_entity.fields["name"].physical_name;
    let parent_col = &org_entity.fields["parent-unit"].physical_name;
    let depth = i64::from(MAX_HIERARCHY_DEPTH);
    let chain = depth;
    database
        .admin
        .execute(
            &format!(
                "INSERT INTO registry_data.\"{table}\" (record_id, active_package_revision, \"{name_col}\", \"{parent_col}\")
                 SELECT md5('unit-' || g)::uuid, 'v1', 'unit-' || g,
                        CASE WHEN g = 1 THEN NULL ELSE md5('unit-' || least(g - 1, $1::bigint))::uuid END
                 FROM generate_series(1::bigint, $1::bigint + $2::bigint) AS g"
            ),
            &[&chain, &LEAVES],
        )
        .await
        .unwrap();
    let expected = chain * (chain + 1) / 2 + LEAVES * (chain + 1);
    assert!(expected > MAX_CLOSURE_REWRITE_ROWS, "{expected}");

    let successor = ApplyPrecondition::Successor {
        current: &base_identity,
    };
    let plan = plan_pkg(&database, &next_pkg, successor)
        .await
        .expect("plan accepts a first fill of any size");
    assert_eq!(
        i64::try_from(plan.hierarchy_fills[0].closure_rows).unwrap(),
        expected
    );
    apply_pkg(
        &database,
        &next_pkg,
        ApplyPrecondition::Successor {
            current: &base_identity,
        },
    )
    .await
    .expect("apply fills the tree");
    let filled: i64 = database
        .admin
        .query_one(
            &format!(
                "SELECT COUNT(*)::bigint FROM registry_derived.\"{}\"",
                closure_table_name("org-unit")
            ),
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(filled, expected);
    database.cleanup().await;
}

/// The org module with a Proposal that moves a unit, and `org-admin` as its
/// requester and its applier.
fn proposed_move_registry() -> CompiledRegistry {
    let action = json!({
        "execution": {"mode": "proposal", "proposal": {
            "review": {"type": "none"},
            "application": {"mode": "manual"},
            "retention": {"mode": "retain"}
        }},
        "inputs": [
            {"id": "target", "apiName": "target", "type": "reference", "target": "org-unit", "required": true, "classification": "internal"},
            {"id": "parent-unit", "apiName": "parentUnit", "type": "reference", "target": "org-unit", "required": true, "classification": "internal"}
        ],
        "plan": {
            "type": "fixed",
            "effects": [{
                "id": "set-parent",
                "target": {"fromInput": "target"},
                "operation": "patch",
                "set": {"parent-unit": {"fromInput": "parent-unit"}}
            }]
        }
    });
    compile_org(&module_json(true), &|project| {
        project["actions"]["propose-unit-move"] = action.clone();
        let permissions = &mut project["accessProfiles"]["org-admin"]["permissions"];
        let targets = json!([{"recordType": "org-unit", "rowBoundaries": "unrestricted"}]);
        permissions["actions"].as_array_mut().unwrap().push(json!({
            "action": "propose-unit-move", "operations": ["start"], "targets": targets
        }));
        permissions["proposals"] = json!([{
            "action": "propose-unit-move",
            "operations": ["get", "submit", "apply"],
            "targets": targets
        }]);
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_move_applied_from_a_proposal_keeps_the_access_reason() {
    let fixture = client_http::ClientFixture::start_with_pool(
        proposed_move_registry(),
        admin_claims(),
        4,
        |m| m,
    )
    .await;
    let mut router = registry_breg::api::router(fixture.service());
    let (root, _) = create_unit(&mut router, "Root", None).await;
    let (unit, _) = create_unit(&mut router, "Unit", None).await;
    let started = send(
        &mut router,
        Method::POST,
        "/v1/actions/propose-unit-move/proposals",
        None,
        Some(json!({"input": {"target": unit, "parentUnit": root}})),
    )
    .await;
    assert_eq!(started.status, StatusCode::CREATED, "{}", started.body);
    let proposal = format!(
        "/v1/proposals/{}",
        started.body["id"].as_str().expect("proposal id")
    );
    let submitted = send(
        &mut router,
        Method::POST,
        &format!("{proposal}/submit"),
        started.etag.as_deref(),
        Some(json!({})),
    )
    .await;
    assert_eq!(submitted.status, StatusCode::OK, "{}", submitted.body);
    let read = send(&mut router, Method::GET, &proposal, None, None).await;
    let applied = send(
        &mut router,
        Method::POST,
        &format!("{proposal}/apply"),
        read.etag.as_deref(),
        Some(json!({
            "submissionVersion": submitted.body["submissionVersion"],
            "effectDigest": submitted.body["effectDigest"]
        })),
    )
    .await;
    assert_eq!(applied.status, StatusCode::OK, "{}", applied.body);
    assert_eq!(
        applied.body["hierarchyMove"]["movedNodes"], 1,
        "{}",
        applied.body
    );

    let entries: Vec<(String, String)> = fixture
        .database
        .admin
        .query(
            "SELECT requester, access_reason
             FROM registry_internal.registry_subject_access_log
             WHERE entity_id = 'org-unit' AND record_id = $1::text::uuid AND access_kind = 'write'
               AND operation_id = 'proposals.propose-unit-move.apply'",
            &[&unit],
        )
        .await
        .unwrap()
        .iter()
        .map(|row| (row.get(0), row.get(1)))
        .collect();
    assert_eq!(
        entries,
        [("org-admin-user".to_owned(), "review".to_owned())]
    );

    // The entry names the Proposal, and the Proposal's results name the
    // revision that moved the unit.
    let record = last_move_record(&fixture);
    let application = record["applicationReference"]
        .as_str()
        .expect("application reference");
    let mut parts = application.split(':');
    assert_eq!(parts.next(), Some("proposal"));
    let proposal_id = parts.next().expect("proposal id");
    let moved: Vec<(String, i64)> = fixture
        .database
        .admin
        .query(
            "SELECT revision.record_id::text, revision.record_revision
             FROM registry_internal.registry_proposal_results AS result
             JOIN registry_internal.registry_revisions AS revision
               ON revision.entity_id = result.target_entity_id
              AND revision.record_id = result.target_record_id
              AND revision.record_revision = result.target_revision
             WHERE result.proposal_id = $1::text::uuid",
            &[&proposal_id],
        )
        .await
        .unwrap()
        .iter()
        .map(|row| (row.get(0), row.get(1)))
        .collect();
    assert_eq!(moved, [(unit.clone(), 2)]);
    fixture.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_package_adds_the_parent_field_and_the_hierarchy_to_existing_records() {
    // Neither package moves units, so both leave the move Actions out.
    let module = |hierarchy: bool| {
        let mut module = module_json(hierarchy);
        module.as_object_mut().unwrap().remove("actions");
        if !hierarchy {
            module["recordTypes"]["org-unit"]["fields"]
                .as_array_mut()
                .unwrap()
                .remove(1);
        }
        module
    };
    let edit = |hierarchy: bool| {
        move |project: &mut Value| {
            let profiles = &mut project["accessProfiles"];
            profiles["org-admin"]["permissions"]
                .as_object_mut()
                .unwrap()
                .remove("actions");
            // A new column in a list needs a reviewed migration, so neither
            // package lists the parent.
            for profile in ["org-admin", "org-reader"] {
                profiles[profile]["permissions"]["records"][0]["readableFields"] = json!(["name"]);
            }
            if !hierarchy {
                profiles["org-admin"]["permissions"]["records"][0]["writableFields"] =
                    json!(["name"]);
            }
        }
    };
    let base_reg = compile_org(&module(false), &edit(false));
    let next_reg = compile_org(&module(true), &edit(true));
    let base_fp = measure_fingerprint(&base_reg).await;
    let next_fp = measure_fingerprint(&next_reg).await;
    let (base_pkg, _base_dir) = build_org_package(&module(false), &edit(false), None, &base_fp);
    let (next_pkg, _next_dir) = build_org_package(
        &module(true),
        &edit(true),
        Some((&base_reg, base_pkg.package_digest())),
        &next_fp,
    );
    let database = TestDatabase::create(4).await;
    let current = apply_pkg(&database, &base_pkg, ApplyPrecondition::InitialActivation)
        .await
        .expect("base applies");
    let org_entity = &base_reg.entities()["org-unit"];
    database
        .admin
        .execute(
            &format!(
                "INSERT INTO registry_data.\"{}\" (record_id, active_package_revision, \"{}\")
                 SELECT gen_random_uuid(), 'v1', 'unit-' || g FROM generate_series(1, 3) AS g",
                org_entity.physical_table, org_entity.fields["name"].physical_name
            ),
            &[],
        )
        .await
        .unwrap();

    // No record has a parent yet, so each is a tree of its own.
    let plan = plan_pkg(
        &database,
        &next_pkg,
        ApplyPrecondition::Successor { current: &current },
    )
    .await
    .expect("plan reads a tree whose parent field does not exist yet");
    assert_eq!(plan.hierarchy_fills[0].closure_rows, 3);
    apply_pkg(
        &database,
        &next_pkg,
        ApplyPrecondition::Successor { current: &current },
    )
    .await
    .expect("apply adds the field and fills the tree");
    let filled: i64 = database
        .admin
        .query_one(
            &format!(
                "SELECT COUNT(*)::bigint FROM registry_derived.\"{}\"",
                closure_table_name("org-unit")
            ),
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(filled, 3);
    database.cleanup().await;
}

/// The org module and project with a record type that names two units, and two
/// profiles that patch it inside the units they are assigned. The boundary of
/// `sender` always covers both units, that of `receiver` as `receiver_fields`
/// says.
fn transfer_sources(receiver_fields: Value) -> (Value, impl Fn(&mut Value)) {
    let mut module = module_json(true);
    module["recordTypes"]["unit-assignment"] = json!({
        "primaryDataset": "org-dataset",
        "route": "unit-assignments",
        "mutationMode": "mutable",
        "classification": "internal",
        "membership": {
            "key": "unit",
            "principal": "subject",
            "active": "active",
            "profiles": ["sender", "receiver"]
        },
        "fields": [
            {"id": "unit", "type": "reference", "target": "org-unit", "required": true, "classification": "internal"},
            {"id": "subject", "type": "string", "maximumLength": 64, "required": true, "classification": "internal"},
            {"id": "active", "type": "boolean", "required": true, "classification": "internal"}
        ]
    });
    module["recordTypes"]["transfer"] = json!({
        "primaryDataset": "org-dataset",
        "route": "transfers",
        "mutationMode": "mutable",
        "classification": "internal",
        "fields": [
            {"id": "from-unit", "type": "reference", "target": "org-unit", "required": true, "classification": "internal"},
            {"id": "to-unit", "type": "reference", "target": "org-unit", "required": true, "classification": "internal"}
        ]
    });
    let edit = move |project: &mut Value| {
        for (profile, fields) in [
            ("sender", json!(["from-unit", "to-unit"])),
            ("receiver", receiver_fields.clone()),
        ] {
            project["accessProfiles"][profile] = json!({
                "requiredScopes": [format!("transfer:{profile}")],
                "principalClaim": "sub",
                "permissions": {
                    "records": [
                        {
                            "recordType": "org-unit",
                            "operations": ["reference"],
                            "rowBoundaries": "unrestricted"
                        },
                        {
                            "recordType": "transfer",
                            "operations": ["get", "patch"],
                            "rowBoundaries": [
                                {"within": "org-unit", "fields": fields, "membership": "unit-assignment"}
                            ],
                            "readableFields": ["from-unit", "to-unit"],
                            "writableFields": ["from-unit", "to-unit"]
                        }
                    ]
                }
            });
        }
    };
    (module, edit)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_later_package_that_changes_a_grant_replaces_the_row_trigger() {
    let (module, base_edit) = transfer_sources(json!(["from-unit"]));
    let (_, next_edit) = transfer_sources(json!(["from-unit", "to-unit"]));
    let base_reg = compile_org(&module, &base_edit);
    let next_reg = compile_org(&module, &next_edit);
    let base_fp = measure_fingerprint(&base_reg).await;
    let next_fp = measure_fingerprint(&next_reg).await;
    let (base_pkg, _base_dir) = build_org_package(&module, &base_edit, None, &base_fp);
    let (next_pkg, _next_dir) = build_org_package(
        &module,
        &next_edit,
        Some((&base_reg, base_pkg.package_digest())),
        &next_fp,
    );
    let mut database = TestDatabase::create(4).await;
    let current = apply_pkg(&database, &base_pkg, ApplyPrecondition::InitialActivation)
        .await
        .expect("base applies");

    let (own, other) = (Uuid::new_v4(), Uuid::new_v4());
    let transfer = Uuid::new_v4();
    let entities = base_reg.entities();
    let column =
        |entity: &str, field: &str| entities[entity].fields[field].physical_name.to_string();
    let transfer_table = entities["transfer"].physical_table.to_string();
    for (entity, columns, values) in [
        (
            "org-unit",
            vec!["name"],
            format!("('{own}', 'v1', 'Own'), ('{other}', 'v1', 'Other')"),
        ),
        (
            "unit-assignment",
            vec!["unit", "subject", "active"],
            format!("('{}', 'v1', '{own}', 'rosa', true)", Uuid::new_v4()),
        ),
        (
            "transfer",
            vec!["from-unit", "to-unit"],
            format!("('{transfer}', 'v1', '{own}', '{own}')"),
        ),
    ] {
        let columns = columns
            .iter()
            .map(|field| format!(", \"{}\"", column(entity, field)))
            .collect::<String>();
        database
            .admin
            .batch_execute(&format!(
                "INSERT INTO registry_data.\"{}\" (record_id, active_package_revision{columns}) VALUES {values}",
                entities[entity].physical_table
            ))
            .await
            .unwrap();
    }

    // Send the transfer to a unit the caller does not hold, past the service.
    // The admin connection owns the tables, so only the trigger can answer.
    let update = format!(
        "UPDATE registry_data.\"{transfer_table}\" SET \"{}\" = '{other}' WHERE record_id = '{transfer}'",
        column("transfer", "to-unit")
    );
    let send_away = async |database: &mut TestDatabase, profile: &str| {
        let transaction = database.admin.transaction().await.unwrap();
        transaction
            .execute(
                "SELECT set_config('registry.principal', 'rosa', true),
                        set_config('registry.access_profile', $1, true)",
                &[&profile],
            )
            .await
            .unwrap();
        let result = transaction.execute(&update, &[]).await;
        transaction.rollback().await.unwrap();
        result.map_err(|error| {
            error
                .as_db_error()
                .map(|error| error.code().code().to_owned())
        })
    };
    let refused = Err(Some("42501".to_owned()));
    assert_eq!(send_away(&mut database, "sender").await, refused);
    assert_eq!(
        send_away(&mut database, "receiver").await,
        Ok(1),
        "the first package does not bound the receiving unit"
    );

    apply_pkg(
        &database,
        &next_pkg,
        ApplyPrecondition::Successor { current: &current },
    )
    .await
    .expect("the changed grant applies");
    for profile in ["sender", "receiver"] {
        assert_eq!(
            send_away(&mut database, profile).await,
            refused,
            "{profile}"
        );
    }
    database.cleanup().await;
}
