// SPDX-License-Identifier: Apache-2.0

//! Real PostgreSQL tests for `within` hierarchy row boundaries.
//!
//! Covers:
//! - Compile refusals (`within-anchor-invalid`, `within-field-invalid`, `id`
//!   restricted to read-only grants on the hierarchy type itself, and
//!   self-escalation refusal when a source bounds writes to itself via `within`).
//! - Every read path (`list`, `$count`, cursor pagination, `$filter`, `get`,
//!   `lookup`, history `snapshots`, `revisions`, and live statistics) plus
//!   hidden == missing, old-revision visibility after a move, and statistics
//!   boundary digests containing kind/fields/source with no node ids.
//! - Multi-field write invariant: any-of governs reads and unchanged
//!   fields; every changed listed field must lie inside reach before (when
//!   non-null) and after (never cleared to null).
//! - Generality: cooperative with member groups alongside organisational
//!   units.
//! - Writes in flight while an assignment ends or a unit moves.
//! - Boundaries that a successor package adds, changes and removes.
//! - Plan-shape checks at 1,000,000 rows for low-node, high-node, and root
//!   callers using the repeated `uuid[]` parameter.

#![cfg(all(feature = "postgres-test", feature = "tooling", unix))]

#[path = "support/postgres_harness.rs"]
#[allow(dead_code)]
mod postgres_harness;

#[path = "support/client_http.rs"]
#[allow(dead_code)]
mod client_http;

use std::collections::BTreeSet;
use std::time::Duration;

use axum::body::{to_bytes, Body};
use axum::http::{Method, Request, StatusCode};
use postgres_harness::TestDatabase;
use registry_breg::access::explain_access;
use registry_breg::api::VerifiedRequestClaims;
use registry_breg::compiler::{compile_project, CompileProfile};
use registry_breg::contract::parse_project_json;
use registry_breg::evidence_source::{
    export_evidence_source, EvidenceSourceAuthentication, EvidenceSourceOptions,
};
use registry_breg::migration::{
    apply_verified_package, ActivationDeployment, ApplyPrecondition, ApplyRoles, ApplyTimeouts,
    ApplyVerifiedPackageRequest, MigrationError,
};
use registry_breg::migration_plan::{
    MigrationRehearsalReceipt, ReviewedChangeCover, ReviewedMigrationDescriptor,
    ReviewedMigrationFile, ReviewedMigrationRecovery, ReviewedMigrationSource,
};
use registry_breg::package::{
    compiled_registry_change_set, load_package, prepare_package, CompiledRegistryChangeClass,
    PackageBuildRequest, PackageLoadContext, PackageMigrationPlanInput, PackageSourceFile,
    VerifiedPackage,
};
use registry_breg::postgres::{
    managed_schema_fingerprint, ExpectedManagedCatalog, ExpectedRegistryIdentity, PolicyRoleKind,
};
use registry_breg::{CompiledRegistry, DiagnosticSeverity};
use serde_json::{json, Value};
use tokio::task::JoinHandle;
use tokio_postgres::Client;
use tower::Service;
use uuid::Uuid;

const ACCESS_REASON_HEADER: &str = "registry-access-reason";
const ACCESS_REASON_B64: &str = "cmV2aWV3";

fn compile_error_codes(project: Value) -> Vec<String> {
    let bytes = serde_json::to_vec(&project).expect("json");
    let parsed = parse_project_json(&bytes).expect("project parses");
    match compile_project(&parsed, &[], CompileProfile::Authoring) {
        Ok(_) => Vec::new(),
        Err(failure) => failure
            .diagnostics()
            .iter()
            .filter(|d| d.severity == DiagnosticSeverity::Error)
            .map(|d| d.code.clone())
            .collect(),
    }
}

fn org_within_project() -> Value {
    json!({
        "apiVersion": "id.registrystack.org/formats/breg/project/v1",
        "kind": "BRegProject",
        "project": {
            "id": "within-org-registry",
            "version": "1",
            "defaultLanguage": "en",
            "timezone": "UTC",
            "canonicalBaseIri": "https://within.example.test"
        },
        "datasets": {"org-dataset": {}},
        "recordTypes": {
            "org-unit": {
                "primaryDataset": "org-dataset",
                "route": "org-units",
                "mutationMode": "mutable",
                "tombstone": true,
                "classification": "internal",
                "hierarchy": {"parent": "parent-unit"},
                "fields": [
                    {"id": "name", "type": "string", "maximumLength": 64, "required": true, "classification": "internal"},
                    {"id": "parent-unit", "type": "reference", "target": "org-unit", "required": false, "classification": "internal"}
                ]
            },
            "unit-assignment": {
                "primaryDataset": "org-dataset",
                "route": "unit-assignments",
                "mutationMode": "mutable",
                "classification": "internal",
                "membership": {
                    "key": "unit",
                    "principal": "subject",
                    "active": "active",
                    "profiles": ["case-reader", "case-editor", "dual-editor", "unit-reader"]
                },
                "fields": [
                    {"id": "unit", "type": "reference", "target": "org-unit", "required": true, "classification": "internal"},
                    {"id": "subject", "type": "string", "maximumLength": 64, "required": true, "classification": "internal"},
                    {"id": "active", "type": "boolean", "required": true, "classification": "internal"}
                ]
            },
            "case-record": {
                "primaryDataset": "org-dataset",
                "route": "cases",
                "mutationMode": "mutable",
                "classification": "public",
                "fields": [
                    {"id": "code", "type": "string", "maximumLength": 64, "required": true, "classification": "public"},
                    {"id": "title", "type": "string", "maximumLength": 64, "required": true, "classification": "public"},
                    {"id": "case-unit", "type": "reference", "target": "org-unit", "required": true, "classification": "public"},
                    {"id": "recorded-on", "type": "date", "required": true, "classification": "public"},
                    {"id": "active", "type": "boolean", "required": true, "classification": "public"}
                ],
                "constraints": [
                    {"id": "unique-code", "type": "unique", "fields": ["code"]}
                ],
                "lookups": [
                    {"id": "by-code", "fields": ["code"]}
                ]
            },
            "dual-case": {
                "primaryDataset": "org-dataset",
                "route": "dual-cases",
                "mutationMode": "mutable",
                "classification": "internal",
                "fields": [
                    {"id": "title", "type": "string", "maximumLength": 64, "required": true, "classification": "internal"},
                    {"id": "origin-unit", "type": "reference", "target": "org-unit", "required": true, "classification": "internal"},
                    {"id": "assigned-unit", "type": "reference", "target": "org-unit", "required": true, "classification": "internal"}
                ]
            }
        },
        "statisticalDatasets": {
            "case-counts": {
                "recordType": "case-record",
                "population": {"field": "active", "equals": true},
                "period": {
                    "type": "flow",
                    "field": "recorded-on",
                    "granularity": "month",
                    "firstPeriod": "2026-01"
                },
                "measures": {"total": {"type": "count"}},
                "dimensions": [],
                "disclosure": {
                    "type": "exact-public-values"
                }
            }
        },
        "accessProfiles": {
            "org-admin": {
                "default": true,
                "requiredScopes": ["org:admin"],
                "principalClaim": "sub",
                "requireAccessReason": true,
                "permissions": {
                    "records": [
                        {
                            "recordType": "org-unit",
                            "operations": ["get", "list", "create", "patch"],
                            "rowBoundaries": "unrestricted",
                            "readableFields": ["name", "parent-unit"],
                            "writableFields": ["name", "parent-unit"],
                            "allowCount": true
                        },
                        {
                            "recordType": "unit-assignment",
                            "operations": ["get", "list", "create", "patch"],
                            "rowBoundaries": "unrestricted",
                            "readableFields": ["unit", "subject", "active"],
                            "writableFields": ["unit", "subject", "active"]
                        },
                        {
                            "recordType": "case-record",
                            "operations": ["get", "list", "create", "patch", "revisions", "snapshot"],
                            "rowBoundaries": "unrestricted",
                            "readableFields": ["code", "title", "case-unit", "recorded-on", "active"],
                            "writableFields": ["code", "title", "case-unit", "recorded-on", "active"],
                            "allowCount": true,
                            "revisionAccess": true
                        },
                        {
                            "recordType": "dual-case",
                            "operations": ["get", "list", "create", "patch"],
                            "rowBoundaries": "unrestricted",
                            "readableFields": ["title", "origin-unit", "assigned-unit"],
                            "writableFields": ["title", "origin-unit", "assigned-unit"]
                        }
                    ]
                }
            },
            "stats-publisher": {
                "requiredScopes": ["stats:publish"],
                "principalClaim": "sub",
                "permissions": {
                    "records": [
                        {
                            "recordType": "case-record",
                            "operations": ["get", "list"],
                            "rowBoundaries": "unrestricted",
                            "readableFields": ["code", "title", "case-unit", "recorded-on", "active"],
                            "filterableFields": ["recorded-on", "active"],
                            "allowCount": true
                        }
                    ],
                    "datasets": [
                        {"dataset": "case-counts", "operations": ["publish", "read-releases"]}
                    ]
                }
            },
            "unit-reader": {
                "requiredScopes": ["unit:read"],
                "principalClaim": "sub",
                "permissions": {
                    "records": [
                        {
                            "recordType": "org-unit",
                            "operations": ["get", "list"],
                            "rowBoundaries": [
                                {"within": "org-unit", "fields": ["id"], "membership": "unit-assignment"}
                            ],
                            "readableFields": ["name", "parent-unit"]
                        }
                    ]
                }
            },
            "case-reader": {
                "requiredScopes": ["case:read"],
                "principalClaim": "sub",
                "permissions": {
                    "records": [
                        {
                            "recordType": "case-record",
                            "operations": ["get", "list", "lookup", "revisions", "snapshot"],
                            "rowBoundaries": [
                                {"within": "org-unit", "fields": ["case-unit"], "membership": "unit-assignment"}
                            ],
                            "readableFields": ["code", "title", "case-unit", "recorded-on", "active"],
                            "filterableFields": ["code", "case-unit", "recorded-on", "active"],
                            "lookups": [{"selector": "by-code", "valueOrigin": "request"}],
                            "allowCount": true,
                            "revisionAccess": true
                        }
                    ],
                    "datasets": [
                        {"dataset": "case-counts", "operations": ["read-live", "read-releases"]}
                    ]
                }
            },
            "case-editor": {
                "requiredScopes": ["case:write"],
                "principalClaim": "sub",
                "permissions": {
                    "records": [
                        {
                            "recordType": "org-unit",
                            "operations": ["reference"],
                            "rowBoundaries": [
                                {"within": "org-unit", "fields": ["id"], "membership": "unit-assignment"}
                            ]
                        },
                        {
                            "recordType": "case-record",
                            "operations": ["get", "list", "create", "patch"],
                            "rowBoundaries": [
                                {"within": "org-unit", "fields": ["case-unit"], "membership": "unit-assignment"}
                            ],
                            "readableFields": ["code", "title", "case-unit", "recorded-on", "active"],
                            "writableFields": ["code", "title", "case-unit", "recorded-on", "active"],
                            "allowCount": true
                        }
                    ]
                }
            },
            "dual-editor": {
                "requiredScopes": ["dual:write"],
                "principalClaim": "sub",
                "permissions": {
                    "records": [
                        {
                            "recordType": "org-unit",
                            "operations": ["reference"],
                            "rowBoundaries": [
                                {"within": "org-unit", "fields": ["id"], "membership": "unit-assignment"}
                            ]
                        },
                        {
                            "recordType": "dual-case",
                            "operations": ["get", "list", "create", "patch"],
                            "rowBoundaries": [
                                {
                                    "within": "org-unit",
                                    "fields": ["origin-unit", "assigned-unit"],
                                    "membership": "unit-assignment"
                                }
                            ],
                            "readableFields": ["title", "origin-unit", "assigned-unit"],
                            "writableFields": ["title", "origin-unit", "assigned-unit"]
                        }
                    ]
                }
            }
        }
    })
}

fn coop_project() -> Value {
    json!({
        "apiVersion": "id.registrystack.org/formats/breg/project/v1",
        "kind": "BRegProject",
        "project": {
            "id": "coop-within-registry",
            "version": "1",
            "defaultLanguage": "en",
            "canonicalBaseIri": "https://coop.example.test"
        },
        "datasets": {"coop-dataset": {}},
        "recordTypes": {
            "coop-node": {
                "primaryDataset": "coop-dataset",
                "route": "coop-nodes",
                "mutationMode": "mutable",
                "classification": "internal",
                "hierarchy": {"parent": "parent-node"},
                "fields": [
                    {"id": "name", "type": "string", "maximumLength": 64, "required": true, "classification": "internal"},
                    {"id": "parent-node", "type": "reference", "target": "coop-node", "required": false, "classification": "internal"}
                ]
            },
            "group-assignment": {
                "primaryDataset": "coop-dataset",
                "route": "group-assignments",
                "mutationMode": "mutable",
                "classification": "internal",
                "membership": {
                    "key": "node",
                    "principal": "member-id",
                    "active": "active",
                    "profiles": ["lot-reader"]
                },
                "fields": [
                    {"id": "node", "type": "reference", "target": "coop-node", "required": true, "classification": "internal"},
                    {"id": "member-id", "type": "string", "maximumLength": 64, "required": true, "classification": "internal"},
                    {"id": "active", "type": "boolean", "required": true, "classification": "internal"}
                ]
            },
            "harvest-lot": {
                "primaryDataset": "coop-dataset",
                "route": "harvest-lots",
                "mutationMode": "mutable",
                "classification": "internal",
                "fields": [
                    {"id": "label", "type": "string", "maximumLength": 64, "required": true, "classification": "internal"},
                    {"id": "group-node", "type": "reference", "target": "coop-node", "required": true, "classification": "internal"}
                ]
            }
        },
        "accessProfiles": {
            "coop-admin": {
                "default": true,
                "requiredScopes": ["coop:admin"],
                "principalClaim": "sub",
                "requireAccessReason": true,
                "permissions": {
                    "records": [
                        {
                            "recordType": "coop-node",
                            "operations": ["get", "list", "create", "patch"],
                            "rowBoundaries": "unrestricted",
                            "readableFields": ["name", "parent-node"],
                            "writableFields": ["name", "parent-node"]
                        },
                        {
                            "recordType": "group-assignment",
                            "operations": ["get", "list", "create", "patch"],
                            "rowBoundaries": "unrestricted",
                            "readableFields": ["node", "member-id", "active"],
                            "writableFields": ["node", "member-id", "active"]
                        },
                        {
                            "recordType": "harvest-lot",
                            "operations": ["get", "list", "create", "patch"],
                            "rowBoundaries": "unrestricted",
                            "readableFields": ["label", "group-node"],
                            "writableFields": ["label", "group-node"]
                        }
                    ]
                }
            },
            "lot-reader": {
                "requiredScopes": ["lot:read"],
                "principalClaim": "sub",
                "permissions": {
                    "records": [
                        {
                            "recordType": "harvest-lot",
                            "operations": ["get", "list"],
                            "rowBoundaries": [
                                {"within": "coop-node", "fields": ["group-node"], "membership": "group-assignment"}
                            ],
                            "readableFields": ["label", "group-node"],
                            "allowCount": true
                        }
                    ]
                }
            }
        }
    })
}

fn compile_value(project: Value) -> CompiledRegistry {
    let bytes = serde_json::to_vec(&project).expect("json");
    let parsed = parse_project_json(&bytes).expect("project parses");
    compile_project(&parsed, &[], CompileProfile::Authoring).expect("project compiles")
}

fn claims_for(subject: &str, scope: &str) -> VerifiedRequestClaims {
    VerifiedRequestClaims::authenticated_with_actor_kind(
        "sub",
        subject,
        BTreeSet::from([scope.to_owned()]),
        None,
        Default::default(),
        registry_platform_oidc::ActorKind::Human,
    )
    .expect("claims")
}

struct Reply {
    status: StatusCode,
    etag: Option<String>,
    body: Value,
}

async fn call_api(
    router: &mut axum::Router,
    claims: VerifiedRequestClaims,
    profile: &str,
    method: Method,
    path: &str,
    if_match: Option<&str>,
    body: Option<Value>,
) -> Reply {
    let reason = Some(ACCESS_REASON_B64);
    call_api_with_reason(
        router, claims, profile, method, path, if_match, body, reason,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn call_api_with_reason(
    router: &mut axum::Router,
    claims: VerifiedRequestClaims,
    profile: &str,
    method: Method,
    path: &str,
    if_match: Option<&str>,
    body: Option<Value>,
    reason: Option<&str>,
) -> Reply {
    let sep = if path.contains('?') { '&' } else { '?' };
    let content_type = if method == Method::PATCH {
        "application/json-patch+json"
    } else {
        "application/json"
    };
    let mut req = Request::builder()
        .method(method)
        .uri(format!("{path}{sep}accessProfile={profile}"))
        .header("idempotency-key", Uuid::new_v4().to_string());
    if let Some(reason) = reason {
        req = req.header(ACCESS_REASON_HEADER, reason);
    }
    if body.is_some() {
        req = req.header("content-type", content_type);
    }
    if let Some(etag) = if_match {
        req = req.header("if-match", etag);
    }
    let mut req = req
        .body(Body::from(body.map(|v| v.to_string()).unwrap_or_default()))
        .expect("request");
    req.extensions_mut().insert(claims);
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

async fn create_record(
    router: &mut axum::Router,
    claims: VerifiedRequestClaims,
    profile: &str,
    route: &str,
    data: Value,
) -> (String, String) {
    let reply = call_api(
        router,
        claims,
        profile,
        Method::POST,
        &format!("/v1/records/{route}"),
        None,
        Some(json!({"data": data})),
    )
    .await;
    assert_eq!(
        reply.status,
        StatusCode::CREATED,
        "POST {route} failed: {}",
        reply.body
    );
    (
        reply.body["data"]["recordId"]
            .as_str()
            .expect("recordId")
            .to_owned(),
        reply.etag.expect("etag"),
    )
}

#[test]
fn within_compile_refusals_and_self_escalation() {
    // 1. Valid project compiles and explain_access carries within metadata.
    let valid = compile_value(org_within_project());
    let explanation = serde_json::to_value(explain_access(&valid)).expect("explain JSON");
    let text = explanation.to_string();
    assert!(text.contains("\"withinHierarchy\":\"org-unit\""), "{text}");
    assert!(
        text.contains("\"membershipRecordType\":\"unit-assignment\""),
        "{text}"
    );

    // 2. Missing membership anchor -> breg.access.within-anchor-invalid.
    let mut missing_anchor = org_within_project();
    missing_anchor["accessProfiles"]["case-reader"]["permissions"]["records"][0]["rowBoundaries"] =
        json!([{"within": "org-unit", "fields": ["case-unit"]}]);
    assert!(compile_error_codes(missing_anchor)
        .contains(&"breg.access.within-anchor-invalid".to_owned()));

    // 3. Claim anchor on within -> breg.access.within-anchor-invalid.
    let mut claim_anchor = org_within_project();
    claim_anchor["accessProfiles"]["case-reader"]["permissions"]["records"][0]["rowBoundaries"] = json!([{"within": "org-unit", "fields": ["case-unit"], "claim": "sub", "operator": "equals"}]);
    assert!(
        compile_error_codes(claim_anchor).contains(&"breg.access.within-anchor-invalid".to_owned())
    );

    // 4. Non-hierarchy target -> breg.access.within-anchor-invalid.
    let mut non_hier = org_within_project();
    non_hier["accessProfiles"]["case-reader"]["permissions"]["records"][0]["rowBoundaries"] = json!([{"within": "case-record", "fields": ["case-unit"], "membership": "unit-assignment"}]);
    assert!(compile_error_codes(non_hier).contains(&"breg.access.within-anchor-invalid".to_owned()));

    // 5. Empty / duplicate / wrong-target fields -> breg.access.within-field-invalid.
    let mut empty_fields = org_within_project();
    empty_fields["accessProfiles"]["case-reader"]["permissions"]["records"][0]["rowBoundaries"] =
        json!([{"within": "org-unit", "fields": [], "membership": "unit-assignment"}]);
    assert!(
        compile_error_codes(empty_fields).contains(&"breg.access.within-field-invalid".to_owned())
    );

    let mut dup_fields = org_within_project();
    dup_fields["accessProfiles"]["case-reader"]["permissions"]["records"][0]["rowBoundaries"] = json!([{"within": "org-unit", "fields": ["case-unit", "case-unit"], "membership": "unit-assignment"}]);
    assert!(
        compile_error_codes(dup_fields).contains(&"breg.access.within-field-invalid".to_owned())
    );

    let mut bad_field = org_within_project();
    bad_field["accessProfiles"]["case-reader"]["permissions"]["records"][0]["rowBoundaries"] =
        json!([{"within": "org-unit", "fields": ["title"], "membership": "unit-assignment"}]);
    assert!(compile_error_codes(bad_field).contains(&"breg.access.within-field-invalid".to_owned()));

    // 6. `id` on non-hierarchy entity -> breg.access.within-field-invalid.
    let mut bad_id = org_within_project();
    bad_id["accessProfiles"]["case-reader"]["permissions"]["records"][0]["rowBoundaries"] =
        json!([{"within": "org-unit", "fields": ["id"], "membership": "unit-assignment"}]);
    assert!(compile_error_codes(bad_id).contains(&"breg.access.within-field-invalid".to_owned()));

    // 7. Self-escalation: profile bounded via `within` on `unit-assignment`
    //    cannot create `unit-assignment` rows.
    let mut self_esc = org_within_project();
    self_esc["accessProfiles"]["case-editor"]["permissions"]["records"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "recordType": "unit-assignment",
            "operations": ["get", "list", "create", "patch"],
            "rowBoundaries": [
                {"within": "org-unit", "fields": ["unit"], "membership": "unit-assignment"}
            ],
            "readableFields": ["unit", "subject", "active"],
            "writableFields": ["unit", "subject", "active"]
        }));
    assert!(
        compile_error_codes(self_esc).contains(&"breg.access.membership-source-write".to_owned())
    );
}

#[tokio::test]
async fn within_bounds_every_read_path_and_hides_like_a_missing_record() {
    let registry = compile_value(org_within_project());
    let admin = claims_for("admin-user", "org:admin");
    let fixture =
        client_http::ClientFixture::start_with_pool(registry, admin.clone(), 4, |m| m).await;
    let mut router = registry_breg::api::router(fixture.service());

    let (ministry, _) = create_record(
        &mut router,
        admin.clone(),
        "org-admin",
        "org-units",
        json!({"name": "Ministry"}),
    )
    .await;
    let (dept_a, _) = create_record(
        &mut router,
        admin.clone(),
        "org-admin",
        "org-units",
        json!({"name": "Dept A", "parentUnit": ministry}),
    )
    .await;
    let (unit_a1, _) = create_record(
        &mut router,
        admin.clone(),
        "org-admin",
        "org-units",
        json!({"name": "Unit A1", "parentUnit": dept_a}),
    )
    .await;
    let (dept_b, _) = create_record(
        &mut router,
        admin.clone(),
        "org-admin",
        "org-units",
        json!({"name": "Dept B", "parentUnit": ministry}),
    )
    .await;
    let (unit_b1, _) = create_record(
        &mut router,
        admin.clone(),
        "org-admin",
        "org-units",
        json!({"name": "Unit B1", "parentUnit": dept_b}),
    )
    .await;

    // Assign alice -> dept_a, bob -> dept_b, carol -> ministry.
    create_record(
        &mut router,
        admin.clone(),
        "org-admin",
        "unit-assignments",
        json!({"unit": dept_a, "subject": "alice", "active": true}),
    )
    .await;
    create_record(
        &mut router,
        admin.clone(),
        "org-admin",
        "unit-assignments",
        json!({"unit": dept_b, "subject": "bob", "active": true}),
    )
    .await;
    create_record(
        &mut router,
        admin.clone(),
        "org-admin",
        "unit-assignments",
        json!({"unit": ministry, "subject": "carol", "active": true}),
    )
    .await;

    // Seed two cases under unit_a1 and one under unit_b1.
    let (case_a1, case_a1_etag) = create_record(&mut router, admin.clone(), "org-admin", "cases", json!({"code": "C-A1", "title": "Alpha 1", "caseUnit": unit_a1, "recordedOn": "2026-01-10", "active": true})).await;
    let (case_a2, _) = create_record(&mut router, admin.clone(), "org-admin", "cases", json!({"code": "C-A2", "title": "Alpha 2", "caseUnit": unit_a1, "recordedOn": "2026-01-11", "active": true})).await;
    let (case_b1, _) = create_record(&mut router, admin.clone(), "org-admin", "cases", json!({"code": "C-B1", "title": "Beta 1", "caseUnit": unit_b1, "recordedOn": "2026-01-12", "active": true})).await;

    let alice_read = claims_for("alice", "case:read");
    let bob_read = claims_for("bob", "case:read");
    let carol_read = claims_for("carol", "case:read");

    // 1. list + $count: alice sees 2, bob sees 1, carol sees 3.
    let alice_list = call_api(
        &mut router,
        alice_read.clone(),
        "case-reader",
        Method::GET,
        "/v1/records/cases?$count=true",
        None,
        None,
    )
    .await;
    assert_eq!(alice_list.status, StatusCode::OK, "{}", alice_list.body);
    assert_eq!(alice_list.body["count"], json!(2));
    assert_eq!(alice_list.body["items"].as_array().unwrap().len(), 2);

    let bob_list = call_api(
        &mut router,
        bob_read.clone(),
        "case-reader",
        Method::GET,
        "/v1/records/cases?$count=true",
        None,
        None,
    )
    .await;
    assert_eq!(bob_list.body["count"], json!(1));

    let carol_list = call_api(
        &mut router,
        carol_read.clone(),
        "case-reader",
        Method::GET,
        "/v1/records/cases?$count=true",
        None,
        None,
    )
    .await;
    assert_eq!(carol_list.body["count"], json!(3));

    // 2. Cursor pagination (limit=1) walks alice's exact 2 rows and hides bob's.
    let page1 = call_api(
        &mut router,
        alice_read.clone(),
        "case-reader",
        Method::GET,
        "/v1/records/cases?limit=1",
        None,
        None,
    )
    .await;
    assert_eq!(page1.status, StatusCode::OK, "{}", page1.body);
    let cursor = page1.body["pageInfo"]["nextCursor"]
        .as_str()
        .expect("nextCursor");
    let page2 = call_api(
        &mut router,
        alice_read.clone(),
        "case-reader",
        Method::GET,
        &format!("/v1/records/cases?cursor={cursor}"),
        None,
        None,
    )
    .await;
    assert_eq!(page2.status, StatusCode::OK, "{}", page2.body);
    let seen: BTreeSet<String> = page1.body["items"]
        .as_array()
        .unwrap()
        .iter()
        .chain(page2.body["items"].as_array().unwrap())
        .map(|row| row["recordId"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(seen, BTreeSet::from([case_a1.clone(), case_a2.clone()]));

    // 3. $filter search: alice searching C-B1 gets 0 rows.
    let search_hidden = call_api(
        &mut router,
        alice_read.clone(),
        "case-reader",
        Method::GET,
        "/v1/records/cases?$filter=code%20eq%20'C-B1'",
        None,
        None,
    )
    .await;
    assert_eq!(
        search_hidden.status,
        StatusCode::OK,
        "{}",
        search_hidden.body
    );
    assert_eq!(search_hidden.body["items"].as_array().unwrap().len(), 0);

    // 4. Hidden == missing on get and lookup.
    let missing_id = Uuid::new_v4().to_string();
    let get_hidden = call_api(
        &mut router,
        alice_read.clone(),
        "case-reader",
        Method::GET,
        &format!("/v1/records/cases/{case_b1}"),
        None,
        None,
    )
    .await;
    let get_missing = call_api(
        &mut router,
        alice_read.clone(),
        "case-reader",
        Method::GET,
        &format!("/v1/records/cases/{missing_id}"),
        None,
        None,
    )
    .await;
    assert_eq!(get_hidden.status, StatusCode::NOT_FOUND);
    assert_eq!(get_hidden.status, get_missing.status);
    assert_eq!(get_hidden.body["code"], get_missing.body["code"]);

    let lookup_hidden = call_api(
        &mut router,
        alice_read.clone(),
        "case-reader",
        Method::POST,
        "/v1/records/cases/lookup",
        None,
        Some(json!({"selector": "by-code", "values": {"code": "C-B1"}})),
    )
    .await;
    let lookup_missing = call_api(
        &mut router,
        alice_read.clone(),
        "case-reader",
        Method::POST,
        "/v1/records/cases/lookup",
        None,
        Some(json!({"selector": "by-code", "values": {"code": "C-NONE"}})),
    )
    .await;
    assert_eq!(lookup_hidden.status, lookup_missing.status);
    assert_eq!(lookup_hidden.body["code"], lookup_missing.body["code"]);

    // 5. Move case_a1 from unit_a1 -> unit_b1 (as admin).
    let moved = call_api(
        &mut router,
        admin.clone(),
        "org-admin",
        Method::PATCH,
        &format!("/v1/records/cases/{case_a1}"),
        Some(&case_a1_etag),
        Some(json!([{"op": "replace", "path": "/data/caseUnit", "value": unit_b1}])),
    )
    .await;
    assert_eq!(moved.status, StatusCode::OK, "move failed: {}", moved.body);

    // Current reads flip immediately: alice no longer sees case_a1; bob now does.
    let alice_after = call_api(
        &mut router,
        alice_read.clone(),
        "case-reader",
        Method::GET,
        &format!("/v1/records/cases/{case_a1}"),
        None,
        None,
    )
    .await;
    assert_eq!(alice_after.status, StatusCode::NOT_FOUND);
    let bob_after = call_api(
        &mut router,
        bob_read.clone(),
        "case-reader",
        Method::GET,
        &format!("/v1/records/cases/{case_a1}"),
        None,
        None,
    )
    .await;
    assert_eq!(bob_after.status, StatusCode::OK);

    // 6. History: revision 1 belongs to unit_a1, revision 2 belongs to unit_b1.
    let alice_revs = call_api(
        &mut router,
        alice_read.clone(),
        "case-reader",
        Method::GET,
        &format!("/v1/records/cases/{case_a1}/revisions"),
        None,
        None,
    )
    .await;
    assert_eq!(alice_revs.status, StatusCode::OK, "{}", alice_revs.body);
    let alice_rev_items = alice_revs.body["items"]
        .as_array()
        .unwrap_or_else(|| panic!("missing items in {}", alice_revs.body));
    let alice_rev_nums: Vec<String> = alice_rev_items
        .iter()
        .map(|r| {
            r["revisionId"]
                .as_str()
                .unwrap_or_else(|| panic!("missing revisionId in {r}"))
                .to_owned()
        })
        .collect();
    assert_eq!(
        alice_rev_nums,
        vec!["1"],
        "alice must keep reading rev 1 only"
    );

    let bob_revs = call_api(
        &mut router,
        bob_read.clone(),
        "case-reader",
        Method::GET,
        &format!("/v1/records/cases/{case_a1}/revisions"),
        None,
        None,
    )
    .await;
    assert_eq!(bob_revs.status, StatusCode::OK, "{}", bob_revs.body);
    let bob_rev_items = bob_revs.body["items"]
        .as_array()
        .unwrap_or_else(|| panic!("missing items in {}", bob_revs.body));
    let bob_rev_nums: Vec<String> = bob_rev_items
        .iter()
        .map(|r| {
            r["revisionId"]
                .as_str()
                .unwrap_or_else(|| panic!("missing revisionId in {r}"))
                .to_owned()
        })
        .collect();
    assert_eq!(bob_rev_nums, vec!["2"], "bob must see rev 2 only");

    // 7. History snapshot read (`:snapshot`) reflects current `within` reach.
    let alice_snap = call_api(
        &mut router,
        alice_read.clone(),
        "case-reader",
        Method::GET,
        "/v1/records/cases:snapshot?$count=true",
        None,
        None,
    )
    .await;
    assert_eq!(alice_snap.status, StatusCode::OK, "{}", alice_snap.body);
    assert_eq!(alice_snap.body["count"], json!(1), "{}", alice_snap.body);
    let bob_snap = call_api(
        &mut router,
        bob_read.clone(),
        "case-reader",
        Method::GET,
        "/v1/records/cases:snapshot?$count=true",
        None,
        None,
    )
    .await;
    assert_eq!(bob_snap.status, StatusCode::OK, "{}", bob_snap.body);
    assert_eq!(bob_snap.body["count"], json!(2), "{}", bob_snap.body);

    // 8. Live statistics read under caller's policies (alice sees 1, bob sees 2).
    let alice_stats = call_api(
        &mut router,
        alice_read.clone(),
        "case-reader",
        Method::GET,
        "/v1/statistics/case-counts:live?from=2026-01&to=2026-01",
        None,
        None,
    )
    .await;
    assert_eq!(alice_stats.status, StatusCode::OK, "{}", alice_stats.body);
    assert_eq!(
        alice_stats.body["tables"][0]["cells"][0]["value"],
        json!(1),
        "{}",
        alice_stats.body
    );

    let bob_stats = call_api(
        &mut router,
        bob_read.clone(),
        "case-reader",
        Method::GET,
        "/v1/statistics/case-counts:live?from=2026-01&to=2026-01",
        None,
        None,
    )
    .await;
    assert_eq!(bob_stats.status, StatusCode::OK, "{}", bob_stats.body);
    assert_eq!(
        bob_stats.body["tables"][0]["cells"][0]["value"],
        json!(2),
        "{}",
        bob_stats.body
    );

    // 8. Hierarchy-type `id` self-bound grant works read-only.
    let alice_units = call_api(
        &mut router,
        claims_for("alice", "unit:read"),
        "unit-reader",
        Method::GET,
        "/v1/records/org-units",
        None,
        None,
    )
    .await;
    assert_eq!(alice_units.status, StatusCode::OK, "{}", alice_units.body);
    let unit_ids: BTreeSet<String> = alice_units.body["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["recordId"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(unit_ids, BTreeSet::from([dept_a, unit_a1]));

    fixture.finish().await;
}

#[tokio::test]
async fn within_multifield_write_checks_each_changed_field_before_and_after() {
    let registry = compile_value(org_within_project());
    let admin = claims_for("admin-user", "org:admin");
    let fixture =
        client_http::ClientFixture::start_with_pool(registry, admin.clone(), 4, |m| m).await;
    let mut router = registry_breg::api::router(fixture.service());

    let (ministry, _) = create_record(
        &mut router,
        admin.clone(),
        "org-admin",
        "org-units",
        json!({"name": "Ministry"}),
    )
    .await;
    let (dept_a, _) = create_record(
        &mut router,
        admin.clone(),
        "org-admin",
        "org-units",
        json!({"name": "Dept A", "parentUnit": ministry}),
    )
    .await;
    let (unit_a1, _) = create_record(
        &mut router,
        admin.clone(),
        "org-admin",
        "org-units",
        json!({"name": "Unit A1", "parentUnit": dept_a}),
    )
    .await;
    let (dept_b, _) = create_record(
        &mut router,
        admin.clone(),
        "org-admin",
        "org-units",
        json!({"name": "Dept B", "parentUnit": ministry}),
    )
    .await;

    create_record(
        &mut router,
        admin.clone(),
        "org-admin",
        "unit-assignments",
        json!({"unit": dept_a, "subject": "alice", "active": true}),
    )
    .await;
    create_record(
        &mut router,
        admin.clone(),
        "org-admin",
        "unit-assignments",
        json!({"unit": ministry, "subject": "carol", "active": true}),
    )
    .await;

    let (dual_id, dual_etag) = create_record(
        &mut router,
        admin.clone(),
        "org-admin",
        "dual-cases",
        json!({"title": "Shared", "originUnit": dept_a, "assignedUnit": dept_b}),
    )
    .await;
    let alice = claims_for("alice", "dual:write");
    let carol = claims_for("carol", "dual:write");

    // 1. Any-of admits reading when only originUnit is in alice's reach.
    let read = call_api(
        &mut router,
        alice.clone(),
        "dual-editor",
        Method::GET,
        &format!("/v1/records/dual-cases/{dual_id}"),
        None,
        None,
    )
    .await;
    assert_eq!(read.status, StatusCode::OK, "{}", read.body);
    let read_etag = read.etag.as_deref().unwrap_or(&dual_etag);

    // 2. Patching an unrelated field succeeds.
    let p_title = call_api(
        &mut router,
        alice.clone(),
        "dual-editor",
        Method::PATCH,
        &format!("/v1/records/dual-cases/{dual_id}"),
        Some(read_etag),
        Some(json!([{"op": "replace", "path": "/data/title", "value": "Renamed"}])),
    )
    .await;
    assert_eq!(
        p_title.status,
        StatusCode::OK,
        "dual_etag={dual_etag} read_etag={read_etag} body={}",
        p_title.body
    );
    let etag2 = p_title.etag.expect("etag2");

    // 3. Patching originUnit inside reach (dept_a -> unit_a1) succeeds.
    let p_origin_in = call_api(
        &mut router,
        alice.clone(),
        "dual-editor",
        Method::PATCH,
        &format!("/v1/records/dual-cases/{dual_id}"),
        Some(&etag2),
        Some(json!([{"op": "replace", "path": "/data/originUnit", "value": unit_a1}])),
    )
    .await;
    assert_eq!(p_origin_in.status, StatusCode::OK, "{}", p_origin_in.body);
    let etag3 = p_origin_in.etag.expect("etag3");

    // 4. Patching originUnit out of reach (unit_a1 -> dept_b) is refused (403).
    let p_origin_out = call_api(
        &mut router,
        alice.clone(),
        "dual-editor",
        Method::PATCH,
        &format!("/v1/records/dual-cases/{dual_id}"),
        Some(&etag3),
        Some(json!([{"op": "replace", "path": "/data/originUnit", "value": dept_b}])),
    )
    .await;
    assert_eq!(
        p_origin_out.status,
        StatusCode::FORBIDDEN,
        "{}",
        p_origin_out.body
    );

    // 5. Patching assignedUnit whose old value (dept_b) is outside alice's reach is refused (403).
    let p_assigned = call_api(
        &mut router,
        alice.clone(),
        "dual-editor",
        Method::PATCH,
        &format!("/v1/records/dual-cases/{dual_id}"),
        Some(&etag3),
        Some(json!([{"op": "replace", "path": "/data/assignedUnit", "value": dept_a}])),
    )
    .await;
    assert_eq!(
        p_assigned.status,
        StatusCode::FORBIDDEN,
        "{}",
        p_assigned.body
    );

    // 6. Carol (holding ministry above both) can move assignedUnit dept_b -> dept_a.
    let carol_read = call_api(
        &mut router,
        carol.clone(),
        "dual-editor",
        Method::GET,
        &format!("/v1/records/dual-cases/{dual_id}"),
        None,
        None,
    )
    .await;
    assert_eq!(carol_read.status, StatusCode::OK, "{}", carol_read.body);
    let carol_etag = carol_read.etag.expect("carol etag");
    let p_carol = call_api(
        &mut router,
        carol,
        "dual-editor",
        Method::PATCH,
        &format!("/v1/records/dual-cases/{dual_id}"),
        Some(&carol_etag),
        Some(json!([{"op": "replace", "path": "/data/assignedUnit", "value": dept_a}])),
    )
    .await;
    assert_eq!(p_carol.status, StatusCode::OK, "{}", p_carol.body);

    fixture.finish().await;
}

#[tokio::test]
async fn within_cooperative_member_groups_generality() {
    let registry = compile_value(coop_project());
    let admin = claims_for("coop-admin-user", "coop:admin");
    let fixture =
        client_http::ClientFixture::start_with_pool(registry, admin.clone(), 4, |m| m).await;
    let mut router = registry_breg::api::router(fixture.service());

    let (coop, _) = create_record(
        &mut router,
        admin.clone(),
        "coop-admin",
        "coop-nodes",
        json!({"name": "North Cooperative"}),
    )
    .await;
    let (g1, _) = create_record(
        &mut router,
        admin.clone(),
        "coop-admin",
        "coop-nodes",
        json!({"name": "Group 1", "parentNode": coop}),
    )
    .await;
    let (g2, _) = create_record(
        &mut router,
        admin.clone(),
        "coop-admin",
        "coop-nodes",
        json!({"name": "Group 2", "parentNode": coop}),
    )
    .await;

    create_record(
        &mut router,
        admin.clone(),
        "coop-admin",
        "group-assignments",
        json!({"node": coop, "memberId": "manager", "active": true}),
    )
    .await;
    create_record(
        &mut router,
        admin.clone(),
        "coop-admin",
        "group-assignments",
        json!({"node": g1, "memberId": "lead-1", "active": true}),
    )
    .await;

    create_record(
        &mut router,
        admin.clone(),
        "coop-admin",
        "harvest-lots",
        json!({"label": "Lot 1", "groupNode": g1}),
    )
    .await;
    create_record(
        &mut router,
        admin.clone(),
        "coop-admin",
        "harvest-lots",
        json!({"label": "Lot 2", "groupNode": g2}),
    )
    .await;

    let manager_list = call_api(
        &mut router,
        claims_for("manager", "lot:read"),
        "lot-reader",
        Method::GET,
        "/v1/records/harvest-lots?$count=true",
        None,
        None,
    )
    .await;
    assert_eq!(manager_list.status, StatusCode::OK, "{}", manager_list.body);
    assert_eq!(manager_list.body["count"], json!(2));

    let lead_list = call_api(
        &mut router,
        claims_for("lead-1", "lot:read"),
        "lot-reader",
        Method::GET,
        "/v1/records/harvest-lots?$count=true",
        None,
        None,
    )
    .await;
    assert_eq!(lead_list.status, StatusCode::OK, "{}", lead_list.body);
    assert_eq!(lead_list.body["count"], json!(1));

    fixture.finish().await;
}

fn plan_uses_index_on(plan: &Value, index_name: &str) -> bool {
    let node_type = plan["Node Type"].as_str().unwrap_or("");
    if matches!(
        node_type,
        "Index Scan" | "Index Only Scan" | "Bitmap Index Scan"
    ) && plan["Index Name"].as_str() == Some(index_name)
    {
        return true;
    }
    plan["Plans"].as_array().is_some_and(|children| {
        children
            .iter()
            .any(|child| plan_uses_index_on(child, index_name))
    })
}

fn plan_has_seq_scan_on(plan: &Value, table_name: &str) -> bool {
    if plan["Node Type"].as_str() == Some("Seq Scan")
        && plan["Relation Name"].as_str() == Some(table_name)
    {
        return true;
    }
    plan["Plans"].as_array().is_some_and(|children| {
        children
            .iter()
            .any(|child| plan_has_seq_scan_on(child, table_name))
    })
}

#[tokio::test]
async fn within_million_row_plan_uses_boundary_index() {
    let registry = compile_value(org_within_project());
    let mut temp = TestDatabase::create(2).await;
    let (mig, mig_task) = temp.connect_migration().await;
    temp.provision_policy_roles(&registry).await;
    registry_breg::postgres::install_compiled_schema(&mig, &registry, &temp.runtime_role)
        .await
        .expect("schema installs");
    drop(mig);
    mig_task.abort();

    let org_entity = &registry.entities()["org-unit"];
    let assign_entity = &registry.entities()["unit-assignment"];
    let case_entity = &registry.entities()["case-record"];
    let org_table = &org_entity.physical_table;
    let org_name_col = &org_entity.fields["name"].physical_name;
    let org_parent_col = &org_entity.fields["parent-unit"].physical_name;
    let assign_table = &assign_entity.physical_table;
    let assign_unit_col = &assign_entity.fields["unit"].physical_name;
    let assign_subj_col = &assign_entity.fields["subject"].physical_name;
    let assign_active_col = &assign_entity.fields["active"].physical_name;
    let case_table = &case_entity.physical_table;
    let case_code_col = &case_entity.fields["code"].physical_name;
    let case_title_col = &case_entity.fields["title"].physical_name;
    let case_unit_col = &case_entity.fields["case-unit"].physical_name;
    let case_date_col = &case_entity.fields["recorded-on"].physical_name;
    let case_active_col = &case_entity.fields["active"].physical_name;

    let boundary_index: String = temp
        .admin
        .query_one(
            "SELECT indexname FROM pg_catalog.pg_indexes \
             WHERE schemaname = 'registry_data' AND tablename = $1 AND indexdef LIKE '%' || $2 || '%'",
            &[case_table, case_unit_col],
        )
        .await
        .expect("boundary index exists in pg_indexes")
        .get(0);

    // 1 root -> 10 high nodes -> 100 low nodes.
    let pkg_rev = registry.revision();
    let root_id = Uuid::new_v4();
    temp.admin
        .execute(
            &format!("INSERT INTO registry_data.\"{org_table}\" (record_id, record_revision, record_lifecycle, active_package_revision, \"{org_name_col}\", \"{org_parent_col}\") VALUES ($1, 1, 'active', $2, 'root', NULL)"),
            &[&root_id, &pkg_rev],
        )
        .await
        .expect("insert root");

    let mut high_ids = Vec::with_capacity(10);
    for h in 0..10 {
        let id = Uuid::new_v4();
        temp.admin
            .execute(
                &format!("INSERT INTO registry_data.\"{org_table}\" (record_id, record_revision, record_lifecycle, active_package_revision, \"{org_name_col}\", \"{org_parent_col}\") VALUES ($1, 1, 'active', $2, $3, $4)"),
                &[&id, &pkg_rev, &format!("high-{h}"), &root_id],
            )
            .await
            .expect("insert high");
        high_ids.push(id);
    }
    let mut low_ids = Vec::with_capacity(100);
    for l in 0..100 {
        let id = Uuid::new_v4();
        let parent = high_ids[l / 10];
        temp.admin
            .execute(
                &format!("INSERT INTO registry_data.\"{org_table}\" (record_id, record_revision, record_lifecycle, active_package_revision, \"{org_name_col}\", \"{org_parent_col}\") VALUES ($1, 1, 'active', $2, $3, $4)"),
                &[&id, &pkg_rev, &format!("low-{l}"), &parent],
            )
            .await
            .expect("insert low");
        low_ids.push(id);
    }
    let small_id = Uuid::new_v4();
    temp.admin
        .execute(
            &format!("INSERT INTO registry_data.\"{org_table}\" (record_id, record_revision, record_lifecycle, active_package_revision, \"{org_name_col}\", \"{org_parent_col}\") VALUES ($1, 1, 'active', $2, 'small', $3)"),
            &[&small_id, &pkg_rev, &root_id],
        )
        .await
        .expect("insert small");

    // Assign callers to the small unit, low[0], high[0], and root.
    for (subj, unit) in [
        ("small-caller", small_id),
        ("low-caller", low_ids[0]),
        ("high-caller", high_ids[0]),
        ("root-caller", root_id),
    ] {
        let aid = Uuid::new_v4();
        temp.admin
            .execute(
                &format!("INSERT INTO registry_data.\"{assign_table}\" (record_id, record_revision, record_lifecycle, active_package_revision, \"{assign_unit_col}\", \"{assign_subj_col}\", \"{assign_active_col}\") VALUES ($1, 1, 'active', $2, $3, $4, true)"),
                &[&aid, &pkg_rev, &unit, &subj],
            )
            .await
            .expect("insert assignment");
    }

    // Bulk seed 1,000,000 rows evenly across the 100 low nodes (10,000 each).
    temp.admin
        .execute(
            &format!(
                "INSERT INTO registry_data.\"{case_table}\" (record_id, record_revision, record_lifecycle, active_package_revision, \"{case_code_col}\", \"{case_title_col}\", \"{case_unit_col}\", \"{case_date_col}\", \"{case_active_col}\") \
                 SELECT gen_random_uuid(), 1, 'active', $2, 'C-' || g, 'T-' || g, ($1::uuid[])[1 + (g % 100)], DATE '2026-01-01', true \
                 FROM generate_series(1, 1000000) AS g"
            ),
            &[&low_ids, &pkg_rev],
        )
        .await
        .expect("bulk insert 1M rows");
    temp.admin
        .execute(
            &format!(
                "INSERT INTO registry_data.\"{case_table}\" (record_id, record_revision, record_lifecycle, active_package_revision, \"{case_code_col}\", \"{case_title_col}\", \"{case_unit_col}\", \"{case_date_col}\", \"{case_active_col}\") \
                 SELECT gen_random_uuid(), 1, 'active', $2, 'S-' || g, 'S-' || g, $1, DATE '2026-01-01', true \
                 FROM generate_series(1, 200) AS g"
            ),
            &[&small_id, &pkg_rev],
        )
        .await
        .expect("insert the small unit's rows");
    temp.admin
        .batch_execute(&format!("ANALYZE registry_data.\"{case_table}\""))
        .await
        .expect("analyze");

    let reach_fn: String = temp
        .admin
        .query_one(
            "SELECT substring(qual FROM 'within_[0-9a-f]{24}') FROM pg_catalog.pg_policies \
             WHERE schemaname = 'registry_data' AND tablename = $1 \
               AND qual LIKE '%case-reader%' AND qual LIKE '%within_%' LIMIT 1",
            &[case_table],
        )
        .await
        .expect("case-reader within policy exists")
        .get(0);
    let reader_role = registry_breg::postgres::policy_role_name(
        &temp.runtime_role,
        PolicyRoleKind::Record,
        "case-reader",
    );
    for (caller, expect_count, require_index) in [
        ("small-caller", 200_i64, true),
        ("low-caller", 10_000_i64, true),
        ("high-caller", 100_000_i64, true),
        ("root-caller", 1_000_200_i64, false),
    ] {
        let tx = temp.admin.transaction().await.expect("tx");
        tx.batch_execute(&format!(
            "SET LOCAL ROLE \"{}\"; \
             SELECT set_config('registry.access_profile', 'case-reader', true), \
                    set_config('registry.principal', '{caller}', true), \
                    set_config('registry.purpose', '', true), \
                    set_config('registry.active_package_revision', '{pkg_rev}', true), \
                    set_config('registry.row_boundaries', '[]', true)",
            reader_role.as_str()
        ))
        .await
        .expect("set context");
        let reach_rows = tx
            .query(
                &format!(
                    "SELECT r.node FROM registry_context.\"{reach_fn}\"() AS r(node) LIMIT 10001"
                ),
                &[],
            )
            .await
            .expect("reach query");
        let nodes: Vec<Uuid> = reach_rows.into_iter().map(|r| r.get(0)).collect();

        let count_sql = format!(
            "SELECT count(*)::bigint FROM registry_data.\"{case_table}\" AS base \
             WHERE base.record_lifecycle = 'active' AND base.\"{case_unit_col}\" = ANY($1::uuid[])"
        );
        let page_sql = format!(
            "SELECT base.record_id FROM registry_data.\"{case_table}\" AS base \
             WHERE base.record_lifecycle = 'active' AND base.\"{case_unit_col}\" = ANY($1::uuid[]) \
             ORDER BY base.record_id ASC LIMIT 25"
        );
        let actual: i64 = tx
            .query_one(&count_sql, &[&nodes])
            .await
            .expect("count")
            .get(0);
        assert_eq!(actual, expect_count, "caller={caller}");

        if require_index {
            let count_plan: Value = tx
                .query_one(&format!("EXPLAIN (FORMAT JSON) {count_sql}"), &[&nodes])
                .await
                .expect("explain count")
                .get(0);
            let page_plan: Value = tx
                .query_one(&format!("EXPLAIN (FORMAT JSON) {page_sql}"), &[&nodes])
                .await
                .expect("explain page")
                .get(0);
            assert!(
                plan_uses_index_on(&count_plan[0]["Plan"], &boundary_index),
                "{caller} count plan did not use {boundary_index}: {count_plan}"
            );
            assert!(
                !plan_has_seq_scan_on(&count_plan[0]["Plan"], case_table),
                "{caller} count plan seq-scanned {case_table}: {count_plan}"
            );
            assert!(
                !plan_has_seq_scan_on(&page_plan[0]["Plan"], case_table),
                "{caller} page plan seq-scanned {case_table}: {page_plan}"
            );
            let pkey_index = format!("{case_table}_pkey");
            // A first page in record order over 1% of the rows or more is
            // cheaper from the primary key: for 1% it reads about a third of
            // the pages that sorting every match reads.
            let page_indexed = if caller == "small-caller" {
                plan_uses_index_on(&page_plan[0]["Plan"], &boundary_index)
            } else {
                plan_uses_index_on(&page_plan[0]["Plan"], &boundary_index)
                    || plan_uses_index_on(&page_plan[0]["Plan"], &pkey_index)
            };
            assert!(
                page_indexed,
                "{caller} page plan did not use {boundary_index} (or {pkey_index}): {page_plan}"
            );
        }
        tx.rollback().await.expect("rollback");
    }
    temp.cleanup().await;
}

fn claims_with_program(subject: &str, scope: &str, program: &str) -> VerifiedRequestClaims {
    VerifiedRequestClaims::authenticated_with_actor_kind(
        "sub",
        subject,
        BTreeSet::from([scope.to_owned()]),
        None,
        std::collections::BTreeMap::from([(
            "program_code".to_owned(),
            registry_breg::api::VerifiedClaimValue::direct_string(program).expect("claim"),
        )]),
        registry_platform_oidc::ActorKind::Human,
    )
    .expect("claims")
}

fn move_project() -> Value {
    let mut project = org_within_project();
    project["recordTypes"]["unit-assignment"]["membership"]["profiles"] = json!([
        "case-reader",
        "case-editor",
        "dual-editor",
        "unit-reader",
        "case-mover",
        "dual-mover"
    ]);
    project["recordTypes"]["case-record"]["fields"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "id": "program",
            "type": "string",
            "maximumLength": 32,
            "required": true,
            "classification": "public"
        }));
    project["accessProfiles"]["org-admin"]["permissions"]["records"][2]["readableFields"]
        .as_array_mut()
        .unwrap()
        .push(json!("program"));
    project["accessProfiles"]["org-admin"]["permissions"]["records"][2]["writableFields"]
        .as_array_mut()
        .unwrap()
        .push(json!("program"));
    project["accessProfiles"]["case-reader"]["permissions"]["records"][0]["readableFields"]
        .as_array_mut()
        .unwrap()
        .push(json!("program"));
    project["actions"] = json!({
        "move-case": {
            "execution": {
                "mode": "proposal",
                "proposal": {
                    "review": {"type": "none"},
                    "application": {"mode": "manual"},
                    "retention": {"mode": "retain"}
                }
            },
            "inputs": [
                {"id": "case", "apiName": "case", "type": "reference", "target": "case-record", "required": true, "classification": "public"},
                {"id": "target-unit", "apiName": "targetUnit", "type": "reference", "target": "org-unit", "required": true, "classification": "internal"},
                {"id": "program", "apiName": "program", "type": "string", "maximumLength": 32, "required": true, "classification": "public"}
            ],
            "plan": {
                "type": "fixed",
                "effects": [{
                    "id": "patch-case",
                    "target": {"fromInput": "case"},
                    "operation": "patch",
                    "set": {
                        "case-unit": {"fromInput": "target-unit"},
                        "program": {"fromInput": "program"}
                    }
                }]
            }
        },
        "move-dual-case": {
            "execution": {
                "mode": "proposal",
                "proposal": {
                    "review": {"type": "none"},
                    "application": {"mode": "manual"},
                    "retention": {"mode": "retain"}
                }
            },
            "inputs": [
                {"id": "dual", "apiName": "dual", "type": "reference", "target": "dual-case", "required": true, "classification": "internal"},
                {"id": "target-origin", "apiName": "targetOrigin", "type": "reference", "target": "org-unit", "required": true, "classification": "internal"}
            ],
            "plan": {
                "type": "fixed",
                "effects": [{
                    "id": "patch-dual",
                    "target": {"fromInput": "dual"},
                    "operation": "patch",
                    "set": {
                        "origin-unit": {"fromInput": "target-origin"}
                    }
                }]
            }
        }
    });
    project["accessProfiles"]["case-mover"] = json!({
        "requiredScopes": ["case:move"],
        "principalClaim": "sub",
        "permissions": {
            "actions": [{
                "action": "move-case",
                "operations": ["start"],
                "targets": [
                    {
                        "recordType": "case-record",
                        "rowBoundaries": [
                            {"within": "org-unit", "fields": ["case-unit"], "membership": "unit-assignment"},
                            {"field": "program", "claim": "program_code", "operator": "equals"}
                        ]
                    },
                    {"recordType": "org-unit", "rowBoundaries": "unrestricted"}
                ]
            }],
            "proposals": [{
                "action": "move-case",
                "operations": ["get", "list", "submit", "apply"],
                "targets": [
                    {
                        "recordType": "case-record",
                        "rowBoundaries": [
                            {"within": "org-unit", "fields": ["case-unit"], "membership": "unit-assignment"},
                            {"field": "program", "claim": "program_code", "operator": "equals"}
                        ]
                    },
                    {"recordType": "org-unit", "rowBoundaries": "unrestricted"}
                ]
            }]
        }
    });
    project["accessProfiles"]["dual-mover"] = json!({
        "requiredScopes": ["dual:move"],
        "principalClaim": "sub",
        "permissions": {
            "actions": [{
                "action": "move-dual-case",
                "operations": ["start"],
                "targets": [
                    {
                        "recordType": "dual-case",
                        "rowBoundaries": [
                            {"within": "org-unit", "fields": ["origin-unit", "assigned-unit"], "membership": "unit-assignment"}
                        ]
                    },
                    {"recordType": "org-unit", "rowBoundaries": "unrestricted"}
                ]
            }],
            "proposals": [{
                "action": "move-dual-case",
                "operations": ["get", "list", "submit", "apply"],
                "targets": [
                    {
                        "recordType": "dual-case",
                        "rowBoundaries": [
                            {"within": "org-unit", "fields": ["origin-unit", "assigned-unit"], "membership": "unit-assignment"}
                        ]
                    },
                    {"recordType": "org-unit", "rowBoundaries": "unrestricted"}
                ]
            }]
        }
    });
    project
}

#[test]
fn automatic_apply_proposal_changing_within_field_is_refused_at_compile() {
    // 1. Fixed Patch `set` on a within field with automatic application -> refused.
    let mut fixed_auto = move_project();
    fixed_auto["actions"]["move-case"]["execution"]["proposal"]["application"] =
        json!({"mode": "automatic"});
    let codes = compile_error_codes(fixed_auto);
    assert!(
        codes.contains(&"breg.action.within-field-requires-manual-apply".to_owned()),
        "expected breg.action.within-field-requires-manual-apply for fixed set, got {codes:?}"
    );

    // 2. Fixed Patch `clear` on an optional within field with automatic application -> refused.
    let mut clear_auto = org_within_project();
    clear_auto["recordTypes"]["case-record"]["fields"][2]["required"] = json!(false);
    clear_auto["actions"] = json!({
        "clear-case-unit": {
            "execution": {
                "mode": "proposal",
                "proposal": {
                    "review": {"type": "none"},
                    "application": {"mode": "automatic"},
                    "retention": {"mode": "retain"}
                }
            },
            "inputs": [
                {"id": "case", "apiName": "case", "type": "reference", "target": "case-record", "required": true, "classification": "public"}
            ],
            "plan": {
                "type": "fixed",
                "effects": [{
                    "id": "clear-unit",
                    "target": {"fromInput": "case"},
                    "operation": "patch",
                    "clear": ["case-unit"]
                }]
            }
        }
    });
    let codes = compile_error_codes(clear_auto);
    assert!(
        codes.contains(&"breg.action.within-field-requires-manual-apply".to_owned()),
        "expected breg.action.within-field-requires-manual-apply for fixed clear, got {codes:?}"
    );

    // 3. Scripted Patch `writes` ceiling on a within field with automatic application -> refused.
    let mut scripted_auto = org_within_project();
    scripted_auto["actionPlans"] = json!({
        "move-fn": {
            "runtime": "rhai",
            "source": "plans/move.rhai",
            "entrypoint": "plan",
            "abi": "registry.action-plan/v1",
            "capabilities": []
        }
    });
    scripted_auto["actions"] = json!({
        "move-case-scripted": {
            "execution": {
                "mode": "proposal",
                "proposal": {
                    "review": {"type": "none"},
                    "application": {"mode": "automatic"},
                    "retention": {"mode": "retain"}
                }
            },
            "inputs": [
                {"id": "case", "apiName": "case", "type": "reference", "target": "case-record", "required": true, "classification": "public"},
                {"id": "target-unit", "apiName": "targetUnit", "type": "reference", "target": "org-unit", "required": true, "classification": "internal"}
            ],
            "plan": {
                "type": "scripted",
                "actionPlan": "move-fn",
                "inputs": ["case", "target-unit"],
                "writes": [{
                    "id": "case",
                    "target": {"fromInput": "case"},
                    "operation": "patch",
                    "fields": ["case-unit"]
                }]
            }
        }
    });
    let codes = compile_error_codes(scripted_auto);
    assert!(
        codes.contains(&"breg.action.within-field-requires-manual-apply".to_owned()),
        "expected breg.action.within-field-requires-manual-apply for scripted write, got {codes:?}"
    );

    // 4. Manual application compiles cleanly.
    let _ = compile_value(move_project());

    // 5. Immediate Action patching a within field still compiles cleanly.
    let mut immediate_move = org_within_project();
    immediate_move["actions"] = json!({
        "move-case-now": {
            "execution": {"mode": "immediate"},
            "inputs": [
                {"id": "case", "apiName": "case", "type": "reference", "target": "case-record", "required": true, "classification": "public"},
                {"id": "target-unit", "apiName": "targetUnit", "type": "reference", "target": "org-unit", "required": true, "classification": "internal"}
            ],
            "plan": {
                "type": "fixed",
                "effects": [{
                    "id": "patch-case",
                    "target": {"fromInput": "case"},
                    "operation": "patch",
                    "set": {"case-unit": {"fromInput": "target-unit"}}
                }]
            }
        }
    });
    immediate_move["accessProfiles"]["org-admin"]["permissions"]["actions"] = json!([{
        "action": "move-case-now",
        "operations": ["invoke"],
        "targets": [
            {"recordType": "case-record", "rowBoundaries": "unrestricted"},
            {"recordType": "org-unit", "rowBoundaries": "unrestricted"}
        ]
    }]);
    let _ = compile_value(immediate_move);

    // 6. Automatic-Apply Proposal patching only a non-within field still compiles cleanly.
    let mut auto_title = org_within_project();
    auto_title["actions"] = json!({
        "retitle-case": {
            "execution": {
                "mode": "proposal",
                "proposal": {
                    "review": {"type": "none"},
                    "application": {"mode": "automatic"},
                    "retention": {"mode": "retain"}
                }
            },
            "inputs": [
                {"id": "case", "apiName": "case", "type": "reference", "target": "case-record", "required": true, "classification": "public"},
                {"id": "title", "apiName": "title", "type": "string", "maximumLength": 64, "required": true, "classification": "public"}
            ],
            "plan": {
                "type": "fixed",
                "effects": [{
                    "id": "patch-title",
                    "target": {"fromInput": "case"},
                    "operation": "patch",
                    "set": {"title": {"fromInput": "title"}}
                }]
            }
        }
    });
    auto_title["accessProfiles"]["org-admin"]["permissions"]["actions"] = json!([{
        "action": "retitle-case",
        "operations": ["start"],
        "targets": [
            {"recordType": "case-record", "rowBoundaries": "unrestricted"}
        ]
    }]);
    auto_title["accessProfiles"]["org-admin"]["permissions"]["proposals"] = json!([{
        "action": "retitle-case",
        "operations": ["get", "list", "submit", "apply"],
        "targets": [
            {"recordType": "case-record", "rowBoundaries": "unrestricted"}
        ]
    }]);
    let _ = compile_value(auto_title);
}

#[tokio::test]
async fn manual_apply_move_proposal_requires_applier_above_both_ends() {
    let registry = compile_value(move_project());
    let admin = claims_for("admin-user", "org:admin");
    let fixture =
        client_http::ClientFixture::start_with_pool(registry, admin.clone(), 4, |m| m).await;
    let mut router = registry_breg::api::router(fixture.service());

    // Hierarchy: ministry -> (dept-a -> unit-a1, dept-b -> unit-b1, shared-unit)
    let (ministry, _) = create_record(
        &mut router,
        admin.clone(),
        "org-admin",
        "org-units",
        json!({"name": "Ministry"}),
    )
    .await;
    let (dept_a, _) = create_record(
        &mut router,
        admin.clone(),
        "org-admin",
        "org-units",
        json!({"name": "Dept A", "parentUnit": ministry}),
    )
    .await;
    let (unit_a1, _) = create_record(
        &mut router,
        admin.clone(),
        "org-admin",
        "org-units",
        json!({"name": "Unit A1", "parentUnit": dept_a}),
    )
    .await;
    let (dept_b, _) = create_record(
        &mut router,
        admin.clone(),
        "org-admin",
        "org-units",
        json!({"name": "Dept B", "parentUnit": ministry}),
    )
    .await;
    let (unit_b1, _) = create_record(
        &mut router,
        admin.clone(),
        "org-admin",
        "org-units",
        json!({"name": "Unit B1", "parentUnit": dept_b}),
    )
    .await;
    let (shared_unit, _) = create_record(
        &mut router,
        admin.clone(),
        "org-admin",
        "org-units",
        json!({"name": "Shared Unit", "parentUnit": ministry}),
    )
    .await;

    // Assignments: alice -> (dept-a, shared-unit), bob -> dept-b, director -> ministry
    for (subject, unit) in [
        ("alice", &dept_a),
        ("alice", &shared_unit),
        ("bob", &dept_b),
        ("director", &ministry),
    ] {
        create_record(
            &mut router,
            admin.clone(),
            "org-admin",
            "unit-assignments",
            json!({"unit": unit, "subject": subject, "active": true}),
        )
        .await;
    }

    // Seed case-record in unit-a1 with program = "alpha" (revision 1).
    let (case_id, _) = create_record(
        &mut router,
        admin.clone(),
        "org-admin",
        "cases",
        json!({
            "code": "M-1",
            "title": "Movable Case",
            "caseUnit": unit_a1,
            "recordedOn": "2026-06-01",
            "active": true,
            "program": "alpha"
        }),
    )
    .await;

    let alice_mover = claims_with_program("alice", "case:move", "alpha");
    let bob_mover = claims_with_program("bob", "case:move", "alpha");
    let director_mover = claims_with_program("director", "case:move", "alpha");
    let alice_reader = claims_for("alice", "case:read");
    let bob_reader = claims_for("bob", "case:read");

    // 1. bob (dept-b) cannot start a move on a unit-a1 record.
    let bob_start = call_api(
        &mut router,
        bob_mover.clone(),
        "case-mover",
        Method::POST,
        "/v1/actions/move-case/proposals",
        None,
        Some(json!({"input": {"case": case_id, "targetUnit": unit_b1, "program": "alpha"}})),
    )
    .await;
    assert!(
        matches!(
            bob_start.status,
            StatusCode::NOT_FOUND | StatusCode::FORBIDDEN | StatusCode::PRECONDITION_FAILED
        ),
        "bob start should be refused: {} {}",
        bob_start.status,
        bob_start.body
    );

    // 2. alice (dept-a, program_code = "alpha") cannot submit a move that violates
    //    the non-within claim boundary on the after-state (program = "beta").
    let bad_claim_start = call_api(
        &mut router,
        alice_mover.clone(),
        "case-mover",
        Method::POST,
        "/v1/actions/move-case/proposals",
        None,
        Some(json!({"input": {"case": case_id, "targetUnit": unit_b1, "program": "beta"}})),
    )
    .await;
    assert_eq!(
        bad_claim_start.status,
        StatusCode::CREATED,
        "{}",
        bad_claim_start.body
    );
    let bad_id = bad_claim_start.body["id"].as_str().unwrap().to_owned();
    let bad_etag = bad_claim_start.etag.expect("etag");
    let bad_submit = call_api(
        &mut router,
        alice_mover.clone(),
        "case-mover",
        Method::POST,
        &format!("/v1/proposals/{bad_id}/submit"),
        Some(&bad_etag),
        Some(json!({})),
    )
    .await;
    assert!(
        !bad_submit.status.is_success(),
        "submit violating non-within claim boundary must be refused: {} {}",
        bad_submit.status,
        bad_submit.body
    );

    // 3. alice (dept-a, program_code = "alpha") starts and submits unit-a1 -> unit-b1.
    let start = call_api(
        &mut router,
        alice_mover.clone(),
        "case-mover",
        Method::POST,
        "/v1/actions/move-case/proposals",
        None,
        Some(json!({"input": {"case": case_id, "targetUnit": unit_b1, "program": "alpha"}})),
    )
    .await;
    assert_eq!(start.status, StatusCode::CREATED, "{}", start.body);
    let prop_id = start.body["id"].as_str().unwrap().to_owned();
    let prop_etag = start.etag.expect("etag");

    let submit = call_api(
        &mut router,
        alice_mover.clone(),
        "case-mover",
        Method::POST,
        &format!("/v1/proposals/{prop_id}/submit"),
        Some(&prop_etag),
        Some(json!({})),
    )
    .await;
    assert_eq!(submit.status, StatusCode::OK, "{}", submit.body);
    let submit_etag = submit.etag.expect("submit etag");
    let submission_version = submit.body["submissionVersion"].as_u64().unwrap();
    let effect_digest = submit.body["effectDigest"].as_str().unwrap().to_owned();
    let apply_body = json!({
        "submissionVersion": submission_version,
        "effectDigest": effect_digest
    });

    // 4. alice (dept-a) cannot apply (new node unit-b1 is outside her reach).
    let alice_apply = call_api(
        &mut router,
        alice_mover.clone(),
        "case-mover",
        Method::POST,
        &format!("/v1/proposals/{prop_id}/apply"),
        Some(&submit_etag),
        Some(apply_body.clone()),
    )
    .await;
    assert!(
        !alice_apply.status.is_success(),
        "alice apply must be refused: {} {}",
        alice_apply.status,
        alice_apply.body
    );

    // 5. bob (dept-b) cannot apply (old node unit-a1 is outside his reach).
    let bob_get_prop = call_api(
        &mut router,
        bob_mover.clone(),
        "case-mover",
        Method::GET,
        &format!("/v1/proposals/{prop_id}"),
        None,
        None,
    )
    .await;
    assert_eq!(
        bob_get_prop.status,
        StatusCode::NOT_FOUND,
        "{}",
        bob_get_prop.body
    );
    let bob_apply = call_api(
        &mut router,
        bob_mover.clone(),
        "case-mover",
        Method::POST,
        &format!("/v1/proposals/{prop_id}/apply"),
        Some(&submit_etag),
        Some(apply_body.clone()),
    )
    .await;
    assert!(
        !bob_apply.status.is_success(),
        "bob apply must be refused: {} {}",
        bob_apply.status,
        bob_apply.body
    );

    // 6. director (ministry, above both ends) fetches the proposal for its own
    //    ETag and applies successfully.
    let director_get_prop = call_api(
        &mut router,
        director_mover.clone(),
        "case-mover",
        Method::GET,
        &format!("/v1/proposals/{prop_id}"),
        None,
        None,
    )
    .await;
    assert_eq!(
        director_get_prop.status,
        StatusCode::OK,
        "{}",
        director_get_prop.body
    );
    let director_etag = director_get_prop.etag.expect("director etag");
    let director_apply = call_api(
        &mut router,
        director_mover.clone(),
        "case-mover",
        Method::POST,
        &format!("/v1/proposals/{prop_id}/apply"),
        Some(&director_etag),
        Some(apply_body),
    )
    .await;
    assert_eq!(
        director_apply.status,
        StatusCode::OK,
        "submit={} alice_apply=({},{}) bob_apply=({},{}) director_apply={}",
        submit.body,
        alice_apply.status,
        alice_apply.body,
        bob_apply.status,
        bob_apply.body,
        director_apply.body
    );

    // 7. Post-move reads: bob sees current rev 2; alice gets 404 on current and still sees rev 1.
    let bob_get = call_api(
        &mut router,
        bob_reader.clone(),
        "case-reader",
        Method::GET,
        &format!("/v1/records/cases/{case_id}"),
        None,
        None,
    )
    .await;
    assert_eq!(bob_get.status, StatusCode::OK, "{}", bob_get.body);
    assert_eq!(
        bob_get.body["data"]["domainData"]["caseUnit"], unit_b1,
        "{}",
        bob_get.body
    );

    let alice_get = call_api(
        &mut router,
        alice_reader.clone(),
        "case-reader",
        Method::GET,
        &format!("/v1/records/cases/{case_id}"),
        None,
        None,
    )
    .await;
    assert_eq!(
        alice_get.status,
        StatusCode::NOT_FOUND,
        "{}",
        alice_get.body
    );

    let alice_revs = call_api(
        &mut router,
        alice_reader.clone(),
        "case-reader",
        Method::GET,
        &format!("/v1/records/cases/{case_id}/revisions"),
        None,
        None,
    )
    .await;
    assert_eq!(alice_revs.status, StatusCode::OK, "{}", alice_revs.body);
    let items = alice_revs.body["items"].as_array().expect("items");
    assert_eq!(items.len(), 1, "{}", alice_revs.body);
    assert_eq!(items[0]["revisionId"], "1");

    // 8. Multi-field within move: alice holds dept-a and shared-unit, record starts at
    //    (unit-a1, shared-unit) and moves origin-unit to unit-b1 while keeping
    //    assigned-unit = shared-unit. alice may Submit, MUST NOT Apply, director MAY Apply.
    let (dual_id, _) = create_record(
        &mut router,
        admin.clone(),
        "org-admin",
        "dual-cases",
        json!({"title": "Dual Move", "originUnit": unit_a1, "assignedUnit": shared_unit}),
    )
    .await;
    let alice_dual = claims_for("alice", "dual:move");
    let director_dual = claims_for("director", "dual:move");
    let dual_start = call_api(
        &mut router,
        alice_dual.clone(),
        "dual-mover",
        Method::POST,
        "/v1/actions/move-dual-case/proposals",
        None,
        Some(json!({"input": {"dual": dual_id, "targetOrigin": unit_b1}})),
    )
    .await;
    assert_eq!(
        dual_start.status,
        StatusCode::CREATED,
        "{}",
        dual_start.body
    );
    let dual_prop_id = dual_start.body["id"].as_str().unwrap().to_owned();
    let dual_etag = dual_start.etag.expect("dual etag");

    let dual_submit = call_api(
        &mut router,
        alice_dual.clone(),
        "dual-mover",
        Method::POST,
        &format!("/v1/proposals/{dual_prop_id}/submit"),
        Some(&dual_etag),
        Some(json!({})),
    )
    .await;
    assert_eq!(dual_submit.status, StatusCode::OK, "{}", dual_submit.body);
    let dual_submit_etag = dual_submit.etag.expect("dual submit etag");
    let dual_apply_body = json!({
        "submissionVersion": dual_submit.body["submissionVersion"].as_u64().unwrap(),
        "effectDigest": dual_submit.body["effectDigest"].as_str().unwrap()
    });

    let alice_dual_apply = call_api(
        &mut router,
        alice_dual,
        "dual-mover",
        Method::POST,
        &format!("/v1/proposals/{dual_prop_id}/apply"),
        Some(&dual_submit_etag),
        Some(dual_apply_body.clone()),
    )
    .await;
    assert!(
        !alice_dual_apply.status.is_success(),
        "alice must not apply multi-field move leaving origin-unit outside reach: {} {}",
        alice_dual_apply.status,
        alice_dual_apply.body
    );

    let director_dual_get = call_api(
        &mut router,
        director_dual.clone(),
        "dual-mover",
        Method::GET,
        &format!("/v1/proposals/{dual_prop_id}"),
        None,
        None,
    )
    .await;
    assert_eq!(
        director_dual_get.status,
        StatusCode::OK,
        "{}",
        director_dual_get.body
    );
    let director_dual_etag = director_dual_get.etag.expect("director dual etag");
    let director_dual_apply = call_api(
        &mut router,
        director_dual,
        "dual-mover",
        Method::POST,
        &format!("/v1/proposals/{dual_prop_id}/apply"),
        Some(&director_dual_etag),
        Some(dual_apply_body),
    )
    .await;
    assert_eq!(
        director_dual_apply.status,
        StatusCode::OK,
        "{}",
        director_dual_apply.body
    );

    fixture.finish().await;
}

/// Units `a` under `root` with `a1` below it, and `b` beside `a`. `alice` is
/// assigned `a` and `carol` is assigned `root`.
struct Units {
    root: String,
    a: String,
    a1: String,
    b: String,
}

async fn seed_units(router: &mut axum::Router, admin: &VerifiedRequestClaims) -> Units {
    let mut unit = async |name: &str, parent: Option<&str>| {
        let mut data = json!({"name": name});
        if let Some(parent) = parent {
            data["parentUnit"] = json!(parent);
        }
        create_record(router, admin.clone(), "org-admin", "org-units", data)
            .await
            .0
    };
    let root = unit("Root", None).await;
    let a = unit("A", Some(&root)).await;
    let a1 = unit("A1", Some(&a)).await;
    let b = unit("B", Some(&root)).await;
    for (subject, unit) in [("alice", &a), ("carol", &root)] {
        create_record(
            router,
            admin.clone(),
            "org-admin",
            "unit-assignments",
            json!({"unit": unit, "subject": subject, "active": true}),
        )
        .await;
    }
    Units { root, a, a1, b }
}

async fn create_dual(
    router: &mut axum::Router,
    admin: &VerifiedRequestClaims,
    origin: &str,
    assigned: &str,
) -> String {
    create_record(
        router,
        admin.clone(),
        "org-admin",
        "dual-cases",
        json!({"title": "Dual", "originUnit": origin, "assignedUnit": assigned}),
    )
    .await
    .0
}

/// [`move_project`] with immediate Actions that change the origin unit of a
/// dual case: one bounded within the caller's units and one unrestricted.
/// `dual-officer` also holds a bounded Record grant, `dual-clerk` holds the
/// bounded Action alone.
fn officer_project() -> Value {
    let mut project = move_project();
    project["recordTypes"]["unit-assignment"]["membership"]["profiles"]
        .as_array_mut()
        .unwrap()
        .extend([json!("dual-officer"), json!("dual-clerk")]);
    for id in ["reassign-dual-case", "transfer-dual-case"] {
        project["actions"][id] = json!({
            "execution": {"mode": "immediate"},
            "inputs": [
                {"id": "dual", "apiName": "dual", "type": "reference", "target": "dual-case", "required": true, "classification": "internal"},
                {"id": "target-origin", "apiName": "targetOrigin", "type": "reference", "target": "org-unit", "required": true, "classification": "internal"}
            ],
            "plan": {
                "type": "fixed",
                "effects": [{
                    "id": "patch-dual",
                    "target": {"fromInput": "dual"},
                    "operation": "patch",
                    "set": {"origin-unit": {"fromInput": "target-origin"}}
                }]
            }
        });
    }
    let within = json!([
        {"within": "org-unit", "fields": ["origin-unit", "assigned-unit"], "membership": "unit-assignment"}
    ]);
    let reassign = json!({
        "action": "reassign-dual-case",
        "operations": ["invoke"],
        "targets": [
            {"recordType": "dual-case", "rowBoundaries": within},
            {"recordType": "org-unit", "rowBoundaries": "unrestricted"}
        ],
        "results": ["patch-dual"]
    });
    project["accessProfiles"]["dual-clerk"] = json!({
        "requiredScopes": ["dual:clerk"],
        "principalClaim": "sub",
        "permissions": {"actions": [reassign]}
    });
    project["accessProfiles"]["dual-officer"] = json!({
        "requiredScopes": ["dual:officer"],
        "principalClaim": "sub",
        "permissions": {
            "records": [{
                "recordType": "dual-case",
                "operations": ["get", "patch"],
                "rowBoundaries": within,
                "readableFields": ["title", "origin-unit", "assigned-unit"],
                "writableFields": ["title"]
            }],
            "actions": [
                reassign,
                {
                    "action": "transfer-dual-case",
                    "operations": ["invoke"],
                    "targets": [
                        {"recordType": "dual-case", "rowBoundaries": "unrestricted"},
                        {"recordType": "org-unit", "rowBoundaries": "unrestricted"}
                    ],
                    "results": ["patch-dual"]
                }
            ]
        }
    });
    project
}

async fn set_origin_by_action(
    router: &mut axum::Router,
    claims: &VerifiedRequestClaims,
    profile: &str,
    action: &str,
    dual: &str,
    origin: &str,
) -> Reply {
    let conditions = call_api(
        router,
        claims.clone(),
        profile,
        Method::POST,
        &format!("/v1/actions/{action}/target-conditions"),
        None,
        Some(json!({"input": {"dual": dual}})),
    )
    .await;
    assert_eq!(conditions.status, StatusCode::OK, "{}", conditions.body);
    call_api(
        router,
        claims.clone(),
        profile,
        Method::POST,
        &format!("/v1/actions/{action}"),
        None,
        Some(json!({
            "input": {"dual": dual, "targetOrigin": origin},
            "preconditions": conditions.body["preconditions"]
        })),
    )
    .await
}

#[tokio::test]
async fn immediate_action_checks_each_changed_field_before_and_after() {
    let registry = compile_value(officer_project());
    let admin = claims_for("admin-user", "org:admin");
    let fixture =
        client_http::ClientFixture::start_with_pool(registry, admin.clone(), 4, |m| m).await;
    let mut router = registry_breg::api::router(fixture.service());
    let units = seed_units(&mut router, &admin).await;
    let origin_of = async |router: &mut axum::Router, dual: &str| {
        let read = call_api(
            router,
            admin.clone(),
            "org-admin",
            Method::GET,
            &format!("/v1/records/dual-cases/{dual}"),
            None,
            None,
        )
        .await;
        read.body["data"]["domainData"]["originUnit"]
            .as_str()
            .unwrap()
            .to_owned()
    };

    // The assigned unit admits alice to both cases. That does not let her take
    // a case out of, or send one to, a unit she does not hold, whether or not
    // her profile also holds a Record grant.
    for (profile, scope) in [
        ("dual-clerk", "dual:clerk"),
        ("dual-officer", "dual:officer"),
    ] {
        let alice = claims_for("alice", scope);
        let foreign = create_dual(&mut router, &admin, &units.b, &units.a).await;
        let own = create_dual(&mut router, &admin, &units.a, &units.a).await;
        for (dual, from, to, status) in [
            (&foreign, &units.b, &units.a1, StatusCode::FORBIDDEN),
            (&own, &units.a, &units.b, StatusCode::FORBIDDEN),
            (&own, &units.a, &units.a1, StatusCode::OK),
        ] {
            let reply =
                set_origin_by_action(&mut router, &alice, profile, "reassign-dual-case", dual, to)
                    .await;
            assert_eq!(reply.status, status, "{profile}: {}", reply.body);
            let expected = if status == StatusCode::OK { to } else { from };
            assert_eq!(&origin_of(&mut router, dual).await, expected, "{profile}");
        }
    }

    // An Action grant is its own authority: the bounded Record grant on the
    // same profile does not narrow an Action target declared unrestricted.
    let own = create_dual(&mut router, &admin, &units.a, &units.a).await;
    let transferred = set_origin_by_action(
        &mut router,
        &claims_for("alice", "dual:officer"),
        "dual-officer",
        "transfer-dual-case",
        &own,
        &units.b,
    )
    .await;
    assert_eq!(transferred.status, StatusCode::OK, "{}", transferred.body);
    assert_eq!(origin_of(&mut router, &own).await, units.b);

    fixture.finish().await;
}

/// A caller keeps the key of an Action whose record then leaves the caller's
/// units. Neither a repeat nor a receipt lookup releases the stored answer
/// until the record is back.
#[tokio::test]
async fn a_receipt_lookup_answers_like_a_repeated_action_after_the_record_left_the_area() {
    let registry = compile_value(officer_project());
    let admin = claims_for("admin-user", "org:admin");
    let fixture =
        client_http::ClientFixture::start_with_pool(registry, admin.clone(), 4, |m| m).await;
    let mut router = registry_breg::api::router(fixture.service());
    let units = seed_units(&mut router, &admin).await;
    let path = "/v1/actions/reassign-dual-case";
    for (profile, scope) in [
        ("dual-clerk", "dual:clerk"),
        ("dual-officer", "dual:officer"),
    ] {
        let alice = claims_for("alice", scope);
        let dual = create_dual(&mut router, &admin, &units.a, &units.a).await;
        let conditions = call_api(
            &mut router,
            alice.clone(),
            profile,
            Method::POST,
            &format!("{path}/target-conditions"),
            None,
            Some(json!({"input": {"dual": dual}})),
        )
        .await;
        assert_eq!(conditions.status, StatusCode::OK, "{}", conditions.body);
        let command = json!({
            "input": {"dual": dual, "targetOrigin": units.a1},
            "preconditions": conditions.body["preconditions"]
        });
        let lookup = json!({"lookupReceipt": command});
        let key = Uuid::new_v4().to_string();
        let send = async |router: &mut axum::Router, body: &Value| {
            let mut request = Request::builder()
                .method(Method::POST)
                .uri(format!("{path}?accessProfile={profile}"))
                .header("idempotency-key", &key)
                .header(ACCESS_REASON_HEADER, ACCESS_REASON_B64)
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .expect("request");
            request.extensions_mut().insert(alice.clone());
            let response = router.call(request).await.expect("router call");
            let status = response.status();
            let bytes = to_bytes(response.into_body(), usize::MAX)
                .await
                .expect("body");
            let body: Value = serde_json::from_slice(&bytes).expect("JSON answer");
            (status, body)
        };
        let move_to = async |router: &mut axum::Router, unit: &str| {
            for field in ["originUnit", "assignedUnit"] {
                let etag = read_dual(router, &admin, "org-admin", &dual).await.etag;
                let moved = call_api(
                    router,
                    admin.clone(),
                    "org-admin",
                    Method::PATCH,
                    &format!("/v1/records/dual-cases/{dual}"),
                    etag.as_deref(),
                    Some(json!([
                        {"op": "replace", "path": format!("/data/{field}"), "value": unit}
                    ])),
                )
                .await;
                assert_eq!(moved.status, StatusCode::OK, "{field}: {}", moved.body);
            }
        };

        let applied = send(&mut router, &command).await;
        assert_eq!(applied.0, StatusCode::OK, "{profile}: {}", applied.1);
        assert_eq!(send(&mut router, &lookup).await, applied, "{profile}");

        move_to(&mut router, &units.b).await;
        for body in [&command, &lookup] {
            let (status, answer) = send(&mut router, body).await;
            assert_eq!(
                status,
                StatusCode::PRECONDITION_FAILED,
                "{profile}: {answer}"
            );
            assert_eq!(answer["code"], "precondition.failed", "{profile}");
            assert!(answer.get("results").is_none(), "{profile}: {answer}");
        }

        move_to(&mut router, &units.a).await;
        for body in [&command, &lookup] {
            assert_eq!(send(&mut router, body).await, applied, "{profile}");
        }
    }
    fixture.finish().await;
}

/// Set one unit field of a record as `alice`, past every service check. The
/// test connection owns the tables, so no row policy applies and only the row
/// trigger can answer.
async fn write_past_the_service(
    fixture: &mut client_http::ClientFixture,
    (profile, action, proposal): (&str, &str, &str),
    update: &str,
    unit: Option<&String>,
    record: &String,
) -> Result<u64, tokio_postgres::Error> {
    let transaction = fixture.database.admin.transaction().await.unwrap();
    transaction
        .execute(
            "SELECT set_config('registry.principal', 'alice', true),
                    set_config('registry.access_profile', $1, true),
                    set_config('registry.immediate_action_target_context', $2, true),
                    set_config('registry.proposal_target_context', $3, true)",
            &[&profile, &action, &proposal],
        )
        .await
        .unwrap();
    let result = transaction.execute(update, &[&unit, record]).await;
    transaction.rollback().await.unwrap();
    result
}

fn assert_refused_by_the_row_trigger(result: Result<u64, tokio_postgres::Error>, case: &str) {
    let error = result.expect_err(&format!("{case} must be refused"));
    let error = error.as_db_error().expect("a database refusal");
    assert_eq!(error.code().code(), "42501", "{case}: {error}");
    assert!(
        error
            .constraint()
            .is_some_and(|name| name.starts_with("breg_within_write_")),
        "{case}: {error}"
    );
}

#[tokio::test]
async fn database_alone_refuses_a_changed_field_outside_reach_for_every_write_path() {
    let registry = compile_value(officer_project());
    let admin = claims_for("admin-user", "org:admin");
    let mut fixture =
        client_http::ClientFixture::start_with_pool(registry, admin.clone(), 4, |m| m).await;
    let mut router = registry_breg::api::router(fixture.service());
    let units = seed_units(&mut router, &admin).await;
    let foreign = create_dual(&mut router, &admin, &units.b, &units.a).await;
    let own = create_dual(&mut router, &admin, &units.a, &units.a).await;

    let entity = &fixture.registry.entities()["dual-case"];
    let update = format!(
        "UPDATE registry_data.\"{}\" SET \"{}\" = $1::text::uuid WHERE record_id = $2::text::uuid",
        entity.physical_table, entity.fields["origin-unit"].physical_name
    );
    let action = json!({
        "actionId": "reassign-dual-case", "selectedAccessProfile": "dual-clerk",
        "targetEntityId": "dual-case", "operation": "patch"
    })
    .to_string();
    let proposal = json!({
        "actionId": "move-dual-case", "selectedAccessProfile": "dual-mover",
        "targetEntityId": "dual-case", "operation": "patch",
        "phase": "application", "authorityOperation": "apply"
    })
    .to_string();
    for (path, profile, action, proposal) in [
        ("direct", "dual-editor", "", ""),
        ("action", "dual-clerk", action.as_str(), ""),
        ("proposal", "dual-mover", "", proposal.as_str()),
    ] {
        for (case, record, origin, allowed) in [
            ("before", &foreign, Some(&units.a1), false),
            ("after", &own, Some(&units.b), false),
            ("cleared", &own, None, false),
            ("held", &own, Some(&units.a1), true),
        ] {
            let authority = (profile, action, proposal);
            let result =
                write_past_the_service(&mut fixture, authority, &update, origin, record).await;
            if allowed {
                assert_eq!(result.expect("both ends are held"), 1, "{path} {case}");
            } else {
                assert_refused_by_the_row_trigger(result, &format!("{path} {case}"));
            }
        }
    }

    fixture.finish().await;
}

/// `case-officer` may edit any case directly, and holds an immediate Action
/// and a Proposal that move a case only within the caller's units.
fn wider_direct_grant_project() -> Value {
    let mut project = org_within_project();
    project["recordTypes"]["unit-assignment"]["membership"]["profiles"]
        .as_array_mut()
        .unwrap()
        .push(json!("case-officer"));
    for (id, execution) in [
        ("reassign-case", json!({"mode": "immediate"})),
        (
            "propose-case-move",
            json!({"mode": "proposal", "proposal": {
                "review": {"type": "none"},
                "application": {"mode": "manual"},
                "retention": {"mode": "retain"}
            }}),
        ),
    ] {
        project["actions"][id] = json!({
            "execution": execution,
            "inputs": [
                {"id": "case", "apiName": "case", "type": "reference", "target": "case-record", "required": true, "classification": "public"},
                {"id": "target-unit", "apiName": "targetUnit", "type": "reference", "target": "org-unit", "required": true, "classification": "internal"}
            ],
            "plan": {
                "type": "fixed",
                "effects": [{
                    "id": "patch-case",
                    "target": {"fromInput": "case"},
                    "operation": "patch",
                    "set": {"case-unit": {"fromInput": "target-unit"}}
                }]
            }
        });
    }
    let targets = json!([
        {"recordType": "case-record", "rowBoundaries": [
            {"within": "org-unit", "fields": ["case-unit"], "membership": "unit-assignment"}
        ]},
        {"recordType": "org-unit", "rowBoundaries": "unrestricted"}
    ]);
    project["accessProfiles"]["case-officer"] = json!({
        "requiredScopes": ["case:officer"],
        "principalClaim": "sub",
        "permissions": {
            "records": [
                {
                    "recordType": "org-unit",
                    "operations": ["reference"],
                    "rowBoundaries": "unrestricted"
                },
                {
                    "recordType": "case-record",
                    "operations": ["get", "patch"],
                    "rowBoundaries": "unrestricted",
                    "readableFields": ["code", "title", "case-unit"],
                    "writableFields": ["title", "case-unit"]
                }
            ],
            "actions": [
                {
                    "action": "reassign-case",
                    "operations": ["invoke"],
                    "targets": targets,
                    "results": ["patch-case"]
                },
                {"action": "propose-case-move", "operations": ["start"], "targets": targets}
            ],
            "proposals": [{
                "action": "propose-case-move",
                "operations": ["get", "submit", "apply"],
                "readableInputs": ["case", "target-unit"],
                "targets": targets
            }]
        }
    });
    project
}

#[tokio::test]
async fn a_wider_direct_grant_does_not_widen_an_action_or_a_proposal_in_the_database() {
    let registry = compile_value(wider_direct_grant_project());
    let admin = claims_for("admin-user", "org:admin");
    let mut fixture =
        client_http::ClientFixture::start_with_pool(registry, admin.clone(), 4, |m| m).await;
    let mut router = registry_breg::api::router(fixture.service());
    let units = seed_units(&mut router, &admin).await;
    let mut cases = Vec::new();
    for (code, unit) in [("held", &units.a), ("foreign", &units.b)] {
        cases.push(
            create_record(
                &mut router,
                admin.clone(),
                "org-admin",
                "cases",
                json!({
                    "code": code, "title": code, "caseUnit": unit,
                    "recordedOn": "2026-01-15", "active": true
                }),
            )
            .await
            .0,
        );
    }
    let (held, foreign) = (&cases[0], &cases[1]);

    let entity = &fixture.registry.entities()["case-record"];
    let update = format!(
        "UPDATE registry_data.\"{}\" SET \"{}\" = $1::text::uuid WHERE record_id = $2::text::uuid",
        entity.physical_table, entity.fields["case-unit"].physical_name
    );
    let action = json!({
        "actionId": "reassign-case", "selectedAccessProfile": "case-officer",
        "targetEntityId": "case-record", "operation": "patch"
    })
    .to_string();
    let proposal = json!({
        "actionId": "propose-case-move", "selectedAccessProfile": "case-officer",
        "targetEntityId": "case-record", "operation": "patch",
        "phase": "application", "authorityOperation": "apply"
    })
    .to_string();
    // No row policy applies to this connection, so only the trigger holds the
    // Action and the Proposal to their one listed field.
    for (path, action, proposal) in [
        ("action", action.as_str(), ""),
        ("proposal", "", proposal.as_str()),
    ] {
        let authority = ("case-officer", action, proposal);
        for (case, record, unit) in [("before", foreign, &units.a1), ("after", held, &units.b)] {
            let result =
                write_past_the_service(&mut fixture, authority, &update, Some(unit), record).await;
            assert_refused_by_the_row_trigger(result, &format!("{path} {case}"));
        }
        let within =
            write_past_the_service(&mut fixture, authority, &update, Some(&units.a1), held).await;
        assert_eq!(within.expect("both ends are held"), 1, "{path}");
    }
    let direct = write_past_the_service(
        &mut fixture,
        ("case-officer", "", ""),
        &update,
        Some(&units.b),
        held,
    )
    .await;
    assert_eq!(direct.expect("the direct grant is unrestricted"), 1);

    fixture.finish().await;
}

/// Start answers with the input only when the profile's own Proposal read
/// admits the draft. A read its area refuses withholds the input, and the
/// rest of the answer and the commit still run as the service.
#[tokio::test]
async fn a_start_outside_the_proposal_read_area_answers_without_the_input() {
    let mut project = wider_direct_grant_project();
    let start = project["accessProfiles"]["case-officer"]["permissions"]["actions"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|grant| grant["action"] == "propose-case-move")
        .unwrap();
    start["targets"][0]["rowBoundaries"] = json!("unrestricted");
    let registry = compile_value(project);
    let admin = claims_for("admin-user", "org:admin");
    let fixture =
        client_http::ClientFixture::start_with_pool(registry, admin.clone(), 4, |m| m).await;
    let mut router = registry_breg::api::router(fixture.service());
    let units = seed_units(&mut router, &admin).await;
    let officer = claims_for("alice", "case:officer");
    for (code, unit, readable) in [("held", &units.a, true), ("foreign", &units.b, false)] {
        let (case, _) = create_record(
            &mut router,
            admin.clone(),
            "org-admin",
            "cases",
            json!({
                "code": code, "title": code, "caseUnit": unit,
                "recordedOn": "2026-01-15", "active": true
            }),
        )
        .await;
        let started = call_api(
            &mut router,
            officer.clone(),
            "case-officer",
            Method::POST,
            "/v1/actions/propose-case-move/proposals",
            None,
            Some(json!({"input": {"case": case, "targetUnit": units.a1}})),
        )
        .await;
        assert_eq!(
            started.status,
            StatusCode::CREATED,
            "{code}: {}",
            started.body
        );
        assert_eq!(
            started.body.get("input").is_some(),
            readable,
            "{code}: {}",
            started.body
        );
        let read = call_api(
            &mut router,
            officer.clone(),
            "case-officer",
            Method::GET,
            &format!("/v1/proposals/{}", started.body["id"].as_str().unwrap()),
            None,
            None,
        )
        .await;
        let expected = if readable {
            StatusCode::OK
        } else {
            StatusCode::NOT_FOUND
        };
        assert_eq!(read.status, expected, "{code}: {}", read.body);
    }

    fixture.finish().await;
}

/// The service names one policy role for each write path, and the row policies
/// of that role alone decide. With the settings that admit both the direct
/// grant and the Action, the wider direct grant reaches every case under its
/// Record role and lends nothing to the Action role, and no other role reaches
/// a row.
#[tokio::test]
async fn each_policy_role_reaches_only_what_its_own_grant_admits() {
    let registry = compile_value(wider_direct_grant_project());
    let admin = claims_for("admin-user", "org:admin");
    let fixture =
        client_http::ClientFixture::start_with_pool(registry, admin.clone(), 4, |m| m).await;
    let mut router = registry_breg::api::router(fixture.service());
    let units = seed_units(&mut router, &admin).await;
    let mut cases = Vec::new();
    for (code, unit) in [("held", &units.a), ("foreign", &units.b)] {
        cases.push(
            create_record(
                &mut router,
                admin.clone(),
                "org-admin",
                "cases",
                json!({
                    "code": code, "title": code, "caseUnit": unit,
                    "recordedOn": "2026-01-15", "active": true
                }),
            )
            .await
            .0,
        );
    }
    let (held, foreign) = (&cases[0], &cases[1]);

    let public_permissive: Vec<String> = fixture
        .database
        .admin
        .query(
            "SELECT tablename || '.' || policyname FROM pg_catalog.pg_policies
              WHERE schemaname = 'registry_data' AND permissive = 'PERMISSIVE'
                AND 'public' = ANY(roles)",
            &[],
        )
        .await
        .unwrap()
        .iter()
        .map(|row| row.get(0))
        .collect();
    assert_eq!(public_permissive, Vec::<String>::new());

    let entity = &fixture.registry.entities()["case-record"];
    let table = &entity.physical_table;
    let unit_column = &entity.fields["case-unit"].physical_name;
    let action = fixture
        .registry
        .actions()
        .actions
        .iter()
        .find(|action| action.id == "reassign-case")
        .unwrap();
    let action_context = |record: &str| {
        json!({
            "version": 1,
            "actionId": action.id,
            "contractFingerprint": action.definition_revision,
            "activePackageRevision": fixture.identity.activation_id,
            "selectedAccessProfile": "case-officer",
            "principal": "alice",
            "purpose": null,
            "effectIds": ["patch-case"],
            "applicationId": Uuid::new_v4().to_string(),
            "targetEntityId": "case-record",
            "targetRecordId": record,
            "operation": "patch",
            "fields": ["case-unit"],
            "expectedRevision": 1,
            "lockOnly": false,
            "targetRowBoundaries": []
        })
        .to_string()
    };
    let role = |kind, profile: &str| {
        registry_breg::postgres::policy_role_name(&fixture.database.runtime_role, kind, profile)
            .as_str()
            .to_owned()
    };
    let login = "none".to_owned();
    let record_role = role(PolicyRoleKind::Record, "case-officer");
    let action_role = role(PolicyRoleKind::Action, "case-officer");
    let proposal_role = role(PolicyRoleKind::Proposal, "case-officer");
    let other_role = role(PolicyRoleKind::Record, "case-reader");

    let mut client = fixture.pool.get_for_test().await.unwrap();
    let transaction = client.transaction().await.unwrap();
    transaction
        .execute(
            "SELECT set_config('registry.principal', 'alice', true),
                    set_config('registry.access_profile', 'case-officer', true),
                    set_config('registry.row_boundaries', '[]', true),
                    set_config('registry.active_package_revision', $1, true)",
            &[&fixture.identity.activation_id],
        )
        .await
        .unwrap();
    for (name, role, reaches_held, reaches_foreign) in [
        ("record", &record_role, true, true),
        ("action", &action_role, true, false),
        ("proposal", &proposal_role, false, false),
        ("another profile's record", &other_role, false, false),
        ("login", &login, false, false),
    ] {
        for (record, reached) in [(held, reaches_held), (foreign, reaches_foreign)] {
            transaction
                .execute(
                    "SELECT set_config('registry.immediate_action_target_context', $1, true),
                            set_config('role', $2, true)",
                    &[&action_context(record), role],
                )
                .await
                .unwrap();
            let visible: i64 = transaction
                .query_one(
                    &format!(
                        "SELECT count(*) FROM registry_data.\"{table}\"
                          WHERE record_id = $1::text::uuid"
                    ),
                    &[record],
                )
                .await
                .unwrap()
                .get(0);
            assert_eq!(visible == 1, reached, "{name} role, record {record}");
        }
    }

    let update = format!(
        "UPDATE registry_data.\"{table}\" SET \"{unit_column}\" = $1::text::uuid
          WHERE record_id = $2::text::uuid"
    );
    transaction
        .execute(
            "SELECT set_config('registry.immediate_action_target_context', $1, true),
                    set_config('role', $2, true)",
            &[&action_context(foreign), &action_role],
        )
        .await
        .unwrap();
    assert_eq!(
        transaction
            .execute(&update, &[&units.a1, foreign])
            .await
            .unwrap(),
        0,
        "the Action role reaches no case outside the caller's units"
    );
    transaction
        .execute(
            "SELECT set_config('registry.immediate_action_target_context', $1, true)",
            &[&action_context(held)],
        )
        .await
        .unwrap();
    transaction.batch_execute("SAVEPOINT held").await.unwrap();
    assert_eq!(
        transaction
            .execute(&update, &[&units.a1, held])
            .await
            .unwrap(),
        1,
        "the Action role moves a held case between held units"
    );
    transaction
        .batch_execute("ROLLBACK TO SAVEPOINT held")
        .await
        .unwrap();
    let refused = transaction
        .execute(&update, &[&units.b, held])
        .await
        .expect_err("the Action role moves no case out of the caller's units");
    assert_eq!(refused.as_db_error().unwrap().code().code(), "42501");
    transaction
        .batch_execute("ROLLBACK TO SAVEPOINT held")
        .await
        .unwrap();
    for foreign_role in [
        fixture.database.intruder_role.as_str().to_owned(),
        format!("{action_role}x"),
    ] {
        transaction
            .execute("SELECT set_config('role', $1, true)", &[&foreign_role])
            .await
            .expect_err("the login takes no role it was not granted");
        transaction
            .batch_execute("ROLLBACK TO SAVEPOINT held")
            .await
            .unwrap();
    }
    transaction.rollback().await.unwrap();
    drop(client);

    fixture.finish().await;
}

/// [`org_within_project`] where `dual-editor` also sends batches and reads
/// history under its boundary over two fields.
fn dual_history_project() -> Value {
    let mut project = org_within_project();
    project["recordTypes"]["dual-case"]["batch"] =
        json!({"maximumItems": 5, "maximumBytes": 65536});
    let grant = &mut project["accessProfiles"]["dual-editor"]["permissions"]["records"][1];
    grant["operations"] = json!([
        "get",
        "list",
        "create",
        "patch",
        "batch",
        "revisions",
        "snapshot"
    ]);
    grant["revisionAccess"] = json!(true);
    grant["allowCount"] = json!(true);
    project
}

async fn read_dual(
    router: &mut axum::Router,
    claims: &VerifiedRequestClaims,
    profile: &str,
    dual: &str,
) -> Reply {
    let read = call_api(
        router,
        claims.clone(),
        profile,
        Method::GET,
        &format!("/v1/records/dual-cases/{dual}"),
        None,
        None,
    )
    .await;
    assert_eq!(read.status, StatusCode::OK, "{}", read.body);
    read
}

#[tokio::test]
async fn a_batch_patch_holds_each_changed_field_of_a_boundary() {
    let registry = compile_value(dual_history_project());
    let admin = claims_for("admin-user", "org:admin");
    let fixture =
        client_http::ClientFixture::start_with_pool(registry, admin.clone(), 4, |m| m).await;
    let mut router = registry_breg::api::router(fixture.service());
    let units = seed_units(&mut router, &admin).await;
    let alice = claims_for("alice", "dual:write");
    // The assigned unit admits alice to both.
    let foreign = create_dual(&mut router, &admin, &units.b, &units.a).await;
    let own = create_dual(&mut router, &admin, &units.a, &units.a).await;

    for (case, dual, origin, status) in [
        ("before", &foreign, &units.a1, StatusCode::FORBIDDEN),
        ("after", &own, &units.b, StatusCode::FORBIDDEN),
        ("held", &own, &units.a1, StatusCode::OK),
    ] {
        // The other change of each batch is allowed on its own.
        let other = if dual == &own { &foreign } else { &own };
        let mut items = Vec::new();
        for (record, path, value) in [
            (other, "/data/title", format!("Renamed {case}")),
            (dual, "/data/originUnit", origin.clone()),
        ] {
            let etag = read_dual(&mut router, &alice, "dual-editor", record)
                .await
                .etag
                .expect("etag");
            items.push(json!({
                "operation": "patch",
                "recordId": record,
                "ifMatch": etag,
                "patch": [{"op": "replace", "path": path, "value": value}]
            }));
        }
        let batch = call_api(
            &mut router,
            alice.clone(),
            "dual-editor",
            Method::POST,
            "/v1/records/dual-cases:batch",
            None,
            Some(json!({"items": items})),
        )
        .await;
        assert_eq!(batch.status, status, "{case}: {}", batch.body);
        let applied = status == StatusCode::OK;
        if !applied {
            assert_eq!(batch.body["code"], "write.outside-boundary", "{case}");
        }
        let moved = read_dual(&mut router, &admin, "org-admin", dual).await;
        assert_eq!(
            moved.body["data"]["domainData"]["originUnit"] == json!(origin),
            applied,
            "{case}: {}",
            moved.body
        );
        let renamed = read_dual(&mut router, &admin, "org-admin", other).await;
        assert_eq!(
            renamed.body["data"]["domainData"]["title"] == json!(format!("Renamed {case}")),
            applied,
            "{case}: {}",
            renamed.body
        );
    }

    fixture.finish().await;
}

#[tokio::test]
async fn history_shows_the_revisions_one_listed_field_admits() {
    let registry = compile_value(dual_history_project());
    let admin = claims_for("admin-user", "org:admin");
    let fixture =
        client_http::ClientFixture::start_with_pool(registry, admin.clone(), 4, |m| m).await;
    let mut router = registry_breg::api::router(fixture.service());
    let units = seed_units(&mut router, &admin).await;
    let alice = claims_for("alice", "dual:write");
    create_dual(&mut router, &admin, &units.b, &units.b).await;
    // Alice is admitted to revision 1 by the assigned unit, to revision 2 by
    // neither, and to revision 3 by the origin unit.
    let dual = create_dual(&mut router, &admin, &units.b, &units.a).await;
    for (field, unit, seen) in [("assignedUnit", &units.b, 0), ("originUnit", &units.a1, 1)] {
        let etag = read_dual(&mut router, &admin, "org-admin", &dual)
            .await
            .etag
            .expect("etag");
        let moved = call_api(
            &mut router,
            admin.clone(),
            "org-admin",
            Method::PATCH,
            &format!("/v1/records/dual-cases/{dual}"),
            Some(&etag),
            Some(json!([{"op": "replace", "path": format!("/data/{field}"), "value": unit}])),
        )
        .await;
        assert_eq!(moved.status, StatusCode::OK, "{}", moved.body);
        let snapshot = call_api(
            &mut router,
            alice.clone(),
            "dual-editor",
            Method::GET,
            "/v1/records/dual-cases:snapshot?$count=true",
            None,
            None,
        )
        .await;
        assert_eq!(snapshot.status, StatusCode::OK, "{}", snapshot.body);
        assert_eq!(snapshot.body["count"], json!(seen), "{}", snapshot.body);
        assert_eq!(
            snapshot.body["items"].as_array().unwrap().len(),
            seen,
            "{}",
            snapshot.body
        );
    }

    let mut read = async |path: &str| {
        call_api(
            &mut router,
            alice.clone(),
            "dual-editor",
            Method::GET,
            &format!("/v1/records/dual-cases/{dual}/revisions{path}"),
            None,
            None,
        )
        .await
    };
    let listed = read("").await;
    assert_eq!(listed.status, StatusCode::OK, "{}", listed.body);
    let revisions = listed.body["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["revisionId"].as_str().unwrap().to_owned())
        .collect::<BTreeSet<_>>();
    assert_eq!(revisions, BTreeSet::from(["1".to_owned(), "3".to_owned()]));
    assert_eq!(read("/1").await.status, StatusCode::OK);
    assert_eq!(read("/3").await.status, StatusCode::OK);
    let hidden = read("/2").await;
    let missing = read("/9").await;
    assert_eq!(hidden.status, StatusCode::NOT_FOUND, "{}", hidden.body);
    assert_eq!(hidden.status, missing.status);
    assert_eq!(hidden.body["code"], missing.body["code"]);

    fixture.finish().await;
}

#[test]
fn a_boundary_over_several_fields_does_not_bound_the_key_a_write_sets() {
    // A second assignment source bounds writes of the first one. Its entry
    // checks the key only when the key is its one field: over two fields the
    // other one can admit the row whatever the key says.
    let project = |fields: Value| {
        let mut project = org_within_project();
        project["recordTypes"]["unit-assignment"]["fields"]
            .as_array_mut()
            .unwrap()
            .push(json!({"id": "recorded-by", "type": "reference", "target": "org-unit", "required": true, "classification": "internal"}));
        project["recordTypes"]["unit-steward"] = json!({
            "primaryDataset": "org-dataset",
            "route": "unit-stewards",
            "mutationMode": "mutable",
            "classification": "internal",
            "membership": {
                "key": "unit", "principal": "subject", "active": "active",
                "profiles": ["case-reader"]
            },
            "fields": [
                {"id": "unit", "type": "reference", "target": "org-unit", "required": true, "classification": "internal"},
                {"id": "subject", "type": "string", "maximumLength": 64, "required": true, "classification": "internal"},
                {"id": "active", "type": "boolean", "required": true, "classification": "internal"}
            ]
        });
        let records = project["accessProfiles"]["case-reader"]["permissions"]["records"]
            .as_array_mut()
            .unwrap();
        records.push(json!({
            "recordType": "unit-assignment",
            "operations": ["get", "list", "create"],
            "rowBoundaries": [{"within": "org-unit", "fields": fields, "membership": "unit-steward"}],
            "readableFields": ["unit", "subject", "active", "recorded-by"],
            "writableFields": ["unit", "subject", "active", "recorded-by"]
        }));
        records.push(json!({
            "recordType": "org-unit",
            "operations": ["reference"],
            "rowBoundaries": "unrestricted"
        }));
        project
    };
    assert_eq!(
        compile_error_codes(project(json!(["unit"]))),
        Vec::<String>::new()
    );
    let codes = compile_error_codes(project(json!(["recorded-by", "unit"])));
    for code in [
        "breg.access.membership-source-write",
        "breg.access.membership-source-key-write",
    ] {
        assert!(codes.contains(&code.to_owned()), "{code}: {codes:?}");
    }
}

#[test]
fn every_profile_on_a_source_that_anchors_within_requires_a_scope() {
    const CODE: &str = "breg.access.within-source-profile-scopeless";
    // A profile without scopes also meets the open write rules.
    let refusals = |project: Value| {
        compile_error_codes(project)
            .into_iter()
            .filter(|code| code != "breg.access.open-write-without-principal-boundary")
            .collect::<Vec<_>>()
    };
    let mut scopeless = org_within_project();
    scopeless["accessProfiles"]["case-reader"]["requiredScopes"] = json!("unrestricted");
    assert_eq!(refusals(scopeless.clone()), [CODE]);

    // The rule is about the source: any profile listed on it is refused,
    // whichever grant anchors `within`, a Proposal target included.
    let mut by_proposal = move_project();
    by_proposal["accessProfiles"]["dual-mover"]["requiredScopes"] = json!("unrestricted");
    assert_eq!(refusals(by_proposal), [CODE]);

    // A source that only anchors `membership` entries keeps its rule.
    for profile in ["case-reader", "case-editor", "dual-editor", "unit-reader"] {
        scopeless["accessProfiles"]
            .as_object_mut()
            .unwrap()
            .remove(profile);
    }
    scopeless["recordTypes"]["unit-assignment"]["membership"]["profiles"] = json!(["member"]);
    scopeless["accessProfiles"]["member"] = json!({
        "requiredScopes": "unrestricted",
        "principalClaim": "sub",
        "permissions": {"records": [{
            "recordType": "case-record",
            "operations": ["get", "list"],
            "rowBoundaries": [{"field": "case-unit", "membership": "unit-assignment"}],
            "readableFields": ["code", "title"]
        }]}
    });
    assert_eq!(refusals(scopeless), Vec::<String>::new());
}

#[test]
fn a_named_party_cannot_narrow_a_hierarchy_grant() {
    let mut project = org_within_project();
    project["accessProfiles"]["case-reader"]["permissions"]["records"][0]["actingFor"] =
        json!({"sourceLabel": "directory"});
    let codes = compile_error_codes(project);
    assert!(
        codes.contains(&"breg.access-profile.acting-for-unbounded".to_owned()),
        "{codes:?}"
    );
    let explanation =
        serde_json::to_string(&explain_access(&compile_value(org_within_project()))).unwrap();
    assert!(!explanation.contains("\"usable\":true"), "{explanation}");
}

#[test]
fn a_field_withheld_from_a_profile_cannot_bound_it_in_any_position() {
    for withheld in ["origin-unit", "assigned-unit"] {
        let mut project = org_within_project();
        for index in [1, 2] {
            project["recordTypes"]["dual-case"]["fields"][index]["required"] = json!(false);
        }
        project["recordTypes"]["dual-case"]["disclosureConditions"] = json!({
            "protected": {
                "when": {"field": "title", "equals": "protected"},
                "withhold": "fields",
                "fields": [withheld],
                "exemptProfiles": ["org-admin"]
            }
        });
        let codes = compile_error_codes(project);
        assert!(
            codes.contains(&"breg.disclosure.membership-boundary-withheld-field".to_owned()),
            "{withheld}: {codes:?}"
        );
    }
}

#[test]
fn an_evidence_source_cannot_export_a_hierarchy_grant() {
    let options = EvidenceSourceOptions {
        access_profile: "case-reader".into(),
        entity: "case-record".into(),
        selectors: vec!["by-code".into()],
        fields: vec!["title".into()],
        source_id: "case-title".into(),
        connection: "registry".into(),
        authentication: EvidenceSourceAuthentication::StaticAuthorization,
        required_values: std::collections::BTreeMap::new(),
        optional_fields: Vec::new(),
        public_check: false,
    };
    let mut project = org_within_project();
    project["recordTypes"]["case-record"]["fields"][0]["minimumLength"] = json!(1);
    let Err(refusal) = export_evidence_source(&compile_value(project), &options) else {
        panic!("an exported source cannot reproduce the caller's reach");
    };
    assert!(refusal.message.contains("within"), "{refusal:?}");
}

#[tokio::test]
async fn naming_a_party_on_a_hierarchy_grant_is_refused_as_not_applicable() {
    let registry = compile_value(org_within_project());
    let admin = claims_for("admin-user", "org:admin");
    let fixture =
        client_http::ClientFixture::start_with_pool(registry, admin.clone(), 4, |m| m).await;
    let mut router = registry_breg::api::router(fixture.service());
    let units = seed_units(&mut router, &admin).await;
    let mut request = Request::builder()
        .uri("/v1/records/cases?accessProfile=case-reader")
        .header("registry-acting-for", &units.a)
        .body(Body::empty())
        .unwrap();
    request
        .extensions_mut()
        .insert(claims_for("alice", "case:read"));
    let response = router.call(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    let body: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(body["code"], "request.acting-for-not-applicable", "{body}");
    fixture.finish().await;
}

#[tokio::test]
async fn create_needs_one_listed_unit_in_reach() {
    let mut project = org_within_project();
    project["accessProfiles"]["dual-editor"]["permissions"]["records"][0]["rowBoundaries"] =
        json!("unrestricted");
    let registry = compile_value(project);
    let admin = claims_for("admin-user", "org:admin");
    let fixture =
        client_http::ClientFixture::start_with_pool(registry, admin.clone(), 4, |m| m).await;
    let mut router = registry_breg::api::router(fixture.service());
    let units = seed_units(&mut router, &admin).await;
    for (origin, assigned, expected) in [
        (&units.b, &units.a1, StatusCode::CREATED),
        (&units.a, &units.b, StatusCode::CREATED),
        (&units.b, &units.root, StatusCode::FORBIDDEN),
    ] {
        let created = call_api(
            &mut router,
            claims_for("alice", "dual:write"),
            "dual-editor",
            Method::POST,
            "/v1/records/dual-cases",
            None,
            Some(json!({"data": {
                "title": "Referred", "originUnit": origin, "assignedUnit": assigned
            }})),
        )
        .await;
        assert_eq!(created.status, expected, "{}", created.body);
    }
    fixture.finish().await;
}

#[tokio::test]
async fn an_assignment_ended_after_submit_refuses_apply() {
    let registry = compile_value(move_project());
    let admin = claims_for("admin-user", "org:admin");
    let fixture =
        client_http::ClientFixture::start_with_pool(registry, admin.clone(), 4, |m| m).await;
    let mut router = registry_breg::api::router(fixture.service());
    let units = seed_units(&mut router, &admin).await;
    let dual = create_dual(&mut router, &admin, &units.a, &units.a).await;
    let carol = claims_for("carol", "dual:move");
    let started = call_api(
        &mut router,
        carol.clone(),
        "dual-mover",
        Method::POST,
        "/v1/actions/move-dual-case/proposals",
        None,
        Some(json!({"input": {"dual": dual, "targetOrigin": units.b}})),
    )
    .await;
    assert_eq!(started.status, StatusCode::CREATED, "{}", started.body);
    let id = started.body["id"].as_str().unwrap().to_owned();
    let submitted = call_api(
        &mut router,
        carol.clone(),
        "dual-mover",
        Method::POST,
        &format!("/v1/proposals/{id}/submit"),
        started.etag.as_deref(),
        Some(json!({})),
    )
    .await;
    assert_eq!(submitted.status, StatusCode::OK, "{}", submitted.body);

    let source = &fixture.registry.entities()["unit-assignment"];
    let ended = fixture
        .database
        .admin
        .execute(
            &format!(
                "UPDATE registry_data.\"{}\" SET \"{}\" = false WHERE \"{}\" = 'carol'",
                source.physical_table,
                source.fields["active"].physical_name,
                source.fields["subject"].physical_name
            ),
            &[],
        )
        .await
        .unwrap();
    assert_eq!(ended, 1);

    let applied = call_api(
        &mut router,
        carol,
        "dual-mover",
        Method::POST,
        &format!("/v1/proposals/{id}/apply"),
        submitted.etag.as_deref(),
        Some(json!({
            "submissionVersion": submitted.body["submissionVersion"],
            "effectDigest": submitted.body["effectDigest"]
        })),
    )
    .await;
    assert!(!applied.status.is_success(), "{}", applied.body);
    let read = call_api(
        &mut router,
        admin,
        "org-admin",
        Method::GET,
        &format!("/v1/records/dual-cases/{dual}"),
        None,
        None,
    )
    .await;
    assert_eq!(read.body["data"]["domainData"]["originUnit"], units.a);

    fixture.finish().await;
}

/// [`officer_project`] with an Action that opens a dual case and one that
/// patches two of them, both bounded within the caller's units.
fn dry_run_project() -> Value {
    let mut project = officer_project();
    let mut dual = project["actions"]["reassign-dual-case"]["inputs"][0].clone();
    let origin = project["actions"]["reassign-dual-case"]["inputs"][1].clone();
    let mut assigned = origin.clone();
    assigned["id"] = json!("target-assigned");
    assigned["apiName"] = json!("targetAssigned");
    project["actions"]["open-dual-case"] = json!({
        "execution": {"mode": "immediate"},
        "inputs": [dual, origin, assigned],
        "plan": {"type": "fixed", "effects": [{
            "id": "open", "target": {"recordType": "dual-case"}, "operation": "create",
            "set": {
                "title": {"value": "Opened"},
                "origin-unit": {"fromInput": "target-origin"},
                "assigned-unit": {"fromInput": "target-assigned"}
            }
        }]}
    });
    let first = dual.clone();
    dual["id"] = json!("other");
    dual["apiName"] = json!("other");
    let retitle = |id: &str, input: &str| json!({"id": id, "target": {"fromInput": input}, "operation": "patch", "set": {"title": {"value": "Retitled"}}});
    project["actions"]["retitle-pair"] = json!({
        "execution": {"mode": "immediate"},
        "inputs": [first, dual],
        "plan": {"type": "fixed", "effects": [retitle("first", "dual"), retitle("second", "other")]}
    });
    let actions = project["accessProfiles"]["dual-officer"]["permissions"]["actions"]
        .as_array_mut()
        .unwrap();
    let mut open = actions[0].clone();
    open["action"] = json!("open-dual-case");
    open["results"] = json!(["open"]);
    let mut pair = actions[0].clone();
    pair["action"] = json!("retitle-pair");
    pair["results"] = json!(["first", "second"]);
    pair["targets"].as_array_mut().unwrap().truncate(1);
    actions.extend([open, pair]);
    project
}

/// A yes is followed by a write that succeeds and a no by one that is refused.
/// No answer tells a case or a unit out of reach from one that does not exist.
#[tokio::test]
async fn action_availability_answers_only_inside_the_callers_reach() {
    let registry = compile_value(dry_run_project());
    let admin = claims_for("admin-user", "org:admin");
    let fixture =
        client_http::ClientFixture::start_with_pool(registry, admin.clone(), 4, |m| m).await;
    let mut router = registry_breg::api::router(fixture.service());
    let units = seed_units(&mut router, &admin).await;
    let officer = claims_for("alice", "dual:officer");
    let clerk = claims_for("alice", "dual:clerk");
    let own = create_dual(&mut router, &admin, &units.a, &units.a).await;
    let shared = create_dual(&mut router, &admin, &units.b, &units.a).await;
    let hidden = create_dual(&mut router, &admin, &units.b, &units.b).await;
    let unknown = Uuid::new_v4().to_string();
    let reassign = "reassign-dual-case";

    let mut dry_router = router.clone();
    let mut ask = async |profile: &str, action: &str, input: Value| {
        let claims = if profile == "dual-clerk" {
            &clerk
        } else {
            &officer
        };
        let mut answer = call_api(
            &mut dry_router,
            claims.clone(),
            profile,
            Method::POST,
            &format!("/v1/actions/{action}/availability"),
            None,
            Some(json!({"targetInput": "dual", "input": input})),
        )
        .await;
        if let Some(body) = answer.body.as_object_mut() {
            body.remove("traceId");
        }
        (answer.status, answer.body)
    };
    let to = |dual: &str, origin: &str| json!({"dual": dual, "targetOrigin": origin});

    // The case leaves a unit alice does not hold, enters one, then stays
    // inside her units.
    for (dual, origin, available, status) in [
        (&shared, &units.a1, false, StatusCode::FORBIDDEN),
        (&own, &units.b, false, StatusCode::FORBIDDEN),
        (&own, &units.a1, true, StatusCode::OK),
    ] {
        let answer = ask("dual-officer", reassign, to(dual, origin)).await;
        assert_eq!(answer.0, StatusCode::OK, "{}", answer.1);
        let availability = &answer.1["availability"];
        assert_eq!(availability["available"], available, "{availability}");
        assert!(
            availability["checked"]
                .as_array()
                .unwrap()
                .contains(&json!("write-boundary")),
            "{availability}"
        );
        let written = set_origin_by_action(
            &mut router,
            &officer,
            "dual-officer",
            reassign,
            dual,
            origin,
        )
        .await;
        assert_eq!(written.status, status, "{}", written.body);
    }

    // A new case needs one listed unit in reach.
    for (origin, assigned, available, status) in [
        (&units.b, &units.b, false, StatusCode::PRECONDITION_FAILED),
        (&units.b, &units.a, true, StatusCode::OK),
    ] {
        let input = json!({"dual": own, "targetOrigin": origin, "targetAssigned": assigned});
        let answer = ask("dual-officer", "open-dual-case", input.clone()).await;
        assert_eq!(
            answer.1["availability"]["available"], available,
            "{}",
            answer.1
        );
        let written = call_api(
            &mut router,
            officer.clone(),
            "dual-officer",
            Method::POST,
            "/v1/actions/open-dual-case",
            None,
            Some(json!({"input": input})),
        )
        .await;
        assert_eq!(written.status, status, "{}", written.body);
    }

    // The second case is never read, so its boundary is not tested.
    let pair = |other: &str| json!({"dual": own, "other": other});
    let second = ask("dual-officer", "retitle-pair", pair(&hidden)).await;
    let availability = &second.1["availability"];
    assert_eq!(availability["available"], Value::Null, "{availability}");
    assert_eq!(availability["reason"], "dry-run", "{availability}");
    assert_eq!(
        availability["notChecked"]["write-boundary"], "dry-run",
        "{availability}"
    );
    for other in [&unknown, &shared] {
        assert_eq!(
            second,
            ask("dual-officer", "retitle-pair", pair(other)).await
        );
    }

    // The clerk may not read cases, so no case is looked up at all.
    let undisclosed = ask("dual-clerk", reassign, to(&own, &units.a1)).await;
    let availability = &undisclosed.1["availability"];
    assert_eq!(availability["available"], Value::Null, "{availability}");
    assert_eq!(availability["reason"], "not-disclosed", "{availability}");
    assert_eq!(
        availability["notChecked"]["write-boundary"], "not-disclosed",
        "{availability}"
    );
    for (dual, origin) in [
        (&hidden, &units.a1),
        (&unknown, &units.a1),
        (&own, &units.b),
        (&own, &unknown),
    ] {
        assert_eq!(
            undisclosed,
            ask("dual-clerk", reassign, to(dual, origin)).await
        );
    }

    let hidden_case = ask("dual-officer", reassign, to(&hidden, &units.a1)).await;
    assert_eq!(hidden_case.0, StatusCode::NOT_FOUND, "{}", hidden_case.1);
    assert_eq!(
        hidden_case,
        ask("dual-officer", reassign, to(&unknown, &units.a1)).await
    );
    assert_eq!(
        ask("dual-officer", reassign, to(&own, &units.b)).await,
        ask("dual-officer", reassign, to(&own, &unknown)).await
    );

    fixture.finish().await;
}

#[tokio::test]
async fn proposal_writes_keep_the_access_reason_on_each_record() {
    let mut project = move_project();
    project["recordTypes"]["dual-case"]["accessLog"] = json!({"subjectField": "title"});
    project["accessProfiles"]["dual-mover"]["requireAccessReason"] = json!(true);
    let registry = compile_value(project);
    let admin = claims_for("admin-user", "org:admin");
    let fixture =
        client_http::ClientFixture::start_with_pool(registry, admin.clone(), 4, |m| m).await;
    let mut router = registry_breg::api::router(fixture.service());
    let units = seed_units(&mut router, &admin).await;
    let dual = create_dual(&mut router, &admin, &units.a, &units.a).await;
    let alice = claims_for("alice", "dual:move");
    let carol = claims_for("carol", "dual:move");

    let input = json!({"input": {"dual": dual, "targetOrigin": units.b}});
    let unexplained = call_api_with_reason(
        &mut router,
        alice.clone(),
        "dual-mover",
        Method::POST,
        "/v1/actions/move-dual-case/proposals",
        None,
        Some(input.clone()),
        None,
    )
    .await;
    assert_eq!(unexplained.status, StatusCode::BAD_REQUEST);
    assert_eq!(unexplained.body["code"], "request.access-reason-required");
    let started = call_api(
        &mut router,
        alice.clone(),
        "dual-mover",
        Method::POST,
        "/v1/actions/move-dual-case/proposals",
        None,
        Some(input),
    )
    .await;
    assert_eq!(started.status, StatusCode::CREATED, "{}", started.body);
    let id = started.body["id"].as_str().unwrap().to_owned();
    let submitted = call_api(
        &mut router,
        alice,
        "dual-mover",
        Method::POST,
        &format!("/v1/proposals/{id}/submit"),
        started.etag.as_deref(),
        Some(json!({})),
    )
    .await;
    assert_eq!(submitted.status, StatusCode::OK, "{}", submitted.body);
    let read = call_api(
        &mut router,
        carol.clone(),
        "dual-mover",
        Method::GET,
        &format!("/v1/proposals/{id}"),
        None,
        None,
    )
    .await;
    assert_eq!(read.status, StatusCode::OK, "{}", read.body);
    let applied = call_api(
        &mut router,
        carol,
        "dual-mover",
        Method::POST,
        &format!("/v1/proposals/{id}/apply"),
        read.etag.as_deref(),
        Some(json!({
            "submissionVersion": submitted.body["submissionVersion"],
            "effectDigest": submitted.body["effectDigest"]
        })),
    )
    .await;
    assert_eq!(applied.status, StatusCode::OK, "{}", applied.body);

    let entries: Vec<(String, String, String, String)> = fixture
        .database
        .admin
        .query(
            "SELECT operation_id, requester, access_reason, access_profile
             FROM registry_internal.registry_subject_access_log
             WHERE entity_id = 'dual-case' AND record_id = $1::text::uuid AND access_kind = 'write'
               AND operation_id LIKE 'proposals.%'
             ORDER BY accessed_at",
            &[&dual],
        )
        .await
        .unwrap()
        .iter()
        .map(|row| (row.get(0), row.get(1), row.get(2), row.get(3)))
        .collect();
    let entry = |operation: &str, requester: &str| {
        (
            format!("proposals.move-dual-case.{operation}"),
            requester.to_owned(),
            "review".to_owned(),
            "dual-mover".to_owned(),
        )
    };
    assert_eq!(
        entries,
        [
            entry("start", "alice"),
            entry("submit", "alice"),
            entry("apply", "carol"),
        ]
    );
    fixture.finish().await;
}

/// A percent-encoded `$filter` value.
fn filter_query(expression: &str) -> String {
    let mut encoded = String::from("$filter=");
    for byte in expression.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' => {
                encoded.push(char::from(byte));
            }
            _ => encoded.push_str(&format!("%{byte:02X}")),
        }
    }
    encoded
}

#[tokio::test]
async fn list_filter_selects_records_under_a_unit_inside_the_callers_own_reach() {
    let registry = compile_value(org_within_project());
    let admin = claims_for("admin-user", "org:admin");
    let fixture =
        client_http::ClientFixture::start_with_pool(registry, admin.clone(), 4, |m| m).await;
    let mut router = registry_breg::api::router(fixture.service());
    let units = seed_units(&mut router, &admin).await;
    for (code, unit, active) in [
        ("A", &units.a, true),
        ("A1", &units.a1, true),
        ("A1-closed", &units.a1, false),
        ("B", &units.b, true),
    ] {
        create_record(
            &mut router,
            admin.clone(),
            "org-admin",
            "cases",
            json!({"code": code, "title": code, "caseUnit": unit, "recordedOn": "2026-06-01", "active": active}),
        )
        .await;
    }
    let list = async |router: &mut axum::Router, subject: &str, query: &str| {
        call_api(
            router,
            claims_for(subject, "case:read"),
            "case-reader",
            Method::GET,
            &format!("/v1/records/cases?{query}"),
            None,
            None,
        )
        .await
    };
    let codes = |reply: &Reply| {
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
        reply.body["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| item["domainData"]["code"].as_str().unwrap().to_owned())
            .collect::<BTreeSet<_>>()
    };
    let set = |codes: &[&str]| codes.iter().map(|code| (*code).to_owned()).collect();
    let within = |unit: &str| format!("within(caseUnit,'{unit}')");

    for (subject, expression, expected) in [
        ("carol", within(&units.a), vec!["A", "A1", "A1-closed"]),
        ("carol", within(&units.a1), vec!["A1", "A1-closed"]),
        (
            "carol",
            format!("{} and active eq true", within(&units.a)),
            vec!["A", "A1"],
        ),
        ("carol", format!("not {}", within(&units.a)), vec!["B"]),
        (
            "carol",
            format!("{} or {}", within(&units.a1), within(&units.b)),
            vec!["A1", "A1-closed", "B"],
        ),
        // The filter never widens reach: the root holds every case.
        ("alice", within(&units.root), vec!["A", "A1", "A1-closed"]),
    ] {
        let reply = list(
            &mut router,
            subject,
            &format!("{}&$count=true", filter_query(&expression)),
        )
        .await;
        let expected: BTreeSet<String> = set(&expected);
        assert_eq!(codes(&reply), expected, "{subject} {expression}");
        assert_eq!(reply.body["count"], expected.len(), "{expression}");
    }

    // A unit outside reach, a unit that does not exist and a Record of
    // another type answer alike.
    let unknown = Uuid::new_v4().to_string();
    let mut answers = Vec::new();
    for unit in [&units.b, &unknown] {
        let reply = list(
            &mut router,
            "alice",
            &format!("{}&$count=true", filter_query(&within(unit))),
        )
        .await;
        assert_eq!(codes(&reply), BTreeSet::new());
        answers.push(reply.body);
    }
    assert_eq!(answers[0], answers[1]);

    // A cursor keeps the filter it was issued under.
    let first = list(
        &mut router,
        "carol",
        &format!("{}&limit=2", filter_query(&within(&units.a))),
    )
    .await;
    let mut seen = codes(&first);
    let cursor = first.body["pageInfo"]["nextCursor"].as_str().unwrap();
    let second = list(&mut router, "carol", &format!("cursor={cursor}")).await;
    seen.extend(codes(&second));
    assert_eq!(seen, set(&["A", "A1", "A1-closed"]));

    // Only a filterable reference to a Record type with a hierarchy takes it.
    for expression in [
        format!("within(code,'{}')", units.a),
        format!("within(title,'{}')", units.a),
        "within(caseUnit,'not-a-unit')".to_owned(),
        "within(caseUnit)".to_owned(),
        format!("within(caseUnit,'{}') eq true", units.a),
    ] {
        let reply = list(&mut router, "carol", &filter_query(&expression)).await;
        assert_eq!(
            reply.status,
            StatusCode::BAD_REQUEST,
            "{expression}: {}",
            reply.body
        );
    }

    fixture.finish().await;
}

/// A write that only has to be sent, so nothing but the write itself meets
/// what a test holds open.
#[derive(Clone)]
struct Prepared {
    claims: VerifiedRequestClaims,
    profile: &'static str,
    method: Method,
    path: String,
    etag: String,
    body: Value,
}

impl Prepared {
    fn send(self, router: &axum::Router) -> JoinHandle<Reply> {
        let mut router = router.clone();
        tokio::spawn(async move {
            call_api(
                &mut router,
                self.claims,
                self.profile,
                self.method,
                &self.path,
                Some(&self.etag),
                Some(self.body),
            )
            .await
        })
    }
}

async fn answer(request: JoinHandle<Reply>) -> Reply {
    tokio::time::timeout(Duration::from_secs(30), request)
        .await
        .expect("the request is answered in time")
        .expect("the request task completes")
}

async fn prepare_patch(
    router: &mut axum::Router,
    claims: &VerifiedRequestClaims,
    profile: &'static str,
    record: &str,
    field: &str,
    value: Value,
) -> Prepared {
    let path = format!("/v1/records/{record}");
    let read = call_api(
        router,
        claims.clone(),
        profile,
        Method::GET,
        &path,
        None,
        None,
    )
    .await;
    assert_eq!(read.status, StatusCode::OK, "{}", read.body);
    Prepared {
        claims: claims.clone(),
        profile,
        method: Method::PATCH,
        path,
        etag: read.etag.expect("etag"),
        body: json!([{"op": "replace", "path": format!("/data/{field}"), "value": value}]),
    }
}

/// The two ways alice changes the origin unit of a dual case.
#[derive(Clone, Copy, Debug)]
enum Via {
    Direct,
    Apply,
}

async fn prepare_origin_change(
    router: &mut axum::Router,
    via: Via,
    dual: &str,
    origin: &str,
) -> Prepared {
    if matches!(via, Via::Direct) {
        return prepare_patch(
            router,
            &claims_for("alice", "dual:write"),
            "dual-editor",
            &format!("dual-cases/{dual}"),
            "originUnit",
            json!(origin),
        )
        .await;
    }
    let alice = claims_for("alice", "dual:move");
    let started = call_api(
        router,
        alice.clone(),
        "dual-mover",
        Method::POST,
        "/v1/actions/move-dual-case/proposals",
        None,
        Some(json!({"input": {"dual": dual, "targetOrigin": origin}})),
    )
    .await;
    assert_eq!(started.status, StatusCode::CREATED, "{}", started.body);
    let id = started.body["id"].as_str().expect("proposal id");
    let submitted = call_api(
        router,
        alice.clone(),
        "dual-mover",
        Method::POST,
        &format!("/v1/proposals/{id}/submit"),
        started.etag.as_deref(),
        Some(json!({})),
    )
    .await;
    assert_eq!(submitted.status, StatusCode::OK, "{}", submitted.body);
    Prepared {
        claims: alice,
        profile: "dual-mover",
        method: Method::POST,
        path: format!("/v1/proposals/{id}/apply"),
        etag: submitted.etag.expect("etag"),
        body: json!({
            "submissionVersion": submitted.body["submissionVersion"],
            "effectDigest": submitted.body["effectDigest"]
        }),
    }
}

/// A transaction a test holds open on its own connection.
struct Held {
    client: Client,
    connection: JoinHandle<()>,
    pid: i32,
}

impl Held {
    async fn open(fixture: &client_http::ClientFixture) -> Self {
        let (client, connection) = fixture.database.connect_admin().await;
        client.batch_execute("BEGIN").await.unwrap();
        let pid = client
            .query_one("SELECT pg_backend_pid()", &[])
            .await
            .unwrap()
            .get(0);
        Self {
            client,
            connection,
            pid,
        }
    }

    async fn end(self, statement: &str) {
        self.client.batch_execute(statement).await.unwrap();
        self.connection.abort();
    }
}

/// The backend that waits for a lock `blocker` holds.
async fn wait_for_waiter(fixture: &client_http::ClientFixture, blocker: i32) -> i32 {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    loop {
        let waiter = fixture
            .database
            .admin
            .query_opt(
                "SELECT pid FROM pg_catalog.pg_stat_activity
                 WHERE datname = current_database()
                   AND $1 = ANY(pg_catalog.pg_blocking_pids(pid))
                 LIMIT 1",
                &[&blocker],
            )
            .await
            .unwrap();
        if let Some(waiter) = waiter {
            return waiter.get(0);
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "no request waited for backend {blocker}"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// Requests queued for the history head also block each other. This one has to
/// wait for a Record that `blocker` locked.
async fn wait_for_record_waiter(fixture: &client_http::ClientFixture, blocker: i32) {
    let waiter = wait_for_waiter(fixture, blocker).await;
    let statement: String = fixture
        .database
        .admin
        .query_one(
            "SELECT query FROM pg_catalog.pg_stat_activity WHERE pid = $1",
            &[&waiter],
        )
        .await
        .unwrap()
        .get(0);
    assert!(
        !statement.contains("registry_commit_head"),
        "the request waited only for the history head"
    );
}

fn table<'a>(fixture: &'a client_http::ClientFixture, entity: &str) -> &'a str {
    &fixture.registry.entities()[entity].physical_table
}

fn column<'a>(fixture: &'a client_http::ClientFixture, entity: &str, field: &str) -> &'a str {
    &fixture.registry.entities()[entity].fields[field].physical_name
}

async fn set_parent(
    client: &Client,
    fixture: &client_http::ClientFixture,
    unit: &str,
    parent: &str,
) {
    let moved = client
        .execute(
            &format!(
                "UPDATE registry_data.\"{}\" SET \"{}\" = $2::text::uuid
                 WHERE record_id = $1::text::uuid",
                table(fixture, "org-unit"),
                column(fixture, "org-unit", "parent-unit")
            ),
            &[&unit, &parent],
        )
        .await
        .unwrap();
    assert_eq!(moved, 1);
}

async fn set_assignment_active(
    client: &Client,
    fixture: &client_http::ClientFixture,
    subject: &str,
    active: bool,
) {
    let changed = client
        .execute(
            &format!(
                "UPDATE registry_data.\"{}\" SET \"{}\" = $2 WHERE \"{}\" = $1",
                table(fixture, "unit-assignment"),
                column(fixture, "unit-assignment", "active"),
                column(fixture, "unit-assignment", "subject")
            ),
            &[&subject, &active],
        )
        .await
        .unwrap();
    assert_eq!(changed, 1);
}

async fn lock_record(
    client: &Client,
    fixture: &client_http::ClientFixture,
    entity: &str,
    record: &str,
) {
    client
        .query_one(
            &format!(
                "SELECT 1 FROM registry_data.\"{}\" WHERE record_id = $1::text::uuid FOR UPDATE",
                table(fixture, entity)
            ),
            &[&record],
        )
        .await
        .unwrap();
}

/// Every write takes the history head after its last Record statement. Holding
/// the head stops a write that has all its Record locks and no commit yet.
async fn lock_history_head(client: &Client) {
    client
        .query_one(
            "SELECT 1 FROM registry_internal.registry_commit_head WHERE singleton FOR UPDATE",
            &[],
        )
        .await
        .unwrap();
}

/// The whole stored row of a Record, and how many revisions it has.
async fn stored(fixture: &client_http::ClientFixture, entity: &str, record: &str) -> (Value, i64) {
    let row = fixture
        .database
        .admin
        .query_one(
            &format!(
                "SELECT to_jsonb(stored)::text,
                        (SELECT count(*) FROM registry_internal.registry_revisions AS revision
                          WHERE revision.entity_id = $2::text
                            AND revision.record_id = stored.record_id)
                 FROM registry_data.\"{}\" AS stored
                 WHERE stored.record_id = $1::text::uuid",
                table(fixture, entity)
            ),
            &[&record, &entity],
        )
        .await
        .unwrap();
    let data = serde_json::from_str(row.get(0)).expect("the row is JSON");
    (data, row.get(1))
}

#[tokio::test]
async fn a_write_waits_for_its_ending_assignment_and_is_refused_once_that_commits() {
    let registry = compile_value(move_project());
    let admin = claims_for("admin-user", "org:admin");
    let fixture =
        client_http::ClientFixture::start_with_pool(registry, admin.clone(), 4, |m| m).await;
    let mut router = registry_breg::api::router(fixture.service());
    let units = seed_units(&mut router, &admin).await;

    for via in [Via::Direct, Via::Apply] {
        for (end, status) in [
            ("ROLLBACK", StatusCode::OK),
            ("COMMIT", StatusCode::PRECONDITION_FAILED),
        ] {
            let dual = create_dual(&mut router, &admin, &units.a, &units.a).await;
            let write = prepare_origin_change(&mut router, via, &dual, &units.a1).await;
            let before = stored(&fixture, "dual-case", &dual).await;

            let held = Held::open(&fixture).await;
            set_assignment_active(&held.client, &fixture, "alice", false).await;
            let write = write.send(&router);
            wait_for_waiter(&fixture, held.pid).await;
            held.end(end).await;

            let reply = answer(write).await;
            assert_eq!(reply.status, status, "{via:?} {end}: {}", reply.body);
            let after = stored(&fixture, "dual-case", &dual).await;
            if status == StatusCode::OK {
                let origin = column(&fixture, "dual-case", "origin-unit");
                assert_eq!(after.0[origin], units.a1, "{via:?}");
                assert_eq!(after.1, before.1 + 1, "{via:?}");
            } else {
                assert_eq!(reply.body["code"], "precondition.failed", "{via:?}");
                assert_eq!(after, before, "{via:?}");
            }
        }
        set_assignment_active(&fixture.database.admin, &fixture, "alice", true).await;
    }

    fixture.finish().await;
}

#[tokio::test]
async fn an_assignment_ends_only_after_the_write_it_admitted() {
    let registry = compile_value(move_project());
    let admin = claims_for("admin-user", "org:admin");
    let fixture =
        client_http::ClientFixture::start_with_pool(registry, admin.clone(), 4, |m| m).await;
    let mut router = registry_breg::api::router(fixture.service());
    let units = seed_units(&mut router, &admin).await;
    let assignment: String = fixture
        .database
        .admin
        .query_one(
            &format!(
                "SELECT record_id::text FROM registry_data.\"{}\" WHERE \"{}\" = 'alice'",
                table(&fixture, "unit-assignment"),
                column(&fixture, "unit-assignment", "subject")
            ),
            &[],
        )
        .await
        .unwrap()
        .get(0);

    for via in [Via::Direct, Via::Apply] {
        let dual = create_dual(&mut router, &admin, &units.a, &units.a).await;
        let write = prepare_origin_change(&mut router, via, &dual, &units.a1).await;
        let ending = prepare_patch(
            &mut router,
            &admin,
            "org-admin",
            &format!("unit-assignments/{assignment}"),
            "active",
            json!(false),
        )
        .await;

        let held = Held::open(&fixture).await;
        lock_history_head(&held.client).await;
        let write = write.send(&router);
        let writer = wait_for_waiter(&fixture, held.pid).await;
        let ending = ending.send(&router);
        wait_for_record_waiter(&fixture, writer).await;
        held.end("COMMIT").await;

        let written = answer(write).await;
        assert_eq!(written.status, StatusCode::OK, "{via:?}: {}", written.body);
        let ended = answer(ending).await;
        assert_eq!(ended.status, StatusCode::OK, "{via:?}: {}", ended.body);
        let (row, revisions) = stored(&fixture, "dual-case", &dual).await;
        assert_eq!(
            row[column(&fixture, "dual-case", "origin-unit")],
            units.a1,
            "{via:?}"
        );
        assert_eq!(revisions, 2, "{via:?}");
        set_assignment_active(&fixture.database.admin, &fixture, "alice", true).await;
    }

    fixture.finish().await;
}

#[tokio::test]
async fn a_write_is_decided_before_a_concurrent_move_or_refused_after_it() {
    let registry = compile_value(move_project());
    let admin = claims_for("admin-user", "org:admin");
    let fixture =
        client_http::ClientFixture::start_with_pool(registry, admin.clone(), 4, |m| m).await;
    let mut router = registry_breg::api::router(fixture.service());
    let units = seed_units(&mut router, &admin).await;
    let origin = column(&fixture, "dual-case", "origin-unit");

    for via in [Via::Direct, Via::Apply] {
        // A write that finishes while the move is open comes before it.
        let dual = create_dual(&mut router, &admin, &units.a1, &units.a1).await;
        let write = prepare_origin_change(&mut router, via, &dual, &units.a).await;
        let held = Held::open(&fixture).await;
        set_parent(&held.client, &fixture, &units.a1, &units.b).await;
        let reply = answer(write.send(&router)).await;
        held.end("COMMIT").await;
        assert_eq!(reply.status, StatusCode::OK, "{via:?}: {}", reply.body);
        let (row, revisions) = stored(&fixture, "dual-case", &dual).await;
        assert_eq!(row[origin], units.a, "{via:?}");
        assert_eq!(revisions, 2, "{via:?}");
        set_parent(&fixture.database.admin, &fixture, &units.a1, &units.a).await;

        // The move commits after the assignment admitted the write and before
        // the write reaches the row. It takes away the unit of the Record
        // itself, or only the unit the write names. Apply meets the second
        // case after its guards, so its answer does not tell their result.
        let (named_status, named_code) = match via {
            Via::Direct => (StatusCode::FORBIDDEN, "write.outside-boundary"),
            Via::Apply => (StatusCode::PRECONDITION_FAILED, "precondition.failed"),
        };
        for (case, from, to, status, code) in [
            (
                "stored unit",
                &units.a1,
                &units.a,
                StatusCode::PRECONDITION_FAILED,
                "precondition.failed",
            ),
            ("named unit", &units.a, &units.a1, named_status, named_code),
        ] {
            let dual = create_dual(&mut router, &admin, from, from).await;
            let write = prepare_origin_change(&mut router, via, &dual, to).await;
            let repeat = write.clone();
            let before = stored(&fixture, "dual-case", &dual).await;

            let held = Held::open(&fixture).await;
            lock_record(&held.client, &fixture, "dual-case", &dual).await;
            set_parent(&held.client, &fixture, &units.a1, &units.b).await;
            let write = write.send(&router);
            wait_for_waiter(&fixture, held.pid).await;
            held.end("COMMIT").await;

            let reply = answer(write).await;
            assert_eq!(reply.status, status, "{via:?} {case}: {}", reply.body);
            assert_eq!(reply.body["code"], code, "{via:?} {case}");
            assert_eq!(
                stored(&fixture, "dual-case", &dual).await,
                before,
                "{via:?} {case}"
            );
            if case == "named unit" {
                // The move is visible now, so a repeat is refused for good.
                let reply = answer(repeat.send(&router)).await;
                assert_eq!(
                    reply.status,
                    StatusCode::FORBIDDEN,
                    "{via:?} repeat: {}",
                    reply.body
                );
                assert_eq!(reply.body["code"], "write.outside-boundary", "{via:?}");
                assert_eq!(
                    stored(&fixture, "dual-case", &dual).await,
                    before,
                    "{via:?} repeat"
                );
            }
            set_parent(&fixture.database.admin, &fixture, &units.a1, &units.a).await;
        }
    }

    fixture.finish().await;
}

async fn create_case(
    router: &mut axum::Router,
    admin: &VerifiedRequestClaims,
    code: &str,
    unit: &str,
) -> String {
    create_record(
        router,
        admin.clone(),
        "org-admin",
        "cases",
        json!({
            "code": code, "title": code, "caseUnit": unit,
            "recordedOn": "2026-01-15", "active": true
        }),
    )
    .await
    .0
}

#[tokio::test]
async fn a_write_that_waited_for_a_move_is_refused_when_the_unit_it_names_left() {
    let registry = compile_value(org_within_project());
    let admin = claims_for("admin-user", "org:admin");
    let fixture =
        client_http::ClientFixture::start_with_pool(registry, admin.clone(), 4, |m| m).await;
    let mut router = registry_breg::api::router(fixture.service());
    let units = seed_units(&mut router, &admin).await;
    let case = create_case(&mut router, &admin, "waiting", &units.a).await;
    let write = prepare_patch(
        &mut router,
        &claims_for("alice", "case:write"),
        "case-editor",
        &format!("cases/{case}"),
        "caseUnit",
        json!(units.a1),
    )
    .await;
    let moving = prepare_patch(
        &mut router,
        &admin,
        "org-admin",
        &format!("org-units/{}", units.a1),
        "parentUnit",
        json!(units.b),
    )
    .await;
    let before = stored(&fixture, "case-record", &case).await;

    let held = Held::open(&fixture).await;
    lock_history_head(&held.client).await;
    let moving = moving.send(&router);
    let mover = wait_for_waiter(&fixture, held.pid).await;
    let write = write.send(&router);
    wait_for_record_waiter(&fixture, mover).await;
    held.end("COMMIT").await;

    let moved = answer(moving).await;
    assert_eq!(moved.status, StatusCode::OK, "{}", moved.body);
    let refused = answer(write).await;
    assert_eq!(refused.status, StatusCode::CONFLICT, "{}", refused.body);
    assert_eq!(refused.body["code"], "mutation.conflict");
    assert_eq!(stored(&fixture, "case-record", &case).await, before);

    fixture.finish().await;
}

#[tokio::test]
async fn a_move_and_a_write_naming_the_unit_finish_whichever_locks_it_first() {
    let registry = compile_value(org_within_project());
    let admin = claims_for("admin-user", "org:admin");
    let fixture =
        client_http::ClientFixture::start_with_pool(registry, admin.clone(), 4, |m| m).await;
    let mut router = registry_breg::api::router(fixture.service());
    let units = seed_units(&mut router, &admin).await;
    // Carol holds the root, so neither parent takes a unit out of her reach.
    let carol = claims_for("carol", "case:write");

    for move_first in [true, false] {
        let case = create_case(
            &mut router,
            &admin,
            &format!("move-first-{move_first}"),
            &units.a,
        )
        .await;
        let assignment = create_record(
            &mut router,
            admin.clone(),
            "org-admin",
            "unit-assignments",
            json!({"unit": units.a, "subject": format!("clerk-{move_first}"), "active": true}),
        )
        .await
        .0;
        for (entity, field, record, claims, profile, path, api_name, parent) in [
            (
                "case-record",
                "case-unit",
                &case,
                &carol,
                "case-editor",
                "cases",
                "caseUnit",
                &units.b,
            ),
            (
                "unit-assignment",
                "unit",
                &assignment,
                &admin,
                "org-admin",
                "unit-assignments",
                "unit",
                &units.a,
            ),
        ] {
            let write = prepare_patch(
                &mut router,
                claims,
                profile,
                &format!("{path}/{record}"),
                api_name,
                json!(units.a1),
            )
            .await;
            let moving = prepare_patch(
                &mut router,
                &admin,
                "org-admin",
                &format!("org-units/{}", units.a1),
                "parentUnit",
                json!(parent),
            )
            .await;
            let (first, second) = if move_first {
                (moving, write)
            } else {
                (write, moving)
            };

            let held = Held::open(&fixture).await;
            lock_history_head(&held.client).await;
            let first = first.send(&router);
            let holder = wait_for_waiter(&fixture, held.pid).await;
            let second = second.send(&router);
            wait_for_record_waiter(&fixture, holder).await;
            held.end("COMMIT").await;

            for request in [first, second] {
                let reply = answer(request).await;
                assert_eq!(
                    reply.status,
                    StatusCode::OK,
                    "{entity}, move first {move_first}: {}",
                    reply.body
                );
            }
            let (row, revisions) = stored(&fixture, entity, record).await;
            assert_eq!(row[column(&fixture, entity, field)], units.a1, "{entity}");
            assert_eq!(revisions, 2, "{entity}");
            let (unit, _) = stored(&fixture, "org-unit", &units.a1).await;
            assert_eq!(
                unit[column(&fixture, "org-unit", "parent-unit")],
                *parent,
                "{entity}"
            );
        }
    }

    fixture.finish().await;
}

#[tokio::test]
async fn a_boundary_over_one_field_names_its_refusal_when_a_move_overtakes_the_write() {
    let registry = compile_value(org_within_project());
    let admin = claims_for("admin-user", "org:admin");
    let fixture =
        client_http::ClientFixture::start_with_pool(registry, admin.clone(), 4, |m| m).await;
    let mut router = registry_breg::api::router(fixture.service());
    let units = seed_units(&mut router, &admin).await;
    let case = create_case(&mut router, &admin, "overtaken", &units.a).await;
    let write = prepare_patch(
        &mut router,
        &claims_for("alice", "case:write"),
        "case-editor",
        &format!("cases/{case}"),
        "caseUnit",
        json!(units.a1),
    )
    .await;
    let before = stored(&fixture, "case-record", &case).await;

    let held = Held::open(&fixture).await;
    lock_record(&held.client, &fixture, "case-record", &case).await;
    set_parent(&held.client, &fixture, &units.a1, &units.b).await;
    let write = write.send(&router);
    wait_for_waiter(&fixture, held.pid).await;
    held.end("COMMIT").await;

    let refused = answer(write).await;
    assert_eq!(stored(&fixture, "case-record", &case).await, before);
    assert_eq!(refused.status, StatusCode::FORBIDDEN, "{}", refused.body);
    assert_eq!(refused.body["code"], "write.outside-boundary");

    fixture.finish().await;
}

const JOURNEYS: &[u8] = br#"apiVersion: id.registrystack.org/formats/breg/journeys/v1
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

/// [`officer_project`] before its registry had units in a tree, assignments,
/// or a boundary that reads them.
fn without_boundaries(mut project: Value) -> Value {
    fn unbound(value: &mut Value) {
        match value {
            Value::Object(members) => {
                if let Some(Value::Array(rows)) = members.get_mut("rowBoundaries") {
                    rows.retain(|row| row.get("within").is_none());
                    if rows.is_empty() {
                        members["rowBoundaries"] = json!("unrestricted");
                    }
                }
                members.values_mut().for_each(unbound);
            }
            Value::Array(items) => items.iter_mut().for_each(unbound),
            _ => {}
        }
    }
    unbound(&mut project["accessProfiles"]);
    project
}

fn without_the_hierarchy(project: Value) -> Value {
    let mut project = without_boundaries(project);
    let types = project["recordTypes"].as_object_mut().unwrap();
    types["org-unit"]
        .as_object_mut()
        .unwrap()
        .remove("hierarchy");
    types.remove("unit-assignment");
    project["accessProfiles"]["org-admin"]["permissions"]["records"]
        .as_array_mut()
        .unwrap()
        .retain(|grant| grant["recordType"] != "unit-assignment");
    project
}

async fn package(
    project: &Value,
    prior: Option<&VerifiedPackage>,
) -> (VerifiedPackage, tempfile::TempDir) {
    let bytes = serde_json::to_vec(project).unwrap();
    let registry = compile_project(
        &parse_project_json(&bytes).expect("project parses"),
        &[],
        CompileProfile::Production,
    )
    .expect("project compiles");
    let fresh = TestDatabase::create(1).await;
    let (client, task) = fresh.connect_migration().await;
    fresh.provision_policy_roles(&registry).await;
    registry_breg::postgres::install_compiled_schema(&client, &registry, &fresh.runtime_role)
        .await
        .expect("schema installs");
    let schema_fingerprint = managed_schema_fingerprint(
        &client,
        &fresh.runtime_role,
        &ExpectedManagedCatalog::compiled(&registry),
    )
    .await
    .expect("fingerprint measures");
    drop(client);
    task.abort();
    fresh.cleanup().await;

    let migration_plan = prior.map_or(PackageMigrationPlanInput::InitialCompiledDdl, |prior| {
        successor_plan(prior, &registry, &schema_fingerprint)
    });
    let prepared = prepare_package(PackageBuildRequest {
        from_package_digest: prior.map(|prior| prior.package_digest().to_owned()),
        compiler_source_revision: "within-chain".to_owned(),
        schema_fingerprint,
        project: PackageSourceFile {
            path: "source/registry.yaml".to_owned(),
            bytes,
        },
        modules: Vec::new(),
        fixture_journeys: PackageSourceFile {
            path: "tests/journeys.yaml".to_owned(),
            bytes: JOURNEYS.to_vec(),
        },
        migration_plan,
    })
    .expect("package prepares");
    let temp = tempfile::Builder::new()
        .prefix("breg-within-pkg-")
        .tempdir_in(std::env::temp_dir().canonicalize().unwrap())
        .unwrap();
    let root = temp.path().join("pkg");
    prepared.publish_to_directory(&root).expect("publishes");
    let context = PackageLoadContext {
        posture: registry_platform_config::Posture::Production,
    };
    (load_package(&root, &context).expect("package loads"), temp)
}

/// The plan from `prior` to `next`, with a review that names every change of
/// access and runs no step.
fn successor_plan(
    prior: &VerifiedPackage,
    next: &CompiledRegistry,
    final_schema_fingerprint: &str,
) -> PackageMigrationPlanInput {
    let canonical = |value: Value| {
        registry_platform_canonical_json::canonicalize_json(&value).expect("canonical JSON")
    };
    let mut covers = compiled_registry_change_set(prior.registry(), next, prior.package_digest())
        .changes
        .iter()
        .filter(|change| change.class != CompiledRegistryChangeClass::CompatibleAdditive)
        .map(ReviewedChangeCover::from)
        .collect::<Vec<_>>();
    covers.sort();
    covers.dedup();
    let prior_registry = Box::new(prior.registry().clone());
    if covers.is_empty() {
        return PackageMigrationPlanInput::Successor { prior_registry };
    }
    let base = "modules/core/migrations/access-review";
    let descriptor = ReviewedMigrationDescriptor {
        id: "access-review".to_owned(),
        change_class: CompiledRegistryChangeClass::AccessOrDisclosureChange,
        covers,
        open_work: Vec::new(),
        recovery: ReviewedMigrationRecovery::ExactTargetResume,
        history: None,
        lock_timeout_ms: 10_000,
        statement_timeout_ms: 60_000,
        steps: Vec::new(),
        pre_assertions: Vec::new(),
        post_assertions: Vec::new(),
        rehearsal_receipt_path: format!("{base}/rehearsal.json"),
        backup_binding_path: None,
    };
    let descriptor_bytes = canonical(serde_json::to_value(&descriptor).unwrap());
    let prior_schema_fingerprint = prior.manifest().schema_fingerprint.clone();
    let receipt = MigrationRehearsalReceipt {
        prior_package_digest: prior.package_digest().to_owned(),
        prior_schema_fingerprint: prior_schema_fingerprint.clone(),
        plan_sha256: registry_platform_config::sha256_uri(&descriptor_bytes),
        sql_sha256: Vec::new(),
        assertion_sha256: Vec::new(),
        fixture_inventory: Vec::new(),
        postgres_major: 17,
        row_assertions: Vec::new(),
        final_schema_fingerprint: final_schema_fingerprint.to_owned(),
    };
    PackageMigrationPlanInput::ReviewedSuccessor {
        prior_registry,
        prior_schema_fingerprint,
        migrations: vec![ReviewedMigrationSource {
            module_id: "core".to_owned(),
            descriptor: ReviewedMigrationFile {
                path: format!("{base}/descriptor.json"),
                bytes: descriptor_bytes,
            },
            files: vec![ReviewedMigrationFile {
                path: descriptor.rehearsal_receipt_path,
                bytes: canonical(serde_json::to_value(&receipt).unwrap()),
            }],
        }],
    }
}

/// Activate `package` and serve it. Activation itself compares the resulting
/// catalog with a fresh install of the same registry.
async fn activate(
    database: TestDatabase,
    package: &VerifiedPackage,
    current: Option<&ExpectedRegistryIdentity>,
) -> client_http::ClientFixture {
    let identity = apply(&database, package, current)
        .await
        .expect("package activates");
    client_http::ClientFixture::from_activated(
        database,
        package.registry().clone(),
        identity,
        claims_for("admin-user", "org:admin"),
    )
    .await
}

async fn apply(
    database: &TestDatabase,
    package: &VerifiedPackage,
    current: Option<&ExpectedRegistryIdentity>,
) -> Result<ExpectedRegistryIdentity, MigrationError> {
    database.provision_policy_roles(package.registry()).await;
    apply_verified_package(ApplyVerifiedPackageRequest::new(
        &database.migration_config,
        package,
        ActivationDeployment::new("local", "within-instance", "within-database"),
        current.map_or(ApplyPrecondition::InitialActivation, |current| {
            ApplyPrecondition::Successor { current }
        }),
        ApplyRoles::new(&database.migration_role, &database.runtime_role),
        ApplyTimeouts::new(Duration::from_secs(10), Duration::from_secs(30)).unwrap(),
        database.activation_audit(),
    ))
    .await
}

/// What `alice` reaches of one dual case: a Record read, a Record write, an
/// immediate Action and a Proposal, in that order.
async fn alice_reaches(router: &mut axum::Router, dual: &str, target: &str) -> [bool; 4] {
    let path = format!("/v1/records/dual-cases/{dual}");
    let editor = claims_for("alice", "dual:write");
    let read = call_api(
        router,
        editor.clone(),
        "dual-editor",
        Method::GET,
        &path,
        None,
        None,
    )
    .await;
    // An ETag names the profile that read the Record. A writer that cannot read
    // it holds none, so the write is tried with the administrator's.
    let etag = match &read.etag {
        Some(etag) => etag.clone(),
        None => call_api(
            router,
            claims_for("admin-user", "org:admin"),
            "org-admin",
            Method::GET,
            &path,
            None,
            None,
        )
        .await
        .etag
        .expect("the administrator reads every case"),
    };
    let write = call_api(
        router,
        editor,
        "dual-editor",
        Method::PATCH,
        &path,
        Some(&etag),
        Some(json!([{"op": "replace", "path": "/data/title", "value": "Renamed"}])),
    )
    .await;
    let invoke = call_api(
        router,
        claims_for("alice", "dual:clerk"),
        "dual-clerk",
        Method::POST,
        "/v1/actions/reassign-dual-case/target-conditions",
        None,
        Some(json!({"input": {"dual": dual}})),
    )
    .await;
    let start = call_api(
        router,
        claims_for("alice", "dual:move"),
        "dual-mover",
        Method::POST,
        "/v1/actions/move-dual-case/proposals",
        None,
        Some(json!({"input": {"dual": dual, "targetOrigin": target}})),
    )
    .await;
    [read, write, invoke, start].map(|reply| {
        // Anything else, such as 400, is a mistake of this test and not a
        // refusal by the boundary.
        assert!(
            reply.status.is_success()
                || [
                    StatusCode::FORBIDDEN,
                    StatusCode::NOT_FOUND,
                    StatusCode::PRECONDITION_FAILED
                ]
                .contains(&reply.status),
            "{} {}",
            reply.status,
            reply.body
        );
        reply.status.is_success()
    })
}

#[tokio::test]
async fn a_successor_adds_changes_and_removes_every_hierarchy_boundary() {
    let mut bounded = officer_project();
    bounded["package"] = json!({"sourceRevision": "within-chain"});
    bounded["recordTypes"]["unit-assignment"]["fields"]
        .as_array_mut()
        .unwrap()
        .push(json!({"id": "confirmed", "type": "boolean", "required": true, "classification": "internal"}));
    for member in ["readableFields", "writableFields"] {
        bounded["accessProfiles"]["org-admin"]["permissions"]["records"][1][member]
            .as_array_mut()
            .unwrap()
            .push(json!("confirmed"));
    }
    let mut changed = bounded.clone();
    changed["recordTypes"]["unit-assignment"]["membership"]["active"] = json!("confirmed");
    let removed = without_boundaries(bounded.clone());

    let admin = claims_for("admin-user", "org:admin");
    let (base, _base_dir) = package(&without_the_hierarchy(bounded.clone()), None).await;
    let fixture = activate(TestDatabase::create(4).await, &base, None).await;
    let mut router = registry_breg::api::router(fixture.service());
    let mut unit = async |name: &str, parent: Option<&str>| {
        let mut data = json!({"name": name});
        if let Some(parent) = parent {
            data["parentUnit"] = json!(parent);
        }
        create_record(&mut router, admin.clone(), "org-admin", "org-units", data)
            .await
            .0
    };
    let a = unit("A", None).await;
    let a1 = unit("A1", Some(&a)).await;
    let b = unit("B", None).await;
    let inside = create_dual(&mut router, &admin, &a1, &a1).await;
    let outside = create_dual(&mut router, &admin, &b, &b).await;
    assert_eq!(alice_reaches(&mut router, &inside, &a).await, [true; 4]);
    assert_eq!(alice_reaches(&mut router, &outside, &b).await, [true; 4]);

    let (added, _added_dir) = package(&bounded, Some(&base)).await;
    let fixture = activate(fixture.database, &added, Some(&fixture.identity)).await;
    let mut router = registry_breg::api::router(fixture.service());
    assert_eq!(alice_reaches(&mut router, &inside, &a).await, [false; 4]);
    create_record(
        &mut router,
        admin.clone(),
        "org-admin",
        "unit-assignments",
        json!({"unit": a, "subject": "alice", "active": true, "confirmed": false}),
    )
    .await;
    assert_eq!(alice_reaches(&mut router, &inside, &a).await, [true; 4]);
    assert_eq!(alice_reaches(&mut router, &outside, &b).await, [false; 4]);

    // The assignment is active but not confirmed, so the new source field
    // takes the reach away and a confirmed assignment to B gives another.
    let (confirmed, _confirmed_dir) = package(&changed, Some(&added)).await;
    let fixture = activate(fixture.database, &confirmed, Some(&fixture.identity)).await;
    let mut router = registry_breg::api::router(fixture.service());
    assert_eq!(alice_reaches(&mut router, &inside, &a).await, [false; 4]);
    create_record(
        &mut router,
        admin.clone(),
        "org-admin",
        "unit-assignments",
        json!({"unit": b, "subject": "alice", "active": false, "confirmed": true}),
    )
    .await;
    assert_eq!(alice_reaches(&mut router, &outside, &b).await, [true; 4]);

    let (unbounded, _unbounded_dir) = package(&removed, Some(&confirmed)).await;
    let fixture = activate(fixture.database, &unbounded, Some(&fixture.identity)).await;
    let mut router = registry_breg::api::router(fixture.service());
    assert_eq!(alice_reaches(&mut router, &inside, &a).await, [true; 4]);
    assert_eq!(alice_reaches(&mut router, &outside, &b).await, [true; 4]);
    let left: i64 = fixture
        .database
        .admin
        .query_one(
            "SELECT count(*)::bigint FROM pg_catalog.pg_proc WHERE proname LIKE 'within\\_%' OR proname LIKE 'breg\\_within\\_%'",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(left, 0, "no helper of a removed boundary stays");
    fixture.finish().await;
}

/// The review of a boundary beside a changed Action names no step, and the
/// check of the stored Records does not depend on one.
#[tokio::test]
async fn a_reviewed_boundary_over_a_stored_cycle_is_refused_before_maintenance() {
    let mut bounded = officer_project();
    bounded["package"] = json!({"sourceRevision": "within-chain"});
    let admin = claims_for("admin-user", "org:admin");
    let (base, _base_dir) = package(&without_the_hierarchy(bounded.clone()), None).await;
    let fixture = activate(TestDatabase::create(4).await, &base, None).await;
    let mut router = registry_breg::api::router(fixture.service());
    let (upper, _) = create_record(
        &mut router,
        admin.clone(),
        "org-admin",
        "org-units",
        json!({"name": "Upper"}),
    )
    .await;
    let (lower, _) = create_record(
        &mut router,
        admin.clone(),
        "org-admin",
        "org-units",
        json!({"name": "Lower", "parentUnit": upper}),
    )
    .await;
    let path = format!("/v1/records/org-units/{upper}");
    let patch = async |router: &mut axum::Router, member: &str, value: &str| {
        let current = call_api(
            router,
            admin.clone(),
            "org-admin",
            Method::GET,
            &path,
            None,
            None,
        )
        .await;
        assert_eq!(current.status, StatusCode::OK, "{member}: {}", current.body);
        let etag = current.etag.expect("etag");
        let reply = call_api(
            router,
            admin.clone(),
            "org-admin",
            Method::PATCH,
            &path,
            Some(&etag),
            Some(json!([{"op": "add", "path": format!("/data/{member}"), "value": value}])),
        )
        .await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    };
    patch(&mut router, "parentUnit", &lower).await;

    let (added, _added_dir) = package(&bounded, Some(&base)).await;
    assert!(
        !added
            .manifest()
            .migration_plan
            .reviewed_descriptors
            .is_empty(),
        "the package carries a review"
    );
    assert_eq!(
        apply(&fixture.database, &added, Some(&fixture.identity))
            .await
            .expect_err("a stored cycle is refused"),
        MigrationError::HierarchyCycle {
            entity_id: "org-unit".to_owned()
        }
    );
    // The active package still takes writes, so maintenance never began.
    patch(&mut router, "name", "Renamed").await;
    fixture.finish().await;
}
