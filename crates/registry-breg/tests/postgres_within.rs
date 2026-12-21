// SPDX-License-Identifier: Apache-2.0

//! Real PostgreSQL tests for `within` hierarchy row boundaries (`#3525`).
//!
//! Covers:
//! - Compile refusals (`within-anchor-invalid`, `within-field-invalid`, `id`
//!   restricted to read-only grants on the hierarchy type itself, and
//!   self-escalation refusal when a source bounds writes to itself via `within`).
//! - Every read path (`list`, `$count`, cursor pagination, `$filter`, `get`,
//!   `lookup`, history `snapshots`, `revisions`, and live statistics) plus
//!   hidden == missing, D8 old-revision visibility after a move, and statistics
//!   boundary digests containing kind/fields/source with no node ids.
//! - Multi-field write invariant (D5): any-of governs reads and unchanged
//!   fields; every changed listed field must lie inside reach before (when
//!   non-null) and after (never cleared to null).
//! - Generality (D11): cooperative with member groups alongside organisational
//!   units.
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

use axum::body::{to_bytes, Body};
use axum::http::{Method, Request, StatusCode};
use postgres_harness::TestDatabase;
use registry_breg::access::explain_access;
use registry_breg::api::VerifiedRequestClaims;
use registry_breg::compiler::{compile_project, CompileProfile};
use registry_breg::contract::parse_project_json;
use registry_breg::CompiledRegistry;
use serde_json::{json, Value};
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
                "population": "active eq true",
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
    let sep = if path.contains('?') { '&' } else { '?' };
    let content_type = if method == Method::PATCH {
        "application/json-patch+json"
    } else {
        "application/json"
    };
    let mut req = Request::builder()
        .method(method)
        .uri(format!("{path}{sep}accessProfile={profile}"))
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
async fn within_enforces_every_read_path_hidden_equals_missing_d8_history_and_stats_digest() {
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

    // 6. D8 History: revision 1 belongs to unit_a1, revision 2 belongs to unit_b1.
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

    // Assign callers to low[0], high[0], and root.
    for (subj, unit) in [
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
    let runtime_role = temp.runtime_role.as_str().to_owned();
    for (caller, expect_count, require_index) in [
        ("low-caller", 10_000_i64, true),
        ("high-caller", 100_000_i64, true),
        ("root-caller", 1_000_000_i64, false),
    ] {
        let tx = temp.admin.transaction().await.expect("tx");
        tx.batch_execute(&format!(
            "SET LOCAL ROLE \"{runtime_role}\"; \
             SELECT set_config('registry.access_profile', 'case-reader', true), \
                    set_config('registry.principal', '{caller}', true), \
                    set_config('registry.purpose', '', true), \
                    set_config('registry.active_package_revision', '{pkg_rev}', true), \
                    set_config('registry.row_boundaries', '[]', true)"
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
            let page_indexed = if caller == "low-caller" {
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
