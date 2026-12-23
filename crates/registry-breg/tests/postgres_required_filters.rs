// SPDX-License-Identifier: Apache-2.0

//! `requiredFilters` on a list grant, against a real PostgreSQL database.

#![cfg(feature = "postgres-test")]

#[path = "support/postgres_harness.rs"]
#[allow(dead_code)]
mod postgres_harness;

use axum::{
    body::{to_bytes, Body},
    http::{Method, Request, StatusCode},
    Router,
};
use postgres_harness::TestDatabase;
use registry_breg::api::{
    authenticated_router, HttpService, ReadRuntimeIdentity, ReadinessProbe, ServiceFuture,
};
use registry_breg::auth::{AuthorityClaimConfig, RegistryAuthenticator};
use registry_breg::cursor::CursorCodec;
use registry_breg::data::{DataError, DataExportPlan};
use registry_breg::generated_ddl::PolicyRoleKind;
use registry_breg::postgres::{
    initialize_compiled_registry_state_for_test, install_compiled_schema, ClaimContext,
    PostgresRecordMutationService, PostgresRecordReadService, PostgresRevisionReadService,
    RegistryLockKey, RegistryStateTestIdentity, RowBoundaryContext,
};
use registry_breg::{
    compile_project, parse_project_json, parse_project_yaml, CompileProfile, CompiledRegistry,
};
use registry_platform_audit::AuditProfile;
use registry_platform_httputil::FetchUrlPolicy;
use registry_platform_oidc::{JwksFetcher, JwksFetcherConfig};
use registry_platform_testing::{oidc_verifier_config, MockIdp};
use serde_json::{json, Value};
use std::{sync::Arc, time::Duration};
use tower::ServiceExt;
use zeroize::Zeroizing;

const PACKAGE: &str = "required-filters-test";
const AUDIENCE: &str = "urn:breg:required-filters-test";
const ROWS: [(&str, &str, bool); 3] = [
    ("00000000-0000-4000-8000-000000000011", "visible", true),
    ("00000000-0000-4000-8000-000000000012", "visible", true),
    ("00000000-0000-4000-8000-000000000013", "other", false),
];

struct Ready;
impl ReadinessProbe for Ready {
    fn is_ready(&self) -> ServiceFuture<'_, bool> {
        Box::pin(async { true })
    }
}

fn source() -> Value {
    json!({"datasets":{"records": {}},
        "apiVersion":"id.registrystack.org/formats/breg/project/v1", "kind":"BRegProject",
        "project":{"id":PACKAGE,"version":"1","defaultLanguage":"en","canonicalBaseIri":"https://registry.example.test"},
        "recordTypes":{"item": {"primaryDataset":"records","route":"items","mutationMode":"mutable","classification":"internal",
            "fields":[{"id":"label","type":"string","maximumLength":64,"required":true,"classification":"internal"},
                      {"id":"code","type":"string","maximumLength":64,"required":true,"classification":"internal"},
                      {"id":"published","type":"boolean","required":true,"classification":"internal"}]}},
        "accessProfiles":{"reader": {"default":true,"principalClaim":"sub","requiredScopes":"unrestricted",
            "permissions":{"records":[{"recordType":"item","operations":["get","list"],"rowBoundaries":"unrestricted",
                "readableFields":["label"],"filterableFields":["label"],
                "requiredFilters":[{"fields":["label"]}]}]}}}
    })
}

fn compiled(source: &Value) -> CompiledRegistry {
    compile_project(
        &parse_project_json(&serde_json::to_vec(&source).unwrap()).unwrap(),
        &[],
        CompileProfile::Authoring,
    )
    .unwrap()
}

fn public_read_registry() -> CompiledRegistry {
    let project = parse_project_yaml(include_bytes!("fixtures/public-read-ceiling/registry.yaml"))
        .expect("the public read fixture parses");
    compile_project(&project, &[], CompileProfile::Authoring)
        .expect("the public read fixture compiles")
}

#[test]
fn compiled_context_requires_the_configured_fixed_boundary_value() {
    let registry = public_read_registry();
    let context = |value: &str| {
        ClaimContext::for_compiled(
            &registry,
            "item",
            Some("reader-subject".to_owned()),
            "reader",
            None,
            vec![RowBoundaryContext::Equals {
                field: "published".to_owned(),
                value: value.to_owned(),
            }],
        )
    };
    assert!(context("true").is_ok());
    assert!(context("false").is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn postgres_keeps_the_fixed_boundary_from_the_installed_package() {
    let registry = public_read_registry();
    let table = format!(
        "registry_data.\"{}\"",
        registry.entities()["item"].physical_table
    );
    let (database, _, _) = setup_with(registry, &ROWS).await;
    let revision: String = database
        .admin
        .query_one(
            &format!("SELECT DISTINCT active_package_revision FROM {table}"),
            &[],
        )
        .await
        .unwrap()
        .get(0);
    let pool = database.runtime_config.build_pool().unwrap();
    let mut client = pool.get_for_test().await.unwrap();
    let transaction = client.transaction().await.unwrap();
    transaction
        .batch_execute(&database.set_policy_role(PolicyRoleKind::Record, "reader"))
        .await
        .unwrap();
    let mut observed = Vec::new();
    for boundary in ["true", "false"] {
        let context =
            json!([{"field":"published","operator":"equals","values":[boundary]}]).to_string();
        transaction
            .query_one(
                "SELECT set_config('registry.access_profile', 'reader', true),
                    set_config('registry.principal', 'reader-subject', true),
                    set_config('registry.row_boundaries', $1, true),
                    set_config('registry.active_package_revision', $2, true)",
                &[&context, &revision],
            )
            .await
            .unwrap();
        let rows: i64 = transaction
            .query_one(&format!("SELECT count(*) FROM {table}"), &[])
            .await
            .unwrap()
            .get(0);
        observed.push(rows);
    }
    transaction.rollback().await.unwrap();
    drop(client);
    database.cleanup().await;
    assert_eq!(observed, [2, 0]);
}

async fn setup() -> (TestDatabase, Router, MockIdp) {
    setup_with(compiled(&source()), &ROWS).await
}

async fn setup_with(
    registry: CompiledRegistry,
    rows: &[(&str, &str, bool)],
) -> (TestDatabase, Router, MockIdp) {
    let database = TestDatabase::create(2).await;
    let registry = Arc::new(registry);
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
            database_id: "required-filters-database",
            label: "required-filters-package-1",
        },
    )
    .await
    .unwrap();
    let entity = &registry.entities()["item"];
    for (id, label, published) in rows {
        database
            .admin
            .execute(
                &format!(
                    "INSERT INTO registry_data.\"{}\" (record_id,record_revision,record_lifecycle,active_package_revision,\"{}\",\"{}\",\"{}\")
                     VALUES ($1::text::uuid,1,'active',$3,$2,$4,$1)",
                    entity.physical_table, entity.fields["label"].physical_name,
                    entity.fields["published"].physical_name,
                    entity.fields["code"].physical_name,
                ),
                &[id, label, &identity.activation_id, published],
            )
            .await
            .unwrap();
    }
    drop(migration);
    task.abort();
    let idp = MockIdp::start().await;
    let keys = Arc::new(JwksFetcher::new_with_fetch_url_policy(
        idp.jwks_uri(),
        JwksFetcherConfig::defaults(),
        FetchUrlPolicy::https_or_loopback(),
    ));
    let mut verifier = oidc_verifier_config(idp.issuer(), vec![AUDIENCE.to_owned()]);
    verifier.allowed_clients = vec!["portal".into()];
    let auth = Arc::new(
        RegistryAuthenticator::new(
            &registry,
            verifier,
            keys,
            AuthorityClaimConfig::new("sub", None),
        )
        .unwrap(),
    );
    let mut cursor_key = Zeroizing::new(vec![0; 32]);
    getrandom::fill(cursor_key.as_mut_slice()).expect("generate a test cursor key");
    let cursors = Arc::new(CursorCodec::new(cursor_key, Duration::from_secs(300)).unwrap());
    let pool = database.runtime_config.build_pool().unwrap();
    let lock = RegistryLockKey::derive(PACKAGE).unwrap();
    let timeout = Duration::from_secs(2);
    let mut audit_key = Zeroizing::new(vec![0; 32]);
    getrandom::fill(audit_key.as_mut_slice()).expect("generate a test audit key");
    let audit = database.audit(AuditProfile::production_from_secret_bytes(audit_key).unwrap());
    let reads = PostgresRecordReadService::new(
        pool.clone(),
        registry.clone(),
        identity.clone(),
        lock,
        timeout,
        audit.clone(),
        cursors.clone(),
    );
    let revisions = PostgresRevisionReadService::new(
        pool.clone(),
        registry.clone(),
        identity.clone(),
        lock,
        timeout,
        audit.clone(),
    );
    let mutations = PostgresRecordMutationService::new(
        pool,
        registry.clone(),
        identity.clone(),
        "required-filters-instance",
        lock,
        timeout,
        audit,
    );
    let service = HttpService::new(
        registry,
        ReadRuntimeIdentity {
            package_revision: identity.activation_id,
            schema_fingerprint: identity.schema_fingerprint,
        },
        Arc::new(reads),
        Arc::new(Ready),
        cursors,
    )
    .with_postgres_revisions(Arc::new(revisions))
    .with_postgres_mutations(Arc::new(mutations));
    (database, authenticated_router(Arc::new(service), auth), idp)
}

async fn list(app: &Router, idp: &MockIdp, query: &str) -> (StatusCode, Value) {
    request(
        app,
        idp,
        Method::GET,
        &format!("/v1/records/items{query}"),
        None,
    )
    .await
}

async fn request(
    app: &Router,
    idp: &MockIdp,
    method: Method,
    path: &str,
    payload: Option<Value>,
) -> (StatusCode, Value) {
    let token = idp.mint_token(json!({"aud":AUDIENCE,"sub":"reader-subject","client_id":"portal","scope":"registry.read","registry_actor_kind":"service"}));
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(method)
                .uri(path)
                .header("authorization", format!("Bearer {token}"))
                .header("content-type", "application/json")
                .body(payload.map_or_else(Body::empty, |value| Body::from(value.to_string())))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap())
}

fn labels(body: &Value) -> Vec<String> {
    body["items"]
        .as_array()
        .unwrap_or_else(|| panic!("a page of items: {body}"))
        .iter()
        .map(|item| item["domainData"]["label"].as_str().unwrap().to_owned())
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_public_read_profile_keeps_its_filter_projection_and_row_ceiling() {
    let registry = public_read_registry();
    assert!(matches!(
        DataExportPlan::from_compiled(&registry, "item", "reader", ["label"]),
        Err(DataError::InvalidBinding)
    ));
    assert!(DataExportPlan::from_compiled(&registry, "item", "operator", ["label"]).is_ok());

    let hidden = "00000000-0000-4000-8000-000000000019";
    let rows = [ROWS[0], (hidden, "visible", false)];
    let (database, app, idp) = setup_with(registry, &rows).await;
    let filter = "?$filter=label%20eq%20'visible'";
    let (status, body) = list(&app, &idp, filter).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(labels(&body), ["visible"]);
    assert_eq!(body["items"][0]["recordId"], ROWS[0].0);
    assert_eq!(body["items"][0]["domainData"], json!({"label":"visible"}));
    assert!(body.get("count").is_none());
    assert!(body["pageInfo"]["nextCursor"].is_null());

    for (record, expected) in [(ROWS[0].0, StatusCode::OK), (hidden, StatusCode::NOT_FOUND)] {
        let (status, body) = request(
            &app,
            &idp,
            Method::GET,
            &format!("/v1/records/items/{record}"),
            None,
        )
        .await;
        assert_eq!(status, expected, "{body}");
        let (status, body) = request(
            &app,
            &idp,
            Method::POST,
            "/v1/records/items:lookup",
            Some(json!({"selector":"by-code","values":{"code":record}})),
        )
        .await;
        assert_eq!(status, expected, "{body}");
    }

    for (query, code) in [
        ("", "query.filter-required"),
        ("?$filter=label%20eq%20'viz'", "query.filter-required"),
        ("?$filter=published%20eq%20true", "query.invalid"),
        (
            "?$filter=label%20eq%20'visible'&$count=true",
            "query.invalid",
        ),
    ] {
        let (status, body) = list(&app, &idp, query).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{query}: {body}");
        assert_eq!(body["code"], code);
        if code == "query.filter-required" {
            assert_eq!(
                body["requiredFilters"],
                json!([{"fields": ["label"], "minimumLength": 4}]),
                "{query}: {body}"
            );
            assert!(!body.to_string().contains("viz"));
        }
    }
    for (method, path) in [
        (
            Method::GET,
            format!(
                "/v1/records/items/{}/revisions?accessProfile=operator",
                ROWS[0].0
            ),
        ),
        (
            Method::POST,
            "/v1/records/items?accessProfile=operator".to_owned(),
        ),
    ] {
        let (status, body) = request(&app, &idp, method, &path, None).await;
        assert!(
            matches!(status, StatusCode::FORBIDDEN | StatusCode::NOT_FOUND),
            "{path}: {body}"
        );
    }
    database.assert_every_audit_request_answered_once();
    let records = database.audit_records();
    assert!(records.iter().any(|entry| {
        entry["selectedAccessProfile"] == "reader"
            && entry["operationId"] == "records.item.list"
            && entry["phase"] == "attempt"
            && entry["principalReference"].is_string()
    }));
    assert!(!serde_json::to_string(&records)
        .unwrap()
        .contains("reader-subject"));
    database.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_list_without_the_required_filter_is_refused() {
    let (database, app, idp) = setup().await;
    let (status, body) = list(&app, &idp, "").await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["code"], "query.filter-required");
    assert_eq!(body["requiredFilters"], json!([{"fields": ["label"]}]));
    let (status, body) = list(&app, &idp, "?$filter=label%20ne%20'other'").await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["code"], "query.filter-required");
    database.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_list_with_the_required_filter_returns_only_the_matching_rows() {
    let (database, app, idp) = setup().await;
    let (status, body) = list(&app, &idp, "?$filter=label%20eq%20'visible'").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(labels(&body), ["visible", "visible"]);
    database.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_continuation_cursor_keeps_the_filter_and_cannot_drop_or_swap_it() {
    let (database, app, idp) = setup().await;
    let (status, first) = list(&app, &idp, "?$filter=label%20eq%20'visible'&limit=1").await;
    assert_eq!(status, StatusCode::OK, "{first}");
    assert_eq!(labels(&first), ["visible"]);
    let cursor = first["pageInfo"]["nextCursor"]
        .as_str()
        .expect("the first page continues")
        .to_owned();

    // The cursor alone carries the filter, so the next page holds only the
    // other matching row and never the row the filter excludes.
    let (status, second) = list(&app, &idp, &format!("?cursor={cursor}")).await;
    assert_eq!(status, StatusCode::OK, "{second}");
    assert_eq!(labels(&second), ["visible"]);
    assert!(second["pageInfo"]["nextCursor"].is_null(), "{second}");

    // A continuation request accepts no filter of its own, so a cursor cannot
    // be reused under a different one.
    let (status, swapped) = list(
        &app,
        &idp,
        &format!("?cursor={cursor}&$filter=label%20eq%20'other'"),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{swapped}");
    assert_eq!(swapped["code"], "query.invalid");
    database.cleanup().await;
}
