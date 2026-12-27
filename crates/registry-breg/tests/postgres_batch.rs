// SPDX-License-Identifier: Apache-2.0

#![cfg(feature = "postgres-test")]

#[path = "support/postgres_harness.rs"]
#[allow(dead_code)]
mod postgres_harness;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use axum::body::{to_bytes, Body};
use axum::http::{HeaderName, HeaderValue, Method, Request, StatusCode};
use postgres_harness::TestDatabase;
use registry_breg::api::{
    router, HttpService, ReadRuntimeIdentity, ReadinessProbe, ServiceFuture, VerifiedClaimValue,
    VerifiedRequestClaims,
};
use registry_breg::audit::RegistryAudit;
use registry_breg::compiler::{compile_project, CompileProfile};
use registry_breg::contract::parse_project_json;
use registry_breg::cursor::CursorCodec;
use registry_breg::mutation::MutationFaultPoint;
use registry_breg::postgres::{
    initialize_compiled_registry_state_for_test, install_compiled_schema, test_activation_id,
    PostgresRecordMutationService, PostgresRecordReadService, RegistryLockKey,
    RegistryStateTestIdentity,
};
use registry_platform_audit::AuditProfile;
use serde_json::{json, Value};
use tower::Service as _;
use uuid::Uuid;
use zeroize::Zeroizing;

const PRINCIPAL: &str = "batch-principal-must-not-enter-audit";
const RECORD_CANARY: &str = "batch-record-value-must-not-enter-audit";
const REASON_CANARY: &str = "effective-date-corrected-batch-canary";
const SOURCE_CANARY: &str = "case-document:batch-source-canary";

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn real_postgres_batch_is_bounded_authorized_atomic_and_exactly_replayable() {
    let database = TestDatabase::create(8).await;
    let (migration, migration_task) = database.connect_migration().await;
    let registry = Arc::new(compiled_registry());
    database.provision_policy_roles(&registry).await;
    install_compiled_schema(&migration, &registry, &database.runtime_role)
        .await
        .expect("migration installs the compiler-owned schema");
    let identity = initialize_compiled_registry_state_for_test(
        &migration,
        &database.runtime_role,
        &registry,
        RegistryStateTestIdentity {
            package_id: "batch-registry",
            database_id: "batch-database",
            label: "package-batch-1",
        },
    )
    .await
    .expect("active package identity is initialized");
    migration_task.abort();

    let pool = database
        .runtime_config
        .build_pool()
        .expect("bounded runtime pool builds");
    let lock_key = RegistryLockKey::derive("batch-registry").expect("lock key is valid");
    let audit = database.audit(
        AuditProfile::production_from_secret_bytes(vec![0x6b; 32].into())
            .expect("test audit profile is keyed"),
    );
    let app = mutation_router(
        pool.clone(),
        registry.clone(),
        identity.clone(),
        lock_key,
        audit.clone(),
        None,
    );
    let authorized_claims = claims(PRINCIPAL, "case-management", "zone-a");
    let table = &registry.entities()["widget"].physical_table;

    let openapi = send(
        &app,
        Method::GET,
        "/openapi.json",
        Some(authorized_claims.clone()),
        &[],
        vec![],
    )
    .await;
    assert_eq!(openapi.status(), StatusCode::OK);
    let openapi = body_json(openapi).await;
    assert_eq!(
        openapi["paths"]["/v1/records/widgets:batch"]["post"]["x-registry-maximumItems"],
        3
    );
    assert!(openapi["paths"]["/v1/records/widgets:batch"]["post"]["requestBody"].is_object());

    let seed = send_json(
        &app,
        "/v1/records/widgets",
        Some(authorized_claims.clone()),
        "seed-key",
        json!({"data": {
            "jurisdiction": "zone-a", "label": RECORD_CANARY, "secret": "hidden", "quantity": 1
        }}),
    )
    .await;
    assert_eq!(seed.status(), StatusCode::CREATED);
    let seed_etag = header(&seed, "etag");
    let seed_body = body_json(seed).await;
    let seed_id = seed_body["data"]["recordId"]
        .as_str()
        .expect("seed id")
        .to_owned();

    let batch_body = json!({
        "changeContext": {
            "kind": "correction",
            "reasonCode": REASON_CANARY,
            "sourceReferences": [SOURCE_CANARY]
        },
        "items": [
            {"operation":"create", "data": {
                "jurisdiction":"zone-a", "label":"batch-created", "secret":"not-disclosed", "quantity":2
            }},
            {"operation":"patch", "recordId":seed_id, "ifMatch":seed_etag, "patch":[
                {"op":"replace", "path":"/data/label", "value":"batch-patched"}
            ]}
        ]
    });
    let before = effect_counts(&database, table).await;
    let first = send_json(
        &app,
        "/v1/records/widgets:batch",
        Some(authorized_claims.clone()),
        "batch-key",
        batch_body.clone(),
    )
    .await;
    assert_eq!(first.status(), StatusCode::OK);
    let first_bytes = response_bytes(first).await;
    let first_json: Value = serde_json::from_slice(&first_bytes).expect("batch response JSON");
    assert_snapshot_reference(&first_json["snapshot"]);
    assert!(first_json.get("changeContext").is_none());
    let items = first_json["results"]
        .as_array()
        .expect("ordered batch results");
    assert_eq!(items.len(), 2);
    assert_eq!(items[0]["operation"], "create");
    assert_eq!(items[0]["record"]["domainData"]["label"], "batch-created");
    assert_eq!(items[0]["record"]["revisionId"], "1");
    assert_eq!(items[1]["record"]["recordId"], seed_id);
    assert_eq!(items[1]["operation"], "patch");
    assert_eq!(items[1]["record"]["domainData"]["label"], "batch-patched");
    assert_eq!(items[1]["record"]["revisionId"], "2");
    assert!(items
        .iter()
        .all(|item| item["record"]["domainData"].get("secret").is_none()));
    assert!(items.iter().all(|item| {
        let object = item.as_object().expect("batch result is an object");
        let record = object["record"].as_object().expect("nested Record");
        object.len() == 3
            && ["operation", "record", "etag"]
                .iter()
                .all(|member| object.contains_key(*member))
            && record.len() == 3
            && ["recordId", "revisionId", "domainData"]
                .iter()
                .all(|member| record.contains_key(*member))
    }));
    let after = effect_counts(&database, table).await;
    assert_eq!(after.current, before.current + 1);
    assert_eq!(after.revisions, before.revisions + 2);
    assert_eq!(after.outbox, before.outbox + 2);
    assert_eq!(after.idempotency, before.idempotency + 1);
    assert_eq!(after.commits, before.commits + 1);
    assert_eq!(after.commit_members, before.commit_members + 2);
    let context = database
        .admin
        .query_one(
            "SELECT convert_from(change_context, 'UTF8')
               FROM registry_internal.registry_revision_commits
              WHERE commit_position = 2",
            &[],
        )
        .await
        .expect("administrator inspects stored restricted change context")
        .get::<_, String>(0);
    assert!(context.contains(REASON_CANARY));
    assert!(context.contains(SOURCE_CANARY));

    let replay = send_json(
        &app,
        "/v1/records/widgets:batch",
        Some(authorized_claims.clone()),
        "batch-key",
        batch_body.clone(),
    )
    .await;
    assert_eq!(replay.status(), StatusCode::OK);
    assert_eq!(response_bytes(replay).await, first_bytes);
    assert_eq!(
        effect_counts(&database, table).await.without_audit(),
        after.without_audit()
    );

    let concurrent_before = effect_counts(&database, table).await;
    let left = send_json(
        &app,
        "/v1/records/widgets:batch",
        Some(authorized_claims.clone()),
        "batch-key",
        batch_body.clone(),
    );
    let right = send_json(
        &app,
        "/v1/records/widgets:batch",
        Some(authorized_claims.clone()),
        "batch-key",
        batch_body.clone(),
    );
    let (left, right) = tokio::join!(left, right);
    assert_eq!(left.status(), StatusCode::OK);
    assert_eq!(right.status(), StatusCode::OK);
    assert_eq!(response_bytes(left).await, first_bytes);
    assert_eq!(response_bytes(right).await, first_bytes);
    assert_eq!(
        effect_counts(&database, table).await.without_audit(),
        concurrent_before.without_audit(),
        "concurrent exact replay cannot repeat any mutation effect"
    );

    let changed_order = json!({
        "changeContext": batch_body["changeContext"].clone(),
        "items": [batch_body["items"][1].clone(), batch_body["items"][0].clone()]
    });
    let conflict = send_json(
        &app,
        "/v1/records/widgets:batch",
        Some(authorized_claims.clone()),
        "batch-key",
        changed_order,
    )
    .await;
    assert_eq!(conflict.status(), StatusCode::CONFLICT);
    assert_eq!(body_json(conflict).await["code"], "idempotency.key-reused");

    let changed_context = json!({
        "changeContext": {
            "kind": "correction",
            "reasonCode": "different-reason"
        },
        "items": batch_body["items"].clone()
    });
    let conflict = send_json(
        &app,
        "/v1/records/widgets:batch",
        Some(authorized_claims.clone()),
        "batch-key",
        changed_context,
    )
    .await;
    assert_eq!(conflict.status(), StatusCode::CONFLICT);
    assert_eq!(body_json(conflict).await["code"], "idempotency.key-reused");

    for (label, uri, changed_claims, changed_body) in [
        (
            "etag",
            "/v1/records/widgets:batch",
            authorized_claims.clone(),
            json!({"items":[
                batch_body["items"][0].clone(),
                {"operation":"patch", "recordId":seed_id, "ifMatch":"\"breg-different\"", "patch":[
                    {"op":"replace", "path":"/data/label", "value":"batch-patched"}
                ]}
            ]}),
        ),
        (
            "purpose",
            "/v1/records/widgets:batch",
            claims(PRINCIPAL, "case-review", "zone-a"),
            batch_body.clone(),
        ),
        (
            "boundary",
            "/v1/records/widgets:batch",
            claims(PRINCIPAL, "case-management", "zone-b"),
            batch_body.clone(),
        ),
        (
            "profile-and-projection",
            "/v1/records/widgets:batch?accessProfile=operator-minimal",
            authorized_claims.clone(),
            batch_body.clone(),
        ),
    ] {
        let response = send_json(&app, uri, Some(changed_claims), "batch-key", changed_body).await;
        assert_eq!(response.status(), StatusCode::CONFLICT, "{label}");
        assert_eq!(body_json(response).await["code"], "idempotency.key-reused");
    }

    // Keys are per caller: the same key from another principal is that
    // principal's own unspent key, so the batch executes as a fresh write and
    // is refused by the stale record version it carries, committing nothing.
    let before_principal = effect_counts(&database, table).await;
    let other_principal = send_json(
        &app,
        "/v1/records/widgets:batch",
        Some(claims("different-principal", "case-management", "zone-a")),
        "batch-key",
        batch_body.clone(),
    )
    .await;
    assert_eq!(other_principal.status(), StatusCode::CONFLICT);
    assert_eq!(
        body_json(other_principal).await["code"],
        "mutation.conflict"
    );
    assert_eq!(
        effect_counts(&database, table).await.without_audit(),
        before_principal.without_audit(),
        "another caller's fresh batch cannot commit a prefix"
    );

    // Past the receipt horizon the exact retry is answered 410 and never
    // executes: the key stays spent although its held response is gone.
    database
        .admin
        .execute(
            "UPDATE registry_internal.registry_idempotency
                SET created_at = CURRENT_TIMESTAMP - INTERVAL '9 days',
                    receipt_expires_at = CURRENT_TIMESTAMP - INTERVAL '2 days'
              WHERE idempotency_key = 'batch-key'",
            &[],
        )
        .await
        .expect("administrator ages the batch receipt past its horizon");
    let before_expired = effect_counts(&database, table).await;
    let expired = send_json(
        &app,
        "/v1/records/widgets:batch",
        Some(authorized_claims.clone()),
        "batch-key",
        batch_body.clone(),
    )
    .await;
    assert_eq!(expired.status(), StatusCode::GONE);
    assert_eq!(body_json(expired).await["code"], "idempotency.expired");
    assert_eq!(
        effect_counts(&database, table).await.without_audit(),
        before_expired.without_audit(),
        "an expired key never executes again"
    );

    let mut changed_identity = identity.clone();
    changed_identity.activation_id = test_activation_id("package-batch-2");
    let changed_package_app = mutation_router(
        pool.clone(),
        registry.clone(),
        changed_identity,
        lock_key,
        audit.clone(),
        None,
    );
    let changed_package = send_json(
        &changed_package_app,
        "/v1/records/widgets:batch",
        Some(authorized_claims.clone()),
        "batch-key",
        batch_body.clone(),
    )
    .await;
    assert_eq!(changed_package.status(), StatusCode::SERVICE_UNAVAILABLE);

    let before_atomic = effect_counts(&database, table).await;
    let invalid_later = json!({"items": [
        {"operation":"create", "data": {
            "jurisdiction":"zone-a", "label":"must-roll-back", "secret":"x", "quantity":4
        }},
        {"operation":"patch", "recordId":seed_id, "ifMatch":"\"breg-stale\"", "patch":[
            {"op":"replace", "path":"/data/label", "value":"never"}
        ]}
    ]});
    let failed = send_json(
        &app,
        "/v1/records/widgets:batch",
        Some(authorized_claims.clone()),
        "rollback-key",
        invalid_later,
    )
    .await;
    assert_eq!(failed.status(), StatusCode::PRECONDITION_FAILED);
    assert_eq!(
        effect_counts(&database, table).await.without_audit(),
        before_atomic.without_audit(),
        "a later invalid item cannot commit a valid prefix"
    );

    for (key, body) in [
        ("empty", json!({"items":[]})),
        (
            "too-many",
            json!({"items":[
                {"operation":"create","data":{}}, {"operation":"create","data":{}},
                {"operation":"create","data":{}}, {"operation":"create","data":{}}
            ]}),
        ),
        (
            "extra-root",
            json!({"items":[{"operation":"create","data":{}}],"extra":true}),
        ),
        (
            "client-id",
            json!({"items":[{"operation":"create","recordId":seed_id,"data":{}}]}),
        ),
        (
            "tombstone",
            json!({"items":[{"operation":"tombstone","recordId":seed_id}]}),
        ),
        (
            "retired-patch-record-identifier",
            json!({"items":[{"operation":"patch","recordIdentifier":seed_id,"ifMatch":"\"breg-etag\"","patch":[
                {"op":"replace","path":"/data/label","value":"never"}
            ]}]}),
        ),
        (
            "invalid-uuid",
            json!({"items":[{"operation":"patch","recordId":"NOT-A-UUID","ifMatch":"\"breg-etag\"","patch":[
                {"op":"replace","path":"/data/label","value":"never"}
            ]}]}),
        ),
        (
            "unwritable-field",
            json!({"items":[{"operation":"create","data":{
                "jurisdiction":"zone-a","label":"never-locked","locked":"forbidden","quantity":1
            }}]}),
        ),
    ] {
        let refused = send_json(
            &app,
            "/v1/records/widgets:batch",
            Some(authorized_claims.clone()),
            key,
            body,
        )
        .await;
        assert_eq!(refused.status(), StatusCode::BAD_REQUEST, "{key}");
    }
    let oversized = json!({"items":[{"operation":"create","data":{
        "jurisdiction":"zone-a","label":"x","secret":"z".repeat(9000),"quantity":1
    }}]});
    let refused = send_json(
        &app,
        "/v1/records/widgets:batch",
        Some(authorized_claims.clone()),
        "oversized",
        oversized,
    )
    .await;
    assert_eq!(refused.status(), StatusCode::BAD_REQUEST);

    let top_level_match = send(
        &app,
        Method::POST,
        "/v1/records/widgets:batch",
        Some(authorized_claims.clone()),
        &[
            ("content-type", "application/json"),
            ("idempotency-key", "top-level-match"),
            ("if-match", "\"breg-forbidden\""),
        ],
        serde_json::to_vec(&json!({"items":[{"operation":"create","data":{}}]}))
            .expect("request JSON"),
    )
    .await;
    assert_eq!(top_level_match.status(), StatusCode::BAD_REQUEST);
    let wrong_media = send(
        &app,
        Method::POST,
        "/v1/records/widgets:batch",
        Some(authorized_claims.clone()),
        &[
            ("content-type", "application/json-patch+json"),
            ("idempotency-key", "wrong-media"),
        ],
        br#"{"items":[]}"#.to_vec(),
    )
    .await;
    assert_eq!(wrong_media.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);

    // A missing required header names itself so the fix does not require
    // reading the generated OpenAPI: the header name is fixed, known
    // constant, never request content.
    let missing_idempotency = send(
        &app,
        Method::POST,
        "/v1/records/widgets:batch",
        Some(authorized_claims.clone()),
        &[("content-type", "application/json")],
        br#"{"items":[]}"#.to_vec(),
    )
    .await;
    assert_eq!(missing_idempotency.status(), StatusCode::BAD_REQUEST);
    let missing_idempotency_body = body_json(missing_idempotency).await;
    assert_eq!(missing_idempotency_body["code"], "request.invalid");
    assert_eq!(missing_idempotency_body["fieldPath"], "Idempotency-Key");

    let before_hidden_unique = effect_counts(&database, table).await;
    let hidden_unique = send_json(
        &app,
        "/v1/records/widgets:batch",
        Some(authorized_claims.clone()),
        "hidden-unique",
        json!({"items":[{"operation":"create","data":{
            "jurisdiction":"zone-a","label":"batch-created","secret":"different","quantity":7
        }}]}),
    )
    .await;
    assert_eq!(hidden_unique.status(), StatusCode::CONFLICT);
    assert_eq!(body_json(hidden_unique).await["code"], "mutation.conflict");
    assert_eq!(
        effect_counts(&database, table).await.without_audit(),
        before_hidden_unique.without_audit()
    );

    let patch_without_grant = send_json(
        &app,
        "/v1/records/widgets:batch?accessProfile=batch-creator",
        Some(authorized_claims.clone()),
        "create-only-profile",
        json!({"items":[{"operation":"patch","recordId":seed_id,"ifMatch":"\"breg-stale\"","patch":[
            {"op":"replace","path":"/data/label","value":"never"}
        ]}]}),
    )
    .await;
    assert_eq!(patch_without_grant.status(), StatusCode::BAD_REQUEST);
    let wrong_purpose = send_json(
        &app,
        "/v1/records/widgets:batch",
        Some(claims(PRINCIPAL, "wrong-purpose", "zone-a")),
        "purpose",
        json!({"items":[{"operation":"create","data":{
            "jurisdiction":"zone-a","label":"never","secret":"x","quantity":1
        }}]}),
    )
    .await;
    assert_eq!(wrong_purpose.status(), StatusCode::FORBIDDEN);
    let wrong_boundary = send_json(
        &app,
        "/v1/records/widgets:batch",
        Some(claims(PRINCIPAL, "case-management", "zone-b")),
        "boundary",
        json!({"items":[{"operation":"create","data":{
            "jurisdiction":"zone-a","label":"never-boundary","secret":"x","quantity":1
        }}]}),
    )
    .await;
    assert_eq!(wrong_boundary.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        body_json(wrong_boundary).await["code"],
        "write.outside-boundary"
    );
    let extra_query = send_json(
        &app,
        "/v1/records/widgets:batch?pageSize=1",
        Some(authorized_claims.clone()),
        "query",
        json!({"items":[{"operation":"create","data":{}}]}),
    )
    .await;
    assert_eq!(extra_query.status(), StatusCode::NOT_FOUND);

    let fault_body = json!({"items":[
        {"operation":"create","data":{
            "jurisdiction":"zone-a","label":"fault-prefix","secret":"x","quantity":9
        }},
        {"operation":"create","data":{
            "jurisdiction":"zone-a","label":"fault-second","secret":"x","quantity":10
        }}
    ]});
    for (index, fault) in [
        MutationFaultPoint::BeforeCurrentRow,
        MutationFaultPoint::BeforeRevision,
        MutationFaultPoint::BeforeOutbox,
        MutationFaultPoint::AfterFirstBatchItem,
        MutationFaultPoint::BeforeTerminalAudit,
        MutationFaultPoint::BeforeIdempotency,
        MutationFaultPoint::BeforeCommit,
    ]
    .into_iter()
    .enumerate()
    {
        let fault_app = mutation_router(
            pool.clone(),
            registry.clone(),
            identity.clone(),
            lock_key,
            audit.clone(),
            Some(fault),
        );
        let before_fault = effect_counts(&database, table).await;
        let response = send_json(
            &fault_app,
            "/v1/records/widgets:batch",
            Some(authorized_claims.clone()),
            &format!("fault-{index}"),
            fault_body.clone(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            effect_counts(&database, table).await.without_audit(),
            before_fault.without_audit(),
            "fault {fault:?} rolls back every batch effect"
        );
    }

    // A COMMIT that fails does not prove the batch rolled back, so its
    // attempt is answered `unfinished`, never refused.
    database
        .admin
        .batch_execute(&format!(
            "CREATE FUNCTION public.test_refuse_batch_commit()
               RETURNS trigger LANGUAGE plpgsql AS $$
             BEGIN RAISE EXCEPTION 'test refuses this batch commit'; END $$;
             GRANT EXECUTE ON FUNCTION public.test_refuse_batch_commit() TO PUBLIC;
             CREATE CONSTRAINT TRIGGER test_refuse_batch_commit
               AFTER INSERT ON registry_data.\"{table}\"
               DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
               EXECUTE FUNCTION public.test_refuse_batch_commit();"
        ))
        .await
        .expect("administrator installs the deferred commit refusal");
    let journal_before = database.audit_entries().len();
    let response = send_json(
        &app,
        "/v1/records/widgets:batch",
        Some(authorized_claims.clone()),
        "commit-refused-batch",
        json!({"items": [{"operation":"create", "data": {
            "jurisdiction":"zone-a", "label":"commit-refused", "secret":"not-disclosed", "quantity":6
        }}]}),
    )
    .await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    database
        .admin
        .batch_execute(&format!(
            "DROP TRIGGER test_refuse_batch_commit ON registry_data.\"{table}\";
             DROP FUNCTION public.test_refuse_batch_commit();"
        ))
        .await
        .expect("administrator removes the deferred commit refusal");
    let commit_refused = database.audit_entries()[journal_before..]
        .iter()
        .map(|entry| {
            (
                entry["phase"].as_str().unwrap_or_default().to_owned(),
                entry["record"]["phase"]
                    .as_str()
                    .unwrap_or_default()
                    .to_owned(),
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(
        commit_refused,
        [
            ("request".to_owned(), "attempt".to_owned()),
            ("response".to_owned(), "unfinished".to_owned()),
        ],
        "an unproven batch commit is answered unfinished, never refused"
    );

    let audit_entries = database.audit_entries();
    let audit_text = audit_entries
        .iter()
        .map(Value::to_string)
        .collect::<Vec<_>>()
        .join("\n");
    assert!(audit_text.contains("\"resultCount\":2"));
    assert!(!audit_text.contains(PRINCIPAL));
    assert!(!audit_text.contains(RECORD_CANARY));
    assert!(!audit_text.contains(REASON_CANARY));
    assert!(!audit_text.contains(SOURCE_CANARY));
    assert!(!audit_text.contains(&seed_id));
    assert!(!audit_text.contains("batch-created"));
    assert!(!audit_text.contains("registry_data"));
    let committed_terminals = audit_entries
        .iter()
        .filter(|entry| {
            entry["phase"] == "response"
                && entry["record"]["operationId"] == "records.widget.batch"
                && entry["record"]["phase"] == "terminal"
                && entry["record"]["outcome"] == "committed"
        })
        .count();
    assert_eq!(committed_terminals, 1);

    database.cleanup().await;
}

/// A batch caller canceled once its COMMIT was sent does not take the batch's
/// audit with it. The batch commits during a deferred trigger the caller
/// stopped waiting on, and its attempt is answered once, by the committed
/// terminal entry, never `unfinished`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn real_postgres_batch_canceled_during_commit_is_answered_by_its_committed_terminal() {
    let database = TestDatabase::create(8).await;
    let (migration, migration_task) = database.connect_migration().await;
    let registry = Arc::new(compiled_registry());
    database.provision_policy_roles(&registry).await;
    install_compiled_schema(&migration, &registry, &database.runtime_role)
        .await
        .expect("migration installs the compiler-owned schema");
    let identity = initialize_compiled_registry_state_for_test(
        &migration,
        &database.runtime_role,
        &registry,
        RegistryStateTestIdentity {
            package_id: "batch-registry",
            database_id: "batch-database",
            label: "package-batch-1",
        },
    )
    .await
    .expect("active package identity is initialized");
    migration_task.abort();
    let pool = database
        .runtime_config
        .build_pool()
        .expect("bounded runtime pool builds");
    let lock_key = RegistryLockKey::derive("batch-registry").expect("lock key is valid");
    let audit = database.audit(
        AuditProfile::production_from_secret_bytes(vec![0x6b; 32].into())
            .expect("test audit profile is keyed"),
    );
    let app = mutation_router(pool, registry.clone(), identity, lock_key, audit, None);
    let table = &registry.entities()["widget"].physical_table;
    database.slow_commits_inserting_into(table).await;

    let before = effect_counts(&database, table).await;
    let journal_before = database.audit_entries().len();
    let caller = tokio::spawn({
        let app = app.clone();
        async move {
            send_json(
                &app,
                "/v1/records/widgets:batch",
                Some(claims(PRINCIPAL, "case-management", "zone-a")),
                "canceled-during-commit-batch",
                json!({"items": [{"operation":"create", "data": {
                    "jurisdiction":"zone-a", "label":"canceled-during-commit",
                    "secret":"not-disclosed", "quantity":7
                }}]}),
            )
            .await
            .status()
        }
    });
    database.wait_for_slowed_commit().await;
    caller.abort();
    assert!(caller
        .await
        .expect_err("the caller is canceled while its COMMIT is in flight")
        .is_cancelled());

    let entries = database.wait_for_audit_entries(journal_before + 2).await;
    let after = effect_counts(&database, table).await;
    assert_eq!(after.current, before.current + 1, "the batch committed");
    assert_eq!(after.revisions, before.revisions + 1);
    assert_eq!(after.idempotency, before.idempotency + 1);
    let batch_entries = &entries[journal_before..];
    let journal = batch_entries
        .iter()
        .map(|entry| {
            (
                entry["phase"].as_str().unwrap_or_default(),
                entry["record"]["phase"].as_str().unwrap_or_default(),
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(
        journal,
        [("request", "attempt"), ("response", "terminal")],
        "the canceled caller's committed batch is answered by its terminal entry"
    );
    assert_eq!(
        batch_entries[1]["record"]["operationId"],
        "records.widget.batch"
    );
    assert_eq!(batch_entries[1]["record"]["outcome"], "committed");
    assert_eq!(
        batch_entries[0]["correlation"],
        batch_entries[1]["correlation"]
    );
    database.assert_every_audit_request_answered_once();

    database.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn timer_batch_stages_once_in_canonical_order_and_rolls_back_after_staging() {
    let database = TestDatabase::create(8).await;
    let (migration, migration_task) = database.connect_migration().await;
    let registry = Arc::new(compiled_timer_batch_registry());
    database.provision_policy_roles(&registry).await;
    install_compiled_schema(&migration, &registry, &database.runtime_role)
        .await
        .expect("migration installs the timer-bearing batch schema");
    let identity = initialize_compiled_registry_state_for_test(
        &migration,
        &database.runtime_role,
        &registry,
        RegistryStateTestIdentity {
            package_id: "record-timer-native",
            database_id: "batch-timer-database",
            label: "package-batch-timer-1",
        },
    )
    .await
    .expect("active package and timer bindings initialize");
    migration_task.abort();
    let pool = database.runtime_config.build_pool().expect("pool builds");
    let lock_key = RegistryLockKey::derive("record-timer-native").expect("lock key is valid");
    let audit = database.audit(
        AuditProfile::production_from_secret_bytes(vec![0x6e; 32].into())
            .expect("test audit profile is keyed"),
    );
    let app = mutation_router(
        pool.clone(),
        registry.clone(),
        identity.clone(),
        lock_key,
        audit.clone(),
        None,
    );
    let claims = claims(PRINCIPAL, "service-administration", "zone-a");
    let first = seed_timer_service(&app, claims.clone(), "batch-timer-seed-1", 1).await;
    let second = seed_timer_service(&app, claims.clone(), "batch-timer-seed-2", 2).await;
    let mut records = [first, second];
    records.sort_by(|left, right| right.0.cmp(&left.0));

    let rearm = json!({"items":records.iter().enumerate().map(|(index,(record_id,etag))| json!({
        "operation":"patch",
        "recordId":record_id,
        "ifMatch":etag,
        "patch":[{"op":"replace","path":"/data/activationRevision",
            "value":format!("00000000-0000-4000-8000-{:012}", index + 11)}]
    })).collect::<Vec<_>>()});
    let before = timer_batch_counts(&database, &registry).await;
    let first_rearm = send_json(
        &app,
        "/v1/records/services:batch",
        Some(claims.clone()),
        "batch-timer-rearm",
        rearm.clone(),
    )
    .await;
    assert_eq!(first_rearm.status(), StatusCode::OK);
    let first_bytes = response_bytes(first_rearm).await;
    let after = timer_batch_counts(&database, &registry).await;
    assert_eq!(after.records, before.records);
    assert_eq!(after.generations, before.generations + 2);
    assert_eq!(after.current_markers, 2);
    assert_eq!(after.revisions, before.revisions + 2);
    assert_eq!(after.commit_members, before.commit_members + 2);

    let replay = send_json(
        &app,
        "/v1/records/services:batch",
        Some(claims.clone()),
        "batch-timer-rearm",
        rearm,
    )
    .await;
    assert_eq!(replay.status(), StatusCode::OK);
    assert_eq!(response_bytes(replay).await, first_bytes);
    assert_eq!(timer_batch_counts(&database, &registry).await, after);

    let mut current = Vec::new();
    for (record_id, _) in &records {
        let response = send(
            &app,
            Method::GET,
            &format!("/v1/records/services/{record_id}"),
            Some(claims.clone()),
            &[],
            Vec::new(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        current.push((record_id.clone(), header(&response, "etag")));
    }
    let batch_for = |ordered: Vec<(String, String)>, description: &str| {
        json!({"items":ordered.into_iter().map(|(record_id,etag)| json!({
            "operation":"patch","recordId":record_id,"ifMatch":etag,
            "patch":[{"op":"replace","path":"/data/description","value":description}]
        })).collect::<Vec<_>>()})
    };
    let left = send_json(
        &app,
        "/v1/records/services:batch",
        Some(claims.clone()),
        "batch-timer-order-left",
        batch_for(current.clone(), "left canonical-order contender"),
    );
    let mut reversed = current;
    reversed.reverse();
    let right = send_json(
        &app,
        "/v1/records/services:batch",
        Some(claims.clone()),
        "batch-timer-order-right",
        batch_for(reversed, "right canonical-order contender"),
    );
    let (left, right) =
        tokio::time::timeout(Duration::from_secs(30), async { tokio::join!(left, right) })
            .await
            .expect("opposite caller orders cannot invert Record and timer locks");
    let mut statuses = [left.status(), right.status()];
    statuses.sort();
    assert_eq!(statuses, [StatusCode::OK, StatusCode::PRECONDITION_FAILED]);
    assert_eq!(
        timer_batch_counts(&database, &registry)
            .await
            .current_markers,
        2
    );

    let faulting = mutation_router(
        pool,
        registry.clone(),
        identity,
        lock_key,
        audit,
        Some(MutationFaultPoint::BeforeCommit),
    );
    let before_fault = timer_batch_counts(&database, &registry).await;
    let faulted = send_json(
        &faulting,
        "/v1/records/services:batch",
        Some(claims.clone()),
        "batch-timer-before-commit",
        json!({"items":[
            {"operation":"create","data":timer_service_data(21)},
            {"operation":"create","data":timer_service_data(22)}
        ]}),
    )
    .await;
    assert_eq!(faulted.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        timer_batch_counts(&database, &registry).await,
        before_fault,
        "BeforeCommit follows final sorted timer staging and rolls back the complete batch packet"
    );

    let invalid = body_json(
        send_json(
            &app,
            "/v1/records/services:batch",
            Some(claims),
            "batch-timer-invalid-window",
            json!({"items":[{"operation":"create","data":{
                "status":"scheduled",
                "activatesAt":"2100-04-01T00:00:00Z",
                "activationNotAfter":"2100-04-01T00:00:00Z",
                "activationRevision":"00000000-0000-4000-8000-000000000099",
                "paused":false,"description":"invalid batch timer","jurisdiction":"zone-a"
            }}]}),
        )
        .await,
    )
    .await;
    assert_eq!(invalid["code"], "request.invalid");
    assert_eq!(invalid["atField"], "activates-at");
    assert_eq!(invalid["notAfterField"], "activation-not-after");
    assert!(!invalid.to_string().contains("2100-04-01"));
    assert_eq!(timer_batch_counts(&database, &registry).await, before_fault);
    database.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_batch_grant_cannot_bypass_proposal_required_create_policy() {
    let database = TestDatabase::create(4).await;
    let (migration, migration_task) = database.connect_migration().await;
    let registry = Arc::new(compiled_registry_with_create_policy(true));
    database.provision_policy_roles(&registry).await;
    install_compiled_schema(&migration, &registry, &database.runtime_role)
        .await
        .expect("native controlled schema installs");
    let identity = initialize_compiled_registry_state_for_test(
        &migration,
        &database.runtime_role,
        &registry,
        RegistryStateTestIdentity {
            package_id: "batch-registry",
            database_id: "batch-database",
            label: "package-controlled-batch-1",
        },
    )
    .await
    .expect("controlled package is active");
    migration_task.abort();
    let pool = database.runtime_config.build_pool().expect("runtime pool");
    let audit = database.audit(
        AuditProfile::production_from_secret_bytes(vec![0x6b; 32].into())
            .expect("keyed audit profile"),
    );
    let app = mutation_router(
        pool,
        registry.clone(),
        identity,
        RegistryLockKey::derive("batch-registry").expect("registry lock"),
        audit,
        None,
    );
    let table = &registry.entities()["widget"].physical_table;
    let before = effect_counts(&database, table).await;
    let response = send_json(
        &app,
        "/v1/records/widgets:batch?accessProfile=batch-creator",
        Some(claims(PRINCIPAL, "case-management", "zone-a")),
        "controlled-batch-key",
        json!({"items":[{"operation":"create","data":{
            "jurisdiction":"zone-a","label":"proposal-required","quantity":1
        }}]}),
    )
    .await;
    let direct = send_json(
        &app,
        "/v1/records/widgets?accessProfile=batch-creator",
        Some(claims(PRINCIPAL, "case-management", "zone-a")),
        "controlled-create-key",
        json!({"data":{"jurisdiction":"zone-a","label":"proposal-required","quantity":1}}),
    )
    .await;
    for (route, response) in [("batch", response), ("create", direct)] {
        assert_eq!(response.status(), StatusCode::CONFLICT, "{route}");
        let problem = body_json(response).await;
        assert_eq!(problem["code"], "mutation.proposal-required", "{route}");
        // This project declares no Action, so there is none to name.
        assert_eq!(problem["actions"], json!([]), "{route}");
    }
    assert_eq!(
        effect_counts(&database, table).await.without_audit(),
        before.without_audit(),
        "neither grant creates a Record, revision, event, commit or receipt when policy requires a Proposal"
    );
    database.cleanup().await;
}

fn compiled_registry() -> registry_breg::CompiledRegistry {
    compiled_registry_with_create_policy(false)
}

fn compiled_timer_batch_registry() -> registry_breg::CompiledRegistry {
    let mut source: Value = registry_platform_yaml::Reader::new("registry.yaml")
        .scan(include_bytes!(
            "../../../products/breg/examples/future-activation/registry.yaml"
        ))
        .expect("public timer example is valid YAML")
        .expect("public timer example is nonempty")
        .to_json_value();
    source["recordTypes"]["service"]["batch"] = json!({"maximumItems":3,"maximumBytes":8192});
    let renamed = source["accessProfiles"]
        .as_object_mut()
        .unwrap()
        .remove("service-editor")
        .expect("the future-activation example has a service-editor profile");
    source["accessProfiles"]["operator"] = renamed;
    source["accessProfiles"]["operator"]["requiredScopes"] = json!(["records:write"]);
    source["accessProfiles"]["operator"]["permissions"]["records"][0]["operations"] =
        json!(["create", "get", "list", "patch", "tombstone", "batch"]);
    let bytes = serde_json::to_vec(&source).expect("timer batch fixture serializes");
    let project = parse_project_json(&bytes).expect("timer batch fixture parses");
    compile_project(&project, &[], CompileProfile::Authoring).expect("timer batch fixture compiles")
}

async fn seed_timer_service(
    app: &axum::Router,
    claims: VerifiedRequestClaims,
    key: &str,
    suffix: u32,
) -> (String, String) {
    let response = send_json(
        app,
        "/v1/records/services",
        Some(claims),
        key,
        json!({"data":timer_service_data(suffix)}),
    )
    .await;
    assert_eq!(response.status(), StatusCode::CREATED);
    let etag = header(&response, "etag");
    let body = body_json(response).await;
    (
        body["data"]["recordId"]
            .as_str()
            .expect("seed Record identifier")
            .to_owned(),
        etag,
    )
}

fn timer_service_data(suffix: u32) -> Value {
    json!({
        "status":"scheduled",
        "activatesAt":"2100-01-01T00:00:00Z",
        "activationNotAfter":"2100-01-02T00:00:00Z",
        "activationRevision":format!("00000000-0000-4000-8000-{suffix:012}"),
        "paused":false,
        "description":format!("Scheduled batch fixture {suffix}"),
        "jurisdiction":"zone-a"
    })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct TimerBatchCounts {
    records: i64,
    revisions: i64,
    outbox: i64,
    idempotency: i64,
    commits: i64,
    commit_members: i64,
    generations: i64,
    current_markers: i64,
}

async fn timer_batch_counts(
    database: &TestDatabase,
    registry: &registry_breg::CompiledRegistry,
) -> TimerBatchCounts {
    let table = &registry.entities()["service"].physical_table;
    let row = database
        .admin
        .query_one(
            &format!(
                "SELECT
                   (SELECT count(*) FROM registry_data.\"{table}\"),
                   (SELECT count(*) FROM registry_internal.registry_revisions),
                   (SELECT count(*) FROM registry_internal.registry_outbox),
                   (SELECT count(*) FROM registry_internal.registry_idempotency),
                   (SELECT count(*) FROM registry_internal.registry_revision_commits),
                   (SELECT count(*) FROM registry_internal.registry_revision_commit_members),
                   (SELECT count(*) FROM registry_internal.registry_record_timer_generations),
                   (SELECT count(*) FROM registry_internal.registry_record_timer_current)"
            ),
            &[],
        )
        .await
        .expect("administrator inspects Batch Record and timer state");
    TimerBatchCounts {
        records: row.get(0),
        revisions: row.get(1),
        outbox: row.get(2),
        idempotency: row.get(3),
        commits: row.get(4),
        commit_members: row.get(5),
        generations: row.get(6),
        current_markers: row.get(7),
    }
}

fn compiled_registry_with_create_policy(
    proposal_required: bool,
) -> registry_breg::CompiledRegistry {
    let mut project = parse_project_json(
        br#"{
          "apiVersion":"id.registrystack.org/formats/breg/project/v1",
          "kind":"BRegProject",
          "project":{"id":"batch-registry","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://authoring.example.test"},
          "datasets":{"test-dataset": {}},
          "recordTypes":{"widget": {"primaryDataset":"test-dataset","route":"widgets","mutationMode":"mutable","classification":"public",
            "batch":{"maximumItems":3,"maximumBytes":8192},
            "constraints":[{"type":"unique","fields":["label"]}],
            "fields":[
              {"id":"jurisdiction","type":"string","maximumLength":32,"required":true,"classification":"public"},
              {"id":"label","type":"string","maximumLength":128,"required":true,"classification":"public"},
              {"id":"locked","type":"string","maximumLength":128,"classification":"internal"},
              {"id":"secret","type":"string","maximumLength":128,"classification":"restricted"},
              {"id":"quantity","type":"int64","required":true,"classification":"public"}
            ],
            "hooks":[
              {"phase":"after","id":"widget-created","trigger":"created","projection":["label"]},
              {"phase":"after","id":"widget-patched","trigger":"patched","projection":["label","quantity"]}
            ]
          }},
          "accessProfiles":{"operator": {"default":true,"principalClaim":"registry_principal","requiredScopes":["records:write"],
            "requiredPurposes":["case-management","case-review"],
            "permissions":{"records":[{
              "recordType":"widget","operations":["create","get","patch","batch"],
              "readableFields":["jurisdiction","label","locked","quantity"],
              "writableFields":["jurisdiction","label","secret","quantity"],
              "rowBoundaries":[{"field":"jurisdiction","claim":"jurisdiction","operator":"equals"}]
            }]}
          },"batch-creator": {"principalClaim":"registry_principal","requiredScopes":["records:write"],
            "requiredPurposes":["case-management"],
            "permissions":{"records":[{
              "recordType":"widget","operations":["create","batch"],
              "readableFields":["jurisdiction","label","locked","quantity"],
              "writableFields":["jurisdiction","label","secret","quantity"],
              "rowBoundaries":[{"field":"jurisdiction","claim":"jurisdiction","operator":"equals"}]
            }]}
          },"operator-minimal": {"principalClaim":"registry_principal","requiredScopes":["records:write"],
            "requiredPurposes":["case-management"],
            "permissions":{"records":[{
              "recordType":"widget","operations":["create","patch","batch"],
              "readableFields":["label"],
              "writableFields":["jurisdiction","label","secret","quantity"],
              "rowBoundaries":[{"field":"jurisdiction","claim":"jurisdiction","operator":"equals"}]
            }]}
          }}
        }"#,
    )
    .expect("batch fixture parses");
    if proposal_required {
        project.entities[0].mutation_policy = Some(
            serde_json::from_value(json!({"create":"proposal-required"}))
                .expect("native mutation policy"),
        );
    }
    compile_project(&project, &[], CompileProfile::Authoring)
        .expect("batch fixture compiles to trusted inventories")
}

fn mutation_router(
    pool: registry_breg::postgres::RuntimePool,
    registry: Arc<registry_breg::CompiledRegistry>,
    identity: registry_breg::postgres::ExpectedRegistryIdentity,
    lock_key: RegistryLockKey,
    audit: RegistryAudit,
    fault: Option<MutationFaultPoint>,
) -> axum::Router {
    let cursors = Arc::new(
        CursorCodec::new(Zeroizing::new(vec![0x4f; 32]), Duration::from_secs(300))
            .expect("cursor key is valid"),
    );
    let records = Arc::new(PostgresRecordReadService::new(
        pool.clone(),
        registry.clone(),
        identity.clone(),
        lock_key,
        Duration::from_secs(2),
        audit.clone(),
        cursors.clone(),
    ));
    let mutations = PostgresRecordMutationService::new(
        pool,
        registry.clone(),
        identity.clone(),
        "batch-instance",
        lock_key,
        Duration::from_secs(2),
        audit,
    );
    let mutations = match fault {
        Some(fault) => mutations.with_fault_for_test(fault),
        None => mutations,
    };
    router(Arc::new(
        HttpService::new(
            registry,
            ReadRuntimeIdentity {
                package_revision: identity.activation_id,
                schema_fingerprint: identity.schema_fingerprint,
            },
            records,
            Arc::new(AlwaysReady),
            cursors,
        )
        .with_postgres_mutations(Arc::new(mutations)),
    ))
}

struct AlwaysReady;

impl ReadinessProbe for AlwaysReady {
    fn is_ready(&self) -> ServiceFuture<'_, bool> {
        Box::pin(async { true })
    }
}

fn claims(principal: &str, purpose: &str, jurisdiction: &str) -> VerifiedRequestClaims {
    VerifiedRequestClaims::authenticated(
        "registry_principal",
        principal,
        BTreeSet::from(["records:write".to_owned()]),
        Some(purpose.to_owned()),
        BTreeMap::from([(
            "jurisdiction".to_owned(),
            VerifiedClaimValue::direct_string(jurisdiction).expect("direct claim"),
        )]),
    )
    .expect("verified claims are bounded")
}

async fn send_json(
    app: &axum::Router,
    uri: &str,
    claims: Option<VerifiedRequestClaims>,
    key: &str,
    body: Value,
) -> axum::response::Response {
    send(
        app,
        Method::POST,
        uri,
        claims,
        &[
            ("content-type", "application/json"),
            ("idempotency-key", key),
        ],
        serde_json::to_vec(&body).expect("request JSON"),
    )
    .await
}

async fn send(
    app: &axum::Router,
    method: Method,
    uri: &str,
    claims: Option<VerifiedRequestClaims>,
    headers: &[(&str, &str)],
    body: Vec<u8>,
) -> axum::response::Response {
    let mut request = Request::builder()
        .method(method)
        .uri(uri)
        .body(Body::from(body))
        .expect("request");
    for (name, value) in headers {
        request.headers_mut().append(
            HeaderName::from_bytes(name.as_bytes()).expect("header name"),
            HeaderValue::from_str(value).expect("header value"),
        );
    }
    if let Some(claims) = claims {
        request.extensions_mut().insert(claims);
    }
    let mut app = app.clone();
    app.call(request).await.expect("response")
}

fn header(response: &axum::response::Response, name: &str) -> String {
    response
        .headers()
        .get(name)
        .and_then(|value| value.to_str().ok())
        .expect("response header")
        .to_owned()
}

async fn body_json(response: axum::response::Response) -> Value {
    serde_json::from_slice(&response_bytes(response).await).expect("JSON response")
}

async fn response_bytes(response: axum::response::Response) -> Vec<u8> {
    to_bytes(response.into_body(), 2 * 1024 * 1024)
        .await
        .expect("response body")
        .to_vec()
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct EffectCounts {
    current: i64,
    revisions: i64,
    outbox: i64,
    audit: i64,
    idempotency: i64,
    commits: i64,
    commit_members: i64,
}

impl EffectCounts {
    fn without_audit(self) -> (i64, i64, i64, i64, i64, i64) {
        (
            self.current,
            self.revisions,
            self.outbox,
            self.idempotency,
            self.commits,
            self.commit_members,
        )
    }
}

async fn effect_counts(database: &TestDatabase, table: &str) -> EffectCounts {
    let row = database
        .admin
        .query_one(
            &format!(
                "SELECT
                   (SELECT count(*) FROM registry_data.\"{table}\"),
                   (SELECT count(*) FROM registry_internal.registry_revisions),
                   (SELECT count(*) FROM registry_internal.registry_outbox),
                   (SELECT count(*) FROM registry_internal.registry_idempotency),
                   (SELECT count(*) FROM registry_internal.registry_revision_commits),
                   (SELECT count(*) FROM registry_internal.registry_revision_commit_members)"
            ),
            &[],
        )
        .await
        .expect("administrator inspects batch effects");
    EffectCounts {
        current: row.get(0),
        revisions: row.get(1),
        outbox: row.get(2),
        audit: i64::try_from(database.audit_entries().len()).expect("audit count fits i64"),
        idempotency: row.get(3),
        commits: row.get(4),
        commit_members: row.get(5),
    }
}

fn assert_snapshot_reference(value: &Value) {
    let snapshot = value.as_str().expect("response carries snapshot reference");
    let suffix = snapshot
        .strip_prefix("breg1_")
        .expect("snapshot reference carries the breg1_ prefix");
    assert_eq!(suffix.len(), 36);
    Uuid::parse_str(suffix).expect("snapshot suffix is a UUID");
}
