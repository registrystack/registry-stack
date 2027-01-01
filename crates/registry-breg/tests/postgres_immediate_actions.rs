// SPDX-License-Identifier: Apache-2.0

#![cfg(feature = "postgres-test")]

#[path = "support/postgres_harness.rs"]
#[allow(dead_code)]
mod postgres_harness;

#[path = "support/client_http.rs"]
#[allow(dead_code)]
mod client_http;

#[path = "support/committed_events.rs"]
mod committed_events;

#[path = "support/submitted_revisions.rs"]
mod submitted_revisions;

#[path = "support/immediate_action_review_regressions.rs"]
mod review_regressions;

#[path = "support/action_history_commit_regressions.rs"]
mod history_commit_regressions;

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
use registry_breg::compiler::{compile_project, CompileProfile};
use registry_breg::contract::parse_project_json;
use registry_breg::cursor::CursorCodec;
use registry_breg::mutation::MutationFaultPoint;
use registry_breg::postgres::{
    begin_record_transaction, initialize_compiled_registry_state_for_test, install_compiled_schema,
    reconcile_compiled_runtime_acl_for_test, verify_catalog_identity_for_catalog, ClaimContext,
    ExpectedManagedCatalog, PostgresRecordMutationService, PostgresRecordReadService,
    PostgresRevisionReadService, PostgresSnapshotReadService, RegistryLockKey,
    RegistryStateTestIdentity, RowBoundaryContext,
};
use registry_platform_audit::AuditProfile;
use serde_json::{json, Value};
use tower::Service as _;
use uuid::Uuid;
use zeroize::Zeroizing;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn settle_by_key_serializes_with_invocation_without_creating_an_application() {
    let (database, registry, identity) = setup_action_registry().await;
    let app = action_router(&database, registry.clone(), identity);
    let post = async |key: &str, value: &Value| {
        response_parts(
            send(
                &app,
                Method::POST,
                "/v1/actions/create-local-person",
                Some(action_claims()),
                &[
                    ("content-type", "application/json"),
                    ("idempotency-key", key),
                ],
                serde_json::to_vec(value).unwrap(),
            )
            .await,
        )
        .await
    };
    let request = |code: &str| {
        json!({"input":{
            "personCode": code, "legalName":"Settlement Check", "jurisdiction":"zone-a"
        }})
    };
    let never = request("P-NEVER");
    let stop = json!({"settleReceipt":never});
    let prevented = json!({"settlement":"prevented"});
    // An ordinary observation cannot spend a key. Losing the first settlement
    // reply and repeating it returns the same disposition.
    assert_eq!(
        post("stop-first", &json!({"observeReceipt":never}))
            .await
            .body["code"],
        "action.receipt-absent"
    );
    let first = post("stop-first", &stop).await;
    assert_eq!(first.status, StatusCode::OK, "{}", first.body);
    assert_eq!(first.body, prevented);
    assert_eq!(post("stop-first", &stop).await.body, prevented);
    for late in [
        never.clone(),
        json!({"observeReceipt":never}),
        json!({"settleReceipt":request("P-CHANGED")}),
    ] {
        let response = post("stop-first", &late).await;
        assert_eq!(response.status, StatusCode::CONFLICT);
        assert_eq!(response.body["code"], "idempotency.key-reused");
    }
    assert_eq!(entity_count(&database, &registry, "person").await, 0);
    assert_eq!(
        action_outbox_application_reference_count(&database).await,
        0
    );
    assert_eq!(action_terminal_application_audit_count(&database).await, 0);
    let yes = request("P-FIRST");
    let committed = post("commit-first", &yes).await;
    assert_eq!(committed.status, StatusCode::OK, "{}", committed.body);
    let recover = json!({"settleReceipt":yes});
    assert_eq!(post("commit-first", &recover).await.body, committed.body);
    assert_eq!(post("commit-first", &recover).await.body, committed.body);
    assert_eq!(entity_count(&database, &registry, "person").await, 1);
    // Race a real send against settlement with no prescribed winner.
    let both = request("P-RACE");
    let settle = json!({"settleReceipt":both});
    let (invoke, result) = tokio::join!(post("either", &both), post("either", &settle));
    assert_eq!(result.status, StatusCode::OK, "{}", result.body);
    let count = if result.body == prevented {
        assert_eq!(invoke.status, StatusCode::CONFLICT);
        1
    } else {
        assert_eq!(invoke.status, StatusCode::OK);
        assert_eq!(invoke.body, result.body);
        2
    };
    assert_eq!(post("either", &settle).await.body, result.body);
    assert_eq!(entity_count(&database, &registry, "person").await, count);
    assert_eq!(immediate_action_receipt_count(&database).await, 3);
    database
        .admin
        .execute(
            "UPDATE registry_internal.registry_idempotency
            SET created_at = CURRENT_TIMESTAMP - INTERVAL '9 days',
                receipt_expires_at = CURRENT_TIMESTAMP - INTERVAL '2 days'
          WHERE result_kind = 'immediate_action'",
            &[],
        )
        .await
        .unwrap();
    for body in [&never, &stop] {
        assert_eq!(
            post("stop-first", body).await.body["code"],
            "idempotency.expired"
        );
    }
    assert_eq!(entity_count(&database, &registry, "person").await, count);
    database.cleanup().await;
}

const PACKAGE_ID: &str = "immediate-action-registry";
const INSTANCE_ID: &str = "immediate-action-instance";
const DATABASE_ID: &str = "immediate-action-database";
const HOUSEHOLD_ID: &str = "00000000-0000-4000-8000-000000000101";
const OTHER_HOUSEHOLD_ID: &str = "00000000-0000-4000-8000-000000000202";
const ACCESS_PROFILE_CANARY: &str = "action-access-profile-canary";

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sdk_action_only_conditions_invocation_and_exact_replay_use_real_postgres() {
    use registry_breg_client::{
        BRegActionInvocationRequest, BRegActionTargetConditionsRequest, BRegIdempotencyKey,
        BRegProblemCode, BRegRecordOptions,
    };
    let fixture = client_http::ClientFixture::start(compiled_registry(), action_claims()).await;
    seed_household(
        &fixture.database,
        &fixture.registry,
        &fixture.identity,
        HOUSEHOLD_ID,
        "SDK-H-001",
        "zone-a",
    )
    .await;
    seed_household(
        &fixture.database,
        &fixture.registry,
        &fixture.identity,
        OTHER_HOUSEHOLD_ID,
        "SDK-H-002",
        "zone-b",
    )
    .await;
    let client = &fixture.http.client;
    let contract = client
        .registry_contract(Some("contact-registrar"))
        .await
        .unwrap();
    let binding = contract
        .value
        .select_action("register-household-contact", "contact-registrar")
        .unwrap();
    let condition_request = BRegActionTargetConditionsRequest::new(
        &binding,
        json!({"householdId":HOUSEHOLD_ID})
            .as_object()
            .unwrap()
            .clone(),
    )
    .unwrap();
    let conditions = client
        .action_target_conditions(&binding, &condition_request)
        .await
        .unwrap();
    let generic_read = client
        .get_record(
            "households",
            HOUSEHOLD_ID,
            &BRegRecordOptions::default()
                .access_profile("contact-registrar")
                .unwrap(),
        )
        .await
        .unwrap_err();
    assert_eq!(
        generic_read.problem_code(),
        Some(BRegProblemCode::ResourceNotFound)
    );
    let inputs = json!({"householdId":HOUSEHOLD_ID,"personCode":"SDK-P-001","legalName":"SDK fixture","jurisdiction":"zone-a"});
    let invocation = BRegActionInvocationRequest::new(
        &binding,
        inputs.as_object().unwrap().clone(),
        Some(&conditions.value),
    )
    .unwrap();
    let key = BRegIdempotencyKey::parse("sdk-immediate-action").unwrap();
    let prepared = client.prepare_action(&binding, &invocation, &key).unwrap();
    let original = inputs.as_object().unwrap();
    assert!(contract.metadata.supports_action_settlement());
    let stop_key = BRegIdempotencyKey::parse("sdk-stopped").unwrap();
    let stopped = client
        .prepare_action(&binding, &invocation, &stop_key)
        .unwrap();
    assert_eq!(
        client
            .settle_action_receipt(&binding, &stopped, original, &stop_key)
            .await
            .unwrap()
            .value,
        registry_breg_client::BRegActionSettlement::Prevented
    );
    let refused = client
        .invoke_action(&binding, &invocation, &stop_key)
        .await
        .unwrap_err();
    assert_eq!(
        refused.problem_code(),
        Some(BRegProblemCode::IdempotencyConflict)
    );
    let missing = client
        .lookup_action_receipt(&binding, &prepared, original, &key)
        .await
        .unwrap_err();
    assert_eq!(
        missing.problem_code(),
        Some(BRegProblemCode::MutationConflict)
    );
    assert_eq!(
        entity_count(&fixture.database, &fixture.registry, "person").await,
        0
    );
    let first = client
        .invoke_action(&binding, &invocation, &key)
        .await
        .unwrap();
    assert_eq!(
        first.value.action_identifier(),
        "register-household-contact"
    );
    assert!(first.value.results().contains_key("person"));
    assert!(first.value.results().contains_key("membership"));
    let replay = client
        .invoke_action(&binding, &invocation, &key)
        .await
        .unwrap();
    assert_eq!(replay.value, first.value);
    let held = client
        .lookup_action_receipt(&binding, &prepared, original, &key)
        .await
        .unwrap();
    assert_eq!(held.value, first.value);
    assert_eq!(
        client
            .settle_action_receipt(&binding, &prepared, original, &key)
            .await
            .unwrap()
            .value,
        registry_breg_client::BRegActionSettlement::Committed(first.value.clone())
    );

    let mut different = inputs.as_object().unwrap().clone();
    different.insert("personCode".into(), json!("SDK-P-002"));
    let changed =
        BRegActionInvocationRequest::new(&binding, different, Some(&conditions.value)).unwrap();
    let conflict = client
        .invoke_action(&binding, &changed, &key)
        .await
        .unwrap_err();
    assert_eq!(
        conflict.problem_code(),
        Some(BRegProblemCode::IdempotencyConflict)
    );
    bump_household_revision_same_boundary(&fixture.database, &fixture.registry, HOUSEHOLD_ID).await;
    let stale = client
        .invoke_action(
            &binding,
            &changed,
            &BRegIdempotencyKey::parse("sdk-action-stale").unwrap(),
        )
        .await
        .unwrap_err();
    assert_eq!(
        stale.problem_code(),
        Some(BRegProblemCode::PreconditionFailed)
    );

    let hidden = BRegActionTargetConditionsRequest::new(
        &binding,
        json!({"householdId":OTHER_HOUSEHOLD_ID})
            .as_object()
            .unwrap()
            .clone(),
    )
    .unwrap();
    let absent = BRegActionTargetConditionsRequest::new(
        &binding,
        json!({"householdId":"00000000-0000-4000-8000-000000000999"})
            .as_object()
            .unwrap()
            .clone(),
    )
    .unwrap();
    let hidden = client
        .action_target_conditions(&binding, &hidden)
        .await
        .unwrap_err();
    let absent = client
        .action_target_conditions(&binding, &absent)
        .await
        .unwrap_err();
    assert_eq!(
        hidden.problem_code(),
        Some(BRegProblemCode::ResourceNotFound)
    );
    assert_eq!(hidden.problem_code(), absent.problem_code());
    fixture.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn immediate_action_acquires_conditions_applies_atomically_and_replays_by_normalized_body() {
    let database = TestDatabase::create(10).await;
    let (migration, migration_task) = database.connect_migration().await;
    let registry = Arc::new(compiled_registry());
    database.provision_policy_roles(&registry).await;
    install_compiled_schema(&migration, &registry, &database.runtime_role)
        .await
        .expect("migration installs action RLS with compiled schema");
    let identity = initialize_compiled_registry_state_for_test(
        &migration,
        &database.runtime_role,
        &registry,
        RegistryStateTestIdentity {
            package_id: PACKAGE_ID,
            database_id: DATABASE_ID,
            label: "package-action-1",
        },
    )
    .await
    .expect("migration initializes registry identity");
    drop(migration);
    migration_task.abort();
    seed_household(
        &database,
        &registry,
        &identity,
        HOUSEHOLD_ID,
        "H-001",
        "zone-a",
    )
    .await;
    seed_household(
        &database,
        &registry,
        &identity,
        OTHER_HOUSEHOLD_ID,
        "H-002",
        "zone-b",
    )
    .await;

    let app = action_router(&database, registry.clone(), identity.clone());
    let claims = action_claims();
    let openapi = response_parts(
        send(
            &app,
            Method::GET,
            "/openapi.json?accessProfile=contact-registrar",
            Some(claims.clone()),
            &[],
            Vec::new(),
        )
        .await,
    )
    .await;
    assert_eq!(openapi.status, StatusCode::OK, "{}", openapi.body);
    let response_schema =
        &openapi.body["components"]["schemas"]["action-register-household-contact-invoke-response"];
    let response_validator = jsonschema::JSONSchema::options()
        .with_draft(jsonschema::Draft::Draft202012)
        .compile(response_schema)
        .expect("caller-filtered immediate-action receipt schema compiles");
    let condition = response_parts(
        send(
            &app,
            Method::POST,
            "/v1/actions/register-household-contact/target-conditions",
            Some(claims.clone()),
            &[("content-type", "application/json")],
            br#"{"input":{"householdId":"00000000-0000-4000-8000-000000000101"}}"#.to_vec(),
        )
        .await,
    )
    .await;
    assert_eq!(condition.status, StatusCode::OK);
    let returned_preconditions = condition.body["preconditions"].clone();
    let token = returned_preconditions["householdId"]["ifMatch"]
        .as_str()
        .expect("condition response carries an opaque strong token")
        .to_owned();
    assert!(
        condition.content_type.starts_with("application/json"),
        "condition endpoint returns JSON"
    );
    assert!(
        condition.body["preconditions"].get("household").is_none(),
        "conditions expose the public input name, not the logical action id"
    );

    let missing_idempotency = response_parts(
        send(
            &app,
            Method::POST,
            "/v1/actions/register-household-contact",
            Some(claims.clone()),
            &[("content-type", "application/json")],
            serde_json::to_vec(&json!({
                "input": {
                    "householdId": HOUSEHOLD_ID,
                    "personCode": "P-MISSING-KEY",
                    "legalName": "Missing Key",
                    "jurisdiction": "zone-a"
                },
                "preconditions": returned_preconditions.clone()
            }))
            .expect("missing-key action body serializes"),
        )
        .await,
    )
    .await;
    assert_eq!(missing_idempotency.status, StatusCode::BAD_REQUEST);
    assert_eq!(missing_idempotency.body["code"], "request.invalid");
    assert_eq!(missing_idempotency.body["fieldPath"], "Idempotency-Key");

    let first = response_parts(
        send(
            &app,
            Method::POST,
            "/v1/actions/register-household-contact",
            Some(claims.clone()),
            &[
                ("content-type", "application/json"),
                ("idempotency-key", "register-contact"),
            ],
            serde_json::to_vec(&json!({
                "input": {
                    "householdId": HOUSEHOLD_ID,
                    "personCode": "P-001",
                    "legalName": "Alex Example",
                    "jurisdiction": "zone-a"
                },
                "preconditions": returned_preconditions
            }))
            .expect("action body serializes"),
        )
        .await,
    )
    .await;
    assert_eq!(first.status, StatusCode::OK, "{}", first.body);
    assert!(
        response_validator.is_valid(&first.body),
        "runtime receipt must satisfy the caller-filtered OpenAPI schema: {}",
        first.body
    );
    assert_eq!(first.body["action"], "register-household-contact");
    let person_id = first.body["results"]["person"]["recordId"]
        .as_str()
        .expect("create result exposes only identifiers")
        .to_owned();
    let membership_id = first.body["results"]["membership"]["recordId"]
        .as_str()
        .expect("second create result exposes only identifiers")
        .to_owned();
    assert_eq!(
        first.body["results"]["household"]["recordId"].as_str(),
        Some(HOUSEHOLD_ID)
    );
    assert_eq!(household_contact(&database, &registry).await, person_id);
    assert_eq!(
        membership_links(&database, &registry, &membership_id).await,
        (person_id.clone(), HOUSEHOLD_ID.to_owned())
    );
    assert_eq!(
        action_outbox_application_reference_count(&database).await,
        3,
        "each configured entity event carries protected action application provenance"
    );

    let replay = response_parts(
        send(
            &app,
            Method::POST,
            "/v1/actions/register-household-contact",
            Some(claims.clone()),
            &[
                ("content-type", "application/json"),
                ("idempotency-key", "register-contact"),
            ],
            format!(
                r#"{{
                  "preconditions":{{"householdId":{{"ifMatch":{condition}}}}},
                  "input":{{"jurisdiction":"zone-a","legalName":"Alex Example","personCode":"P-001","householdId":"{HOUSEHOLD_ID}"}}
                }}"#,
                condition = serde_json::to_string(&token).expect("token serializes")
            )
            .into_bytes(),
        )
        .await,
    )
    .await;
    assert_eq!(replay.status, StatusCode::OK, "{}", replay.body);
    assert_eq!(
        replay.body, first.body,
        "same normalized action request replays the receipt"
    );
    assert_eq!(
        action_terminal_application_audit_count(&database).await,
        2,
        "commit and replay terminal audit both retain the application reference without response bytes"
    );

    let changed_same_key = response_parts(
        send(
            &app,
            Method::POST,
            "/v1/actions/register-household-contact",
            Some(claims.clone()),
            &[
                ("content-type", "application/json"),
                ("idempotency-key", "register-contact"),
            ],
            serde_json::to_vec(&json!({
                "input": {
                    "householdId": HOUSEHOLD_ID,
                    "personCode": "P-001",
                    "legalName": "Changed Name",
                    "jurisdiction": "zone-a"
                },
                "preconditions": {"householdId": {"ifMatch": token}}
            }))
            .expect("changed action body serializes"),
        )
        .await,
    )
    .await;
    assert_eq!(changed_same_key.status, StatusCode::CONFLICT);

    let stale = response_parts(
        send(
            &app,
            Method::POST,
            "/v1/actions/register-household-contact",
            Some(claims),
            &[
                ("content-type", "application/json"),
                ("idempotency-key", "register-contact-stale"),
            ],
            serde_json::to_vec(&json!({
                "input": {
                    "householdId": HOUSEHOLD_ID,
                    "personCode": "P-002",
                    "legalName": "Blake Example",
                    "jurisdiction": "zone-a"
                },
                "preconditions": {"householdId": {"ifMatch": token}}
            }))
            .expect("stale action body serializes"),
        )
        .await,
    )
    .await;
    assert_eq!(stale.status, StatusCode::PRECONDITION_FAILED);

    let profile_conflict = response_parts(
        send(
            &app,
            Method::POST,
            "/v1/actions/register-household-contact?accessProfile=contact-shadow",
            Some(shadow_claims()),
            &[
                ("content-type", "application/json"),
                ("idempotency-key", "register-contact"),
            ],
            serde_json::to_vec(&json!({
                "input": {
                    "householdId": HOUSEHOLD_ID,
                    "personCode": "P-001",
                    "legalName": "Alex Example",
                    "jurisdiction": "zone-a"
                },
                "preconditions": {"householdId": {"ifMatch": token}}
            }))
            .expect("profile conflict body serializes"),
        )
        .await,
    )
    .await;
    assert_eq!(profile_conflict.status, StatusCode::CONFLICT);

    database.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn receipt_lookup_never_creates_a_first_write_and_rechecks_disclosure() {
    let (database, registry, identity) = setup_action_registry().await;
    let app = action_router(&database, registry.clone(), identity);
    let post = async |value: &Value| {
        response_parts(
            send(
                &app,
                Method::POST,
                "/v1/actions/create-local-person",
                Some(action_claims()),
                &[
                    ("content-type", "application/json"),
                    ("idempotency-key", "check-held-action"),
                ],
                serde_json::to_vec(value).unwrap(),
            )
            .await,
        )
        .await
    };
    let command = json!({"input": {
        "personCode": "P-LOOKUP",
        "legalName": "Receipt Check",
        "jurisdiction": "zone-a"
    }});
    let lookup = json!({"lookupReceipt": command});
    let missing = post(&lookup).await;
    assert_eq!(missing.status, StatusCode::CONFLICT, "{}", missing.body);
    assert_eq!(missing.body["code"], "mutation.conflict");
    let explicit = json!({"observeReceipt": command});
    let unseen = post(&explicit).await;
    assert_eq!(unseen.status, StatusCode::CONFLICT);
    assert_eq!(unseen.body["code"], "action.receipt-absent");
    assert_eq!(entity_count(&database, &registry, "person").await, 0);
    assert_eq!(immediate_action_receipt_count(&database).await, 0);
    let applied = post(&command).await;
    assert_eq!(applied.status, StatusCode::OK, "{}", applied.body);
    let held = post(&lookup).await;
    assert_eq!(held.status, StatusCode::OK, "{}", held.body);
    assert_eq!(held.body, applied.body);
    assert_eq!(post(&explicit).await.body, applied.body);
    let mut different = explicit.clone();
    different["observeReceipt"]["input"]["legalName"] = json!("Other");
    assert_eq!(
        post(&different).await.body["code"],
        "idempotency.key-reused"
    );
    let mut changed = lookup.clone();
    changed["lookupReceipt"]["input"]["legalName"] = json!("Changed");
    let mismatch = post(&changed).await;
    assert_eq!(mismatch.status, StatusCode::CONFLICT);
    assert_eq!(mismatch.body["code"], "idempotency.key-reused");
    move_person_by_code_to_jurisdiction(&database, &registry, "P-LOOKUP", "zone-b").await;
    let hidden = post(&lookup).await;
    assert_eq!(hidden.status, StatusCode::PRECONDITION_FAILED);
    assert!(hidden.body.get("results").is_none());
    move_person_by_code_to_jurisdiction(&database, &registry, "P-LOOKUP", "zone-a").await;
    database
        .admin
        .execute(
            "UPDATE registry_internal.registry_idempotency
            SET created_at = CURRENT_TIMESTAMP - INTERVAL '9 days',
                receipt_expires_at = CURRENT_TIMESTAMP - INTERVAL '2 days'
          WHERE result_kind = 'immediate_action'",
            &[],
        )
        .await
        .unwrap();
    let expired = post(&lookup).await;
    assert_eq!(expired.status, StatusCode::GONE, "{}", expired.body);
    assert_eq!(expired.body["code"], "idempotency.expired");
    assert_eq!(entity_count(&database, &registry, "person").await, 1);
    assert_eq!(immediate_action_receipt_count(&database).await, 1);
    database.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn create_only_action_requires_no_condition_and_replays_without_crud_grants() {
    let (database, registry, identity) = setup_action_registry().await;
    let app = action_router(&database, registry.clone(), identity);
    let crud_read = send(
        &app,
        Method::GET,
        &format!("/v1/households/{HOUSEHOLD_ID}"),
        Some(action_claims()),
        &[],
        Vec::new(),
    )
    .await;
    assert_eq!(crud_read.status(), StatusCode::NOT_FOUND);
    let body = json!({
        "input": {
            "personCode": "P-CREATE-ONLY",
            "legalName": "Casey Create",
            "jurisdiction": "zone-a"
        }
    });

    // A COMMIT that fails does not prove the action rolled back, so its
    // attempt is answered `unfinished`, never refused.
    let person_table = &registry.entities()["person"].physical_table;
    database
        .admin
        .batch_execute(&format!(
            "CREATE FUNCTION public.test_refuse_action_commit()
               RETURNS trigger LANGUAGE plpgsql AS $$
             BEGIN RAISE EXCEPTION 'test refuses this action commit'; END $$;
             GRANT EXECUTE ON FUNCTION public.test_refuse_action_commit() TO PUBLIC;
             CREATE CONSTRAINT TRIGGER test_refuse_action_commit
               AFTER INSERT ON registry_data.\"{person_table}\"
               DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
               EXECUTE FUNCTION public.test_refuse_action_commit();"
        ))
        .await
        .expect("administrator installs the deferred commit refusal");
    let journal_before = database.audit_entries().len();
    let commit_refused = send(
        &app,
        Method::POST,
        "/v1/actions/create-local-person",
        Some(action_claims()),
        &[
            ("content-type", "application/json"),
            ("idempotency-key", "commit-refused-key"),
        ],
        serde_json::to_vec(&body).expect("create-only body serializes"),
    )
    .await;
    assert_eq!(commit_refused.status(), StatusCode::SERVICE_UNAVAILABLE);
    database
        .admin
        .batch_execute(&format!(
            "DROP TRIGGER test_refuse_action_commit ON registry_data.\"{person_table}\";
             DROP FUNCTION public.test_refuse_action_commit();"
        ))
        .await
        .expect("administrator removes the deferred commit refusal");
    let journal = database.audit_entries()[journal_before..]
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
        journal,
        [
            ("request".to_owned(), "attempt".to_owned()),
            ("response".to_owned(), "unfinished".to_owned()),
        ],
        "an unproven action commit is answered unfinished, never refused"
    );
    assert_eq!(entity_count(&database, &registry, "person").await, 0);

    let first = response_parts(
        send(
            &app,
            Method::POST,
            "/v1/actions/create-local-person",
            Some(action_claims()),
            &[
                ("content-type", "application/json"),
                ("idempotency-key", "create-only-key"),
            ],
            serde_json::to_vec(&body).expect("create-only body serializes"),
        )
        .await,
    )
    .await;
    assert_eq!(first.status, StatusCode::OK, "{}", first.body);
    assert_eq!(first.body["action"], "create-local-person");
    assert!(first.body["results"].get("person-only").is_some());
    assert_eq!(first.body["results"].as_object().unwrap().len(), 1);
    assert!(first.body.to_string().contains("applicationId"));
    assert!(!first.body.to_string().contains("Casey Create"));

    let replay = response_parts(
        send(
            &app,
            Method::POST,
            "/v1/actions/create-local-person",
            Some(action_claims()),
            &[
                ("content-type", "application/json"),
                ("idempotency-key", "create-only-key"),
            ],
            br#"{"input":{"jurisdiction":"zone-a","legalName":"Casey Create","personCode":"P-CREATE-ONLY"}}"#.to_vec(),
        )
        .await,
    )
    .await;
    assert_eq!(replay.status, StatusCode::OK, "{}", replay.body);
    assert_eq!(replay.body, first.body);
    assert_eq!(entity_count(&database, &registry, "person").await, 1);
    assert_eq!(immediate_action_receipt_count(&database).await, 1);
    database.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn action_written_revisions_are_readable_through_revision_history() {
    let (database, registry, identity) =
        install_action_registry_with_history(history_registry(), true).await;
    seed_household(
        &database,
        &registry,
        &identity,
        HOUSEHOLD_ID,
        "H-001",
        "zone-a",
    )
    .await;
    let app = action_router(&database, registry.clone(), identity);

    let created = response_parts(
        send(
            &app,
            Method::POST,
            "/v1/actions/create-local-person",
            Some(action_claims()),
            &[
                ("content-type", "application/json"),
                ("idempotency-key", "history-create-key"),
            ],
            serde_json::to_vec(&json!({
                "input": {
                    "personCode": "P-HISTORY",
                    "legalName": "Harper History",
                    "jurisdiction": "zone-a"
                }
            }))
            .expect("create body serializes"),
        )
        .await,
    )
    .await;
    assert_eq!(created.status, StatusCode::OK, "{}", created.body);
    let person_id = created.body["results"]["person-only"]["recordId"]
        .as_str()
        .expect("granted create result names the record")
        .to_owned();

    // The action's create is journaled as the canonical entity operation, so
    // both the list and the detail of revision 1 read it.
    let list = history_read(
        &app,
        &format!("/v1/records/people/{person_id}/revisions?accessProfile=record-history"),
    )
    .await;
    assert_eq!(list.status, StatusCode::OK, "{}", list.body);
    let items = list.body["items"].as_array().expect("list returns items");
    assert_eq!(items.len(), 1, "{}", list.body);
    assert_eq!(items[0]["operationIdentifier"], "records.person.create");
    assert_eq!(items[0]["mutationKind"], "create");
    assert_eq!(items[0]["domainData"], json!({"personCode": "P-HISTORY"}));
    let person_detail =
        format!("/v1/records/people/{person_id}/revisions/1?accessProfile=record-history");
    let detail = history_read(&app, &person_detail).await;
    assert_eq!(detail.status, StatusCode::OK, "{}", detail.body);
    assert_eq!(
        detail.body["data"]["operationIdentifier"],
        "records.person.create"
    );

    // Folded patch effects share one revision journaled as the entity patch.
    let condition = response_parts(
        send(
            &app,
            Method::POST,
            "/v1/actions/rename-household-local/target-conditions",
            Some(action_claims()),
            &[("content-type", "application/json")],
            serde_json::to_vec(&json!({"input":{"householdId":HOUSEHOLD_ID}}))
                .expect("condition body serializes"),
        )
        .await,
    )
    .await;
    assert_eq!(condition.status, StatusCode::OK, "{}", condition.body);
    let renamed = response_parts(
        send(
            &app,
            Method::POST,
            "/v1/actions/rename-household-local",
            Some(action_claims()),
            &[
                ("content-type", "application/json"),
                ("idempotency-key", "history-patch-key"),
            ],
            serde_json::to_vec(&json!({
                "input": {
                    "householdId": HOUSEHOLD_ID,
                    "householdCode": "H-HISTORY",
                    "statusNote": "renamed by action"
                },
                "preconditions": condition.body["preconditions"].clone()
            }))
            .expect("patch body serializes"),
        )
        .await,
    )
    .await;
    assert_eq!(renamed.status, StatusCode::OK, "{}", renamed.body);
    let household_detail =
        format!("/v1/records/households/{HOUSEHOLD_ID}/revisions/2?accessProfile=record-history");
    let detail = history_read(&app, &household_detail).await;
    assert_eq!(detail.status, StatusCode::OK, "{}", detail.body);
    assert_eq!(
        detail.body["data"]["operationIdentifier"],
        "records.household.patch"
    );
    assert_eq!(detail.body["data"]["mutationKind"], "patch");
    assert_eq!(
        detail.body["data"]["domainData"],
        json!({"householdCode": "H-HISTORY", "statusNote": "renamed by action"})
    );

    // An effect identifier is not a journal operation. A revision journaled
    // under one is refused even when the action that wrote it still declares
    // that effect against the same entity with the same operation.
    set_journal_operation(
        &database,
        "household",
        HOUSEHOLD_ID,
        2,
        "household-code-update",
        "patch",
    )
    .await;
    let refused = history_read(&app, &household_detail).await;
    assert_eq!(
        refused.status,
        StatusCode::SERVICE_UNAVAILABLE,
        "a declared patch effect identifier is corrupt provenance: {}",
        refused.body
    );
    assert_eq!(refused.body["code"], "source.unavailable");
    set_journal_operation(
        &database,
        "household",
        HOUSEHOLD_ID,
        2,
        "records.household.patch",
        "patch",
    )
    .await;
    let detail = history_read(&app, &household_detail).await;
    assert_eq!(detail.status, StatusCode::OK, "{}", detail.body);

    for (operation_id, mutation_kind, why) in [
        (
            "person-only",
            "create",
            "the effect identifier the writing action declares",
        ),
        (
            "undeclared-effect",
            "create",
            "an undeclared effect identifier",
        ),
        (
            "membership",
            "create",
            "an effect that writes another entity",
        ),
        (
            "household-code-update",
            "patch",
            "a patch effect of another entity",
        ),
        (
            "person-only",
            "patch",
            "an effect declared with another operation",
        ),
        ("create-local-person", "create", "an action identifier"),
        (
            "records.household.create",
            "create",
            "another entity's record operation",
        ),
    ] {
        set_journal_operation(
            &database,
            "person",
            &person_id,
            1,
            operation_id,
            mutation_kind,
        )
        .await;
        let refused = history_read(&app, &person_detail).await;
        assert_eq!(
            refused.status,
            StatusCode::SERVICE_UNAVAILABLE,
            "{why} is corrupt provenance: {}",
            refused.body
        );
        assert_eq!(refused.body["code"], "source.unavailable", "{why}");
    }

    // The list refuses the same revision, and the record's history reads
    // again once the journal names the canonical operation.
    set_journal_operation(&database, "person", &person_id, 1, "person-only", "create").await;
    let list = history_read(
        &app,
        &format!("/v1/records/people/{person_id}/revisions?accessProfile=record-history"),
    )
    .await;
    assert_eq!(
        list.status,
        StatusCode::SERVICE_UNAVAILABLE,
        "{}",
        list.body
    );
    assert_eq!(list.body["code"], "source.unavailable");
    set_journal_operation(
        &database,
        "person",
        &person_id,
        1,
        "records.person.create",
        "create",
    )
    .await;
    let detail = history_read(&app, &person_detail).await;
    assert_eq!(detail.status, StatusCode::OK, "{}", detail.body);

    database.cleanup().await;
}

async fn history_read(app: &axum::Router, uri: &str) -> ResponseParts {
    response_parts(
        send(
            app,
            Method::GET,
            uri,
            Some(action_claims_for("registry:history:read", "zone-a")),
            &[],
            Vec::new(),
        )
        .await,
    )
    .await
}

async fn set_journal_operation(
    database: &TestDatabase,
    entity_id: &str,
    record_id: &str,
    revision: i64,
    operation_id: &str,
    mutation_kind: &str,
) {
    let changed = database
        .admin
        .execute(
            "UPDATE registry_internal.registry_revisions
                SET operation_id = $4, mutation_kind = $5
              WHERE entity_id = $1
                AND record_id = $2::text::uuid
                AND record_revision = $3",
            &[
                &entity_id,
                &record_id,
                &revision,
                &operation_id,
                &mutation_kind,
            ],
        )
        .await
        .expect("administrator rewrites the journal provenance fixture");
    assert_eq!(changed, 1, "the journal fixture revision exists");
}

fn optional_entry_registry() -> registry_breg::CompiledRegistry {
    let project = registry_breg::contract::parse_project_yaml(include_bytes!(
        "fixtures/absent-optional-action-inputs.yaml"
    ))
    .expect("absent optional input fixture parses");
    compile_project(&project, &[], CompileProfile::Authoring).expect("fixture compiles")
}

async fn post_entry_action(
    app: &axum::Router,
    route: &str,
    key: &str,
    claims: VerifiedRequestClaims,
    body: Value,
) -> ResponseParts {
    let mut headers = vec![("content-type", "application/json")];
    if !key.is_empty() {
        headers.push(("idempotency-key", key));
    }
    response_parts(
        send(
            app,
            Method::POST,
            route,
            Some(claims),
            &headers,
            serde_json::to_vec(&body).expect("action body serializes"),
        )
        .await,
    )
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn omitted_optional_reference_keeps_a_populated_link_on_patch() {
    let (database, registry, identity) = install_action_registry(optional_entry_registry()).await;
    let app = action_router(&database, registry.clone(), identity);
    let invoke = |route, key, body| post_entry_action(&app, route, key, action_claims(), body);
    let first = invoke(
        "/v1/actions/create-entry",
        "first-entry",
        json!({"input":{"label":"First","jurisdiction":"zone-a"}}),
    )
    .await;
    assert_eq!(first.status, StatusCode::OK, "{}", first.body);
    let first_id = first.body["results"]["created"]["recordId"]
        .as_str()
        .unwrap();
    let linked = invoke(
        "/v1/actions/create-entry",
        "linked-entry",
        json!({"input":{"label":"Linked","jurisdiction":"zone-a","relatedEntry":first_id}}),
    )
    .await;
    assert_eq!(linked.status, StatusCode::OK, "{}", linked.body);
    let id = linked.body["results"]["created"]["recordId"]
        .as_str()
        .unwrap();
    let before = entry_values(&database, &registry, id).await;
    assert_eq!(before.4.as_deref(), Some(first_id));
    let condition = invoke(
        "/v1/actions/update-entry/target-conditions",
        "",
        json!({"input":{"entryId":id}}),
    )
    .await;
    assert_eq!(condition.status, StatusCode::OK, "{}", condition.body);
    let updated = invoke(
        "/v1/actions/update-entry",
        "omit-link",
        json!({"input":{"entryId":id,"status":"reviewed"},
            "preconditions":condition.body["preconditions"]}),
    )
    .await;
    assert_eq!(updated.status, StatusCode::OK, "{}", updated.body);
    let after = entry_values(&database, &registry, id).await;
    assert_eq!(after.3.as_deref(), Some("reviewed"));
    assert_eq!(after.4.as_deref(), Some(first_id));
    assert_eq!(after.5, before.5 + 1);
    database.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn create_with_a_generated_identifier_and_every_optional_source_omitted_still_creates() {
    let mut source = registry_platform_yaml::Reader::new("registry.yaml")
        .scan(include_bytes!("fixtures/fixed-optional-action-input.yaml"))
        .unwrap()
        .unwrap()
        .to_json_value();
    source["recordTypes"]["entry"]["fields"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "id":"number","type":"string","minimumLength":8,"maximumLength":32,
            "required":true,"classification":"internal",
            "generate":{"type":"sequence","prefix":"ENT-","minimumDigits":4}
        }));
    let project = parse_project_json(&serde_json::to_vec(&source).unwrap()).unwrap();
    let registry = compile_project(&project, &[], CompileProfile::Authoring).unwrap();
    let (database, registry, identity) = install_action_registry(registry).await;
    let app = action_router(&database, registry.clone(), identity);
    let created = post_entry_action(
        &app,
        "/v1/actions/create-entry",
        "generated-only",
        action_claims_for("records:write", "zone-a"),
        json!({"input":{}}),
    )
    .await;
    assert_eq!(created.status, StatusCode::OK, "{}", created.body);
    let id = created.body["results"]["created"]["recordId"]
        .as_str()
        .unwrap();
    let entry = &registry.entities()["entry"];
    let row = database
        .admin
        .query_one(
            &format!(
                "SELECT {}, {} FROM registry_data.{} WHERE record_id = $1",
                q(&entry.fields["number"].physical_name),
                q(&entry.fields["label"].physical_name),
                q(&entry.physical_table),
            ),
            &[&Uuid::parse_str(id).unwrap()],
        )
        .await
        .unwrap();
    assert_eq!(row.get::<_, String>(0), "ENT-0001");
    assert_eq!(row.get::<_, Option<String>>(1), None);
    database.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn absent_optional_inputs_are_skipped_on_create_and_patch_while_null_and_required_inputs_refuse(
) {
    let (database, registry, identity) = install_action_registry(optional_entry_registry()).await;
    let app = action_router(&database, registry.clone(), identity);
    let invoke = |route, key, claims, body| post_entry_action(&app, route, key, claims, body);

    let created = invoke(
        "/v1/actions/create-entry",
        "create-without-note",
        action_claims(),
        json!({"input": {"label": "First entry", "jurisdiction": "zone-a"}}),
    )
    .await;
    assert_eq!(created.status, StatusCode::OK, "{}", created.body);
    let entry_id = created.body["results"]["created"]["recordId"]
        .as_str()
        .expect("create result names the record")
        .to_owned();
    assert_eq!(
        entry_values(&database, &registry, &entry_id).await,
        (
            "First entry".to_owned(),
            "zone-a".to_owned(),
            None,
            None,
            None,
            1
        ),
        "absent optional scalar and reference inputs leave the created fields absent"
    );

    let linked_create_body = json!({"input": {
        "label": "Linked entry",
        "jurisdiction": "zone-a",
        "relatedEntry": entry_id
    }});
    let linked = invoke(
        "/v1/actions/create-entry",
        "create-with-reference",
        action_claims(),
        linked_create_body.clone(),
    )
    .await;
    assert_eq!(linked.status, StatusCode::OK, "{}", linked.body);
    let linked_id = linked.body["results"]["created"]["recordId"]
        .as_str()
        .expect("linked create result names the record")
        .to_owned();
    assert_eq!(
        entry_values(&database, &registry, &linked_id).await,
        (
            "Linked entry".to_owned(),
            "zone-a".to_owned(),
            None,
            None,
            Some(entry_id.clone()),
            1
        ),
        "a supplied optional reference is authorized and stored"
    );
    let replayed_linked = invoke(
        "/v1/actions/create-entry",
        "create-with-reference",
        action_claims(),
        linked_create_body,
    )
    .await;
    assert_eq!(
        replayed_linked.status,
        StatusCode::OK,
        "{}",
        replayed_linked.body
    );
    assert_eq!(replayed_linked.body, linked.body);

    let noted = invoke(
        "/v1/actions/create-entry",
        "create-with-note",
        action_claims(),
        json!({"input": {"label": "Second entry", "jurisdiction": "zone-a", "note": "kept"}}),
    )
    .await;
    assert_eq!(noted.status, StatusCode::OK, "{}", noted.body);
    let noted_id = noted.body["results"]["created"]["recordId"]
        .as_str()
        .expect("create result names the record")
        .to_owned();

    let condition = invoke(
        "/v1/actions/update-entry/target-conditions",
        "",
        action_claims(),
        json!({"input": {"entryId": noted_id}}),
    )
    .await;
    assert_eq!(condition.status, StatusCode::OK, "{}", condition.body);
    let updated = invoke(
        "/v1/actions/update-entry",
        "update-without-note",
        action_claims(),
        json!({
            "input": {"entryId": noted_id, "status": "reviewed"},
            "preconditions": condition.body["preconditions"].clone()
        }),
    )
    .await;
    assert_eq!(updated.status, StatusCode::OK, "{}", updated.body);
    assert_eq!(
        entry_values(&database, &registry, &noted_id).await,
        (
            "Second entry".to_owned(),
            "zone-a".to_owned(),
            Some("kept".to_owned()),
            Some("reviewed".to_owned()),
            None,
            2
        ),
        "absent optional scalar and reference inputs leave patched fields unchanged"
    );

    let condition = invoke(
        "/v1/actions/update-entry/target-conditions",
        "",
        action_claims(),
        json!({"input": {"entryId": noted_id}}),
    )
    .await;
    assert_eq!(condition.status, StatusCode::OK, "{}", condition.body);
    let linked_patch_body = json!({
        "input": {"entryId": noted_id, "status": "linked", "relatedEntry": entry_id},
        "preconditions": condition.body["preconditions"].clone()
    });
    let linked_patch = invoke(
        "/v1/actions/update-entry",
        "update-with-reference",
        action_claims(),
        linked_patch_body.clone(),
    )
    .await;
    assert_eq!(linked_patch.status, StatusCode::OK, "{}", linked_patch.body);
    assert_eq!(
        entry_values(&database, &registry, &noted_id).await,
        (
            "Second entry".to_owned(),
            "zone-a".to_owned(),
            Some("kept".to_owned()),
            Some("linked".to_owned()),
            Some(entry_id.clone()),
            3
        )
    );
    let replayed_patch = invoke(
        "/v1/actions/update-entry",
        "update-with-reference",
        action_claims(),
        linked_patch_body,
    )
    .await;
    assert_eq!(
        replayed_patch.status,
        StatusCode::OK,
        "{}",
        replayed_patch.body
    );
    assert_eq!(replayed_patch.body, linked_patch.body);

    let foreign = invoke(
        "/v1/actions/create-entry",
        "create-foreign-entry",
        action_claims_for("registry:contact:register", "zone-b"),
        json!({"input": {"label": "Foreign entry", "jurisdiction": "zone-b"}}),
    )
    .await;
    assert_eq!(foreign.status, StatusCode::OK, "{}", foreign.body);
    let foreign_id = foreign.body["results"]["created"]["recordId"]
        .as_str()
        .expect("foreign create result names the record")
        .to_owned();
    let missing_id = "00000000-0000-4000-8000-000000000999";
    let before_refusals = entity_count(&database, &registry, "entry").await;
    let before_refusal_receipts = immediate_action_receipt_count(&database).await;

    let unauthorized_create = invoke(
        "/v1/actions/create-entry",
        "create-with-unauthorized-reference",
        action_claims(),
        json!({"input": {
            "label": "Unauthorized reference",
            "jurisdiction": "zone-a",
            "relatedEntry": foreign_id
        }}),
    )
    .await;
    assert_eq!(
        unauthorized_create.status,
        StatusCode::PRECONDITION_FAILED,
        "{}",
        unauthorized_create.body
    );
    let missing_create = invoke(
        "/v1/actions/create-entry",
        "create-with-missing-reference",
        action_claims(),
        json!({"input": {
            "label": "Missing reference",
            "jurisdiction": "zone-a",
            "relatedEntry": missing_id
        }}),
    )
    .await;
    assert_eq!(
        missing_create.status,
        StatusCode::PRECONDITION_FAILED,
        "{}",
        missing_create.body
    );
    let null_reference_create = invoke(
        "/v1/actions/create-entry",
        "create-with-null-reference",
        action_claims(),
        json!({"input": {
            "label": "Null reference",
            "jurisdiction": "zone-a",
            "relatedEntry": null
        }}),
    )
    .await;
    assert_eq!(
        null_reference_create.status,
        StatusCode::BAD_REQUEST,
        "{}",
        null_reference_create.body
    );
    assert_eq!(null_reference_create.body["code"], "request.invalid");

    let condition = invoke(
        "/v1/actions/update-entry/target-conditions",
        "",
        action_claims(),
        json!({"input": {"entryId": noted_id}}),
    )
    .await;
    assert_eq!(condition.status, StatusCode::OK, "{}", condition.body);
    let current_preconditions = condition.body["preconditions"].clone();
    let unauthorized_patch = invoke(
        "/v1/actions/update-entry",
        "update-with-unauthorized-reference",
        action_claims(),
        json!({
            "input": {"entryId": noted_id, "status": "denied", "relatedEntry": foreign_id},
            "preconditions": current_preconditions
        }),
    )
    .await;
    assert_eq!(
        unauthorized_patch.status,
        StatusCode::PRECONDITION_FAILED,
        "{}",
        unauthorized_patch.body
    );
    let missing_patch = invoke(
        "/v1/actions/update-entry",
        "update-with-missing-reference",
        action_claims(),
        json!({
            "input": {"entryId": noted_id, "status": "missing", "relatedEntry": missing_id},
            "preconditions": condition.body["preconditions"].clone()
        }),
    )
    .await;
    assert_eq!(
        missing_patch.status,
        StatusCode::PRECONDITION_FAILED,
        "{}",
        missing_patch.body
    );
    let null_reference_patch = invoke(
        "/v1/actions/update-entry",
        "update-with-null-reference",
        action_claims(),
        json!({
            "input": {"entryId": noted_id, "status": "null", "relatedEntry": null},
            "preconditions": condition.body["preconditions"].clone()
        }),
    )
    .await;
    assert_eq!(
        null_reference_patch.status,
        StatusCode::BAD_REQUEST,
        "{}",
        null_reference_patch.body
    );
    assert_eq!(null_reference_patch.body["code"], "request.invalid");
    assert_eq!(
        entity_count(&database, &registry, "entry").await,
        before_refusals,
        "reference refusals create no records"
    );
    assert_eq!(
        immediate_action_receipt_count(&database).await,
        before_refusal_receipts,
        "reference refusals create no successful receipts"
    );
    assert_eq!(
        entry_values(&database, &registry, &noted_id).await,
        (
            "Second entry".to_owned(),
            "zone-a".to_owned(),
            Some("kept".to_owned()),
            Some("linked".to_owned()),
            Some(entry_id.clone()),
            3
        ),
        "reference refusals leave the patched record unchanged"
    );

    // An explicit null is a supplied value, not an omission: a fixed-effect
    // action refuses it instead of skipping the field.
    let null_on_create = invoke(
        "/v1/actions/create-entry",
        "create-with-null-note",
        action_claims(),
        json!({"input": {"label": "Null entry", "jurisdiction": "zone-a", "note": null}}),
    )
    .await;
    assert_eq!(
        null_on_create.status,
        StatusCode::BAD_REQUEST,
        "{}",
        null_on_create.body
    );
    assert_eq!(null_on_create.body["code"], "request.invalid");
    let condition = invoke(
        "/v1/actions/update-entry/target-conditions",
        "",
        action_claims(),
        json!({"input": {"entryId": noted_id}}),
    )
    .await;
    assert_eq!(condition.status, StatusCode::OK, "{}", condition.body);
    let null_on_patch = invoke(
        "/v1/actions/update-entry",
        "update-with-null-note",
        action_claims(),
        json!({
            "input": {"entryId": noted_id, "status": "closed", "note": null},
            "preconditions": condition.body["preconditions"].clone()
        }),
    )
    .await;
    assert_eq!(
        null_on_patch.status,
        StatusCode::BAD_REQUEST,
        "{}",
        null_on_patch.body
    );
    assert_eq!(null_on_patch.body["code"], "request.invalid");
    assert_eq!(
        entry_values(&database, &registry, &noted_id).await,
        (
            "Second entry".to_owned(),
            "zone-a".to_owned(),
            Some("kept".to_owned()),
            Some("linked".to_owned()),
            Some(entry_id),
            3
        ),
        "a refused explicit null leaves the stored record unchanged"
    );

    let missing_label = invoke(
        "/v1/actions/create-entry",
        "create-without-label",
        action_claims(),
        json!({"input": {"jurisdiction": "zone-a", "note": "no label"}}),
    )
    .await;
    assert_eq!(
        missing_label.status,
        StatusCode::BAD_REQUEST,
        "{}",
        missing_label.body
    );
    assert_eq!(missing_label.body["code"], "request.invalid");
    assert_eq!(entity_count(&database, &registry, "entry").await, 4);
    database.cleanup().await;
}

async fn entry_values(
    database: &TestDatabase,
    registry: &registry_breg::CompiledRegistry,
    entry_id: &str,
) -> (
    String,
    String,
    Option<String>,
    Option<String>,
    Option<String>,
    i64,
) {
    let entry = &registry.entities()["entry"];
    let row = database
        .admin
        .query_one(
            &format!(
                "SELECT {label}, {jurisdiction}, {note}, {status}, {related}::text, record_revision FROM registry_data.{table} WHERE record_id = $1",
                table = q(&entry.physical_table),
                label = q(&entry.fields["label"].physical_name),
                jurisdiction = q(&entry.fields["jurisdiction"].physical_name),
                note = q(&entry.fields["note"].physical_name),
                status = q(&entry.fields["status"].physical_name),
                related = q(&entry.fields["related-entry"].physical_name),
            ),
            &[&Uuid::parse_str(entry_id).expect("entry UUID")],
        )
        .await
        .expect("administrator reads entry values");
    (
        row.get(0),
        row.get(1),
        row.get(2),
        row.get(3),
        row.get(4),
        row.get(5),
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn action_conditions_and_invocation_refuse_aliases_wrong_records_and_boundary_escapes() {
    let (database, registry, identity) = setup_action_registry().await;
    let app = action_router(&database, registry.clone(), identity);
    let claims = action_claims();

    let unauthenticated = response_parts(
        send(
            &app,
            Method::POST,
            "/v1/actions/register-household-contact/target-conditions",
            None,
            &[("content-type", "application/json")],
            serde_json::to_vec(&json!({"input":{"householdId":HOUSEHOLD_ID}}))
                .expect("condition body serializes"),
        )
        .await,
    )
    .await;
    assert_eq!(unauthenticated.status, StatusCode::UNAUTHORIZED);

    let extra_condition_input = response_parts(
        send(
            &app,
            Method::POST,
            "/v1/actions/register-household-contact/target-conditions",
            Some(claims.clone()),
            &[("content-type", "application/json")],
            serde_json::to_vec(
                &json!({"input":{"householdId":HOUSEHOLD_ID,"personCode":"P-IGNORED"}}),
            )
            .expect("extra condition body serializes"),
        )
        .await,
    )
    .await;
    assert_eq!(extra_condition_input.status, StatusCode::BAD_REQUEST);

    let out_of_scope_condition = response_parts(
        send(
            &app,
            Method::POST,
            "/v1/actions/register-household-contact/target-conditions",
            Some(claims.clone()),
            &[("content-type", "application/json")],
            serde_json::to_vec(&json!({"input":{"householdId":OTHER_HOUSEHOLD_ID}}))
                .expect("out-of-scope condition body serializes"),
        )
        .await,
    )
    .await;
    assert_eq!(out_of_scope_condition.status, StatusCode::NOT_FOUND);

    let condition = response_parts(
        send(
            &app,
            Method::POST,
            "/v1/actions/register-household-contact/target-conditions",
            Some(claims.clone()),
            &[("content-type", "application/json")],
            serde_json::to_vec(&json!({"input":{"householdId":HOUSEHOLD_ID}}))
                .expect("condition body serializes"),
        )
        .await,
    )
    .await;
    let token = condition.body["preconditions"]["householdId"]["ifMatch"]
        .as_str()
        .expect("condition token")
        .to_owned();

    let logical_alias = response_parts(
        send(
            &app,
            Method::POST,
            "/v1/actions/register-household-contact",
            Some(claims.clone()),
            &[
                ("content-type", "application/json"),
                ("idempotency-key", "logical-alias"),
            ],
            serde_json::to_vec(&json!({
                "input": {
                    "householdId": HOUSEHOLD_ID,
                    "personCode": "P-ALIAS",
                    "legalName": "Alias Refused",
                    "jurisdiction": "zone-a"
                },
                "preconditions": {"household": {"ifMatch": token}}
            }))
            .expect("logical alias body serializes"),
        )
        .await,
    )
    .await;
    assert_eq!(logical_alias.status, StatusCode::BAD_REQUEST);

    let before_concealed = action_counts(&database, &registry).await;
    let wrong_record = response_parts(
        send(
            &app,
            Method::POST,
            "/v1/actions/register-household-contact",
            Some(claims.clone()),
            &[
                ("content-type", "application/json"),
                ("idempotency-key", "wrong-record"),
            ],
            serde_json::to_vec(&json!({
                "input": {
                    "householdId": OTHER_HOUSEHOLD_ID,
                    "personCode": "P-WRONG-RECORD",
                    "legalName": "Wrong Record",
                    "jurisdiction": "zone-a"
                },
                "preconditions": {"householdId": {"ifMatch": token}}
            }))
            .expect("wrong record body serializes"),
        )
        .await,
    )
    .await;
    assert_eq!(wrong_record.status, StatusCode::PRECONDITION_FAILED);
    assert_eq!(wrong_record.body["code"], "precondition.failed");
    assert_eq!(
        wrong_record.body["detail"],
        "The mutation precondition failed."
    );
    assert_fixed_problem_members(&wrong_record.body);
    for concealed in ["zone-a", "zone-b", "P-WRONG-RECORD", "Wrong Record"] {
        assert!(
            !wrong_record.body.to_string().contains(concealed),
            "Hidden target refusal disclosed {concealed}: {}",
            wrong_record.body
        );
    }

    let missing_target = response_parts(
        send(
            &app,
            Method::POST,
            "/v1/actions/register-household-contact",
            Some(claims.clone()),
            &[
                ("content-type", "application/json"),
                ("idempotency-key", "missing-target"),
            ],
            serde_json::to_vec(&json!({
                "input": {
                    "householdId": Uuid::new_v4().to_string(),
                    "personCode": "P-MISSING-TARGET",
                    "legalName": "Missing Target",
                    "jurisdiction": "zone-a"
                },
                "preconditions": {"householdId": {"ifMatch": token}}
            }))
            .expect("missing target body serializes"),
        )
        .await,
    )
    .await;
    assert_eq!(missing_target.status, StatusCode::PRECONDITION_FAILED);
    assert_eq!(
        without_trace(missing_target.body.clone()),
        without_trace(wrong_record.body.clone())
    );
    assert_eq!(
        action_counts(&database, &registry).await.without_audit(),
        before_concealed.without_audit()
    );

    let before = action_counts(&database, &registry).await;
    let boundary_escape = response_parts(
        send(
            &app,
            Method::POST,
            "/v1/actions/register-household-contact",
            Some(claims.clone()),
            &[
                ("content-type", "application/json"),
                ("idempotency-key", "boundary-escape"),
            ],
            serde_json::to_vec(&json!({
                "input": {
                    "householdId": HOUSEHOLD_ID,
                    "personCode": "P-ESCAPE",
                    "legalName": "Boundary Escape",
                    "jurisdiction": "zone-b"
                },
                "preconditions": {"householdId": {"ifMatch": token}}
            }))
            .expect("boundary escape body serializes"),
        )
        .await,
    )
    .await;
    // The new person's jurisdiction comes from the caller's own input, so a
    // row outside the caller's boundary is refused from the request alone,
    // before any target read, with the 403 a direct create answers. It used
    // to be the generic 412; the answer still names no value.
    assert_eq!(boundary_escape.status, StatusCode::FORBIDDEN);
    assert_eq!(boundary_escape.body["code"], "write.outside-boundary");
    assert_eq!(
        boundary_escape.body["detail"],
        "The write falls outside what the selected access profile may write: its row boundary or a disclosure condition."
    );
    assert_fixed_problem_members(&boundary_escape.body);
    for concealed in ["zone-b", "P-ESCAPE", "Boundary Escape"] {
        assert!(
            !boundary_escape.body.to_string().contains(concealed),
            "Action boundary refusal disclosed {concealed}: {}",
            boundary_escape.body
        );
    }
    assert_eq!(
        action_counts(&database, &registry).await.without_audit(),
        before.without_audit()
    );

    // Advance the visible household inside zone-a so the previously obtained
    // target condition is genuinely stale. An in-boundary invoke with that
    // stale condition answers the same value-free 412 as a hidden or missing
    // target, whereas an out-of-boundary create stays 403 from the request
    // alone without consulting the stale target.
    bump_household_revision_same_boundary(&database, &registry, HOUSEHOLD_ID).await;
    let before_stale = action_counts(&database, &registry).await;
    let stale_condition = response_parts(
        send(
            &app,
            Method::POST,
            "/v1/actions/register-household-contact",
            Some(claims.clone()),
            &[
                ("content-type", "application/json"),
                ("idempotency-key", "genuine-stale-condition"),
            ],
            serde_json::to_vec(&json!({
                "input": {
                    "householdId": HOUSEHOLD_ID,
                    "personCode": "P-STALE-CONDITION",
                    "legalName": "Stale Condition",
                    "jurisdiction": "zone-a"
                },
                "preconditions": {"householdId": {"ifMatch": token}}
            }))
            .expect("stale condition body serializes"),
        )
        .await,
    )
    .await;
    assert_eq!(stale_condition.status, StatusCode::PRECONDITION_FAILED);
    assert_eq!(
        without_trace(stale_condition.body.clone()),
        without_trace(wrong_record.body.clone())
    );
    for concealed in ["P-STALE-CONDITION", "Stale Condition", "zone-a"] {
        assert!(
            !stale_condition.body.to_string().contains(concealed),
            "Stale condition refusal disclosed {concealed}: {}",
            stale_condition.body
        );
    }

    let stale_boundary_escape = response_parts(
        send(
            &app,
            Method::POST,
            "/v1/actions/register-household-contact",
            Some(claims),
            &[
                ("content-type", "application/json"),
                ("idempotency-key", "stale-boundary-escape"),
            ],
            serde_json::to_vec(&json!({
                "input": {
                    "householdId": HOUSEHOLD_ID,
                    "personCode": "P-STALE-ESCAPE",
                    "legalName": "Stale Boundary Escape",
                    "jurisdiction": "zone-b"
                },
                "preconditions": {"householdId": {"ifMatch": token}}
            }))
            .expect("stale boundary escape body serializes"),
        )
        .await,
    )
    .await;
    assert_eq!(stale_boundary_escape.status, StatusCode::FORBIDDEN);
    assert_eq!(
        without_trace(stale_boundary_escape.body),
        without_trace(boundary_escape.body)
    );
    assert_eq!(
        action_counts(&database, &registry).await.without_audit(),
        before_stale.without_audit()
    );
    assert_eq!(entity_count(&database, &registry, "person").await, 0);
    assert_eq!(
        household_code_note_revision(&database, &registry, HOUSEHOLD_ID).await,
        ("H-001".to_owned(), None, 2)
    );
    assert_eq!(
        household_code_note_revision(&database, &registry, OTHER_HOUSEHOLD_ID).await,
        ("H-002".to_owned(), None, 1)
    );
    database.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn immediate_action_recovery_erasure_and_current_authority_do_not_reexecute() {
    let (database, registry, identity) = setup_action_registry().await;
    let normal_app = action_router(&database, registry.clone(), identity.clone());
    let fault_app = action_router_with_fault(
        &database,
        registry.clone(),
        identity,
        Some(MutationFaultPoint::AfterCommitBeforeResponseRelease),
    );
    let claims = action_claims();
    let condition = response_parts(
        send(
            &normal_app,
            Method::POST,
            "/v1/actions/register-household-contact/target-conditions",
            Some(claims.clone()),
            &[("content-type", "application/json")],
            serde_json::to_vec(&json!({"input":{"householdId":HOUSEHOLD_ID}}))
                .expect("condition body serializes"),
        )
        .await,
    )
    .await;
    let token = condition.body["preconditions"]["householdId"]["ifMatch"]
        .as_str()
        .expect("condition token")
        .to_owned();
    let body = json!({
        "input": {
            "householdId": HOUSEHOLD_ID,
            "personCode": "P-LOST",
            "legalName": "Lost Response",
            "jurisdiction": "zone-a"
        },
        "preconditions": {"householdId": {"ifMatch": token}}
    });

    let lost = response_parts(
        send(
            &fault_app,
            Method::POST,
            "/v1/actions/register-household-contact",
            Some(claims.clone()),
            &[
                ("content-type", "application/json"),
                ("idempotency-key", "lost-response"),
            ],
            serde_json::to_vec(&body).expect("lost response body serializes"),
        )
        .await,
    )
    .await;
    assert_eq!(lost.status, StatusCode::SERVICE_UNAVAILABLE);
    let after_lost_commit = action_counts(&database, &registry).await;
    assert_eq!(after_lost_commit.idempotency, 1);

    let replay = response_parts(
        send(
            &normal_app,
            Method::POST,
            "/v1/actions/register-household-contact",
            Some(claims.clone()),
            &[
                ("content-type", "application/json"),
                ("idempotency-key", "lost-response"),
            ],
            serde_json::to_vec(&body).expect("replay body serializes"),
        )
        .await,
    )
    .await;
    assert_eq!(replay.status, StatusCode::OK, "{}", replay.body);
    assert_eq!(
        action_counts(&database, &registry).await.without_audit(),
        after_lost_commit.without_audit()
    );

    move_household_to_jurisdiction(&database, &registry, HOUSEHOLD_ID, "zone-b").await;
    let current_authority_denial = response_parts(
        send(
            &normal_app,
            Method::POST,
            "/v1/actions/register-household-contact",
            Some(claims.clone()),
            &[
                ("content-type", "application/json"),
                ("idempotency-key", "lost-response"),
            ],
            serde_json::to_vec(&body).expect("authority replay body serializes"),
        )
        .await,
    )
    .await;
    assert_eq!(
        current_authority_denial.status,
        StatusCode::PRECONDITION_FAILED
    );
    move_household_to_jurisdiction(&database, &registry, HOUSEHOLD_ID, "zone-a").await;

    database
        .admin
        .execute(
            "UPDATE registry_internal.registry_idempotency
                SET response_body = NULL, erased_at = transaction_timestamp()
              WHERE result_kind = 'immediate_action'",
            &[],
        )
        .await
        .expect("administrator erases retained immediate-action body");
    let erased = response_parts(
        send(
            &normal_app,
            Method::POST,
            "/v1/actions/register-household-contact",
            Some(claims),
            &[
                ("content-type", "application/json"),
                ("idempotency-key", "lost-response"),
            ],
            serde_json::to_vec(&body).expect("erased replay body serializes"),
        )
        .await,
    )
    .await;
    assert_eq!(erased.status, StatusCode::CONFLICT);
    assert_eq!(
        action_counts(&database, &registry).await.without_audit(),
        after_lost_commit.without_audit()
    );
    database.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn immediate_action_faults_roll_back_rows_revisions_outbox_audit_and_receipt() {
    let (database, registry, identity) = setup_action_registry().await;
    let normal_app = action_router(&database, registry.clone(), identity.clone());
    let claims = action_claims();
    let condition = response_parts(
        send(
            &normal_app,
            Method::POST,
            "/v1/actions/register-household-contact/target-conditions",
            Some(claims.clone()),
            &[("content-type", "application/json")],
            serde_json::to_vec(&json!({"input":{"householdId":HOUSEHOLD_ID}}))
                .expect("condition body serializes"),
        )
        .await,
    )
    .await;
    let token = condition.body["preconditions"]["householdId"]["ifMatch"]
        .as_str()
        .expect("condition token")
        .to_owned();

    for (index, fault) in [
        MutationFaultPoint::BeforeCurrentRow,
        MutationFaultPoint::BeforeRevision,
        MutationFaultPoint::BeforeOutbox,
        MutationFaultPoint::BeforeTerminalAudit,
        MutationFaultPoint::BeforeIdempotency,
        MutationFaultPoint::BeforeCommit,
    ]
    .into_iter()
    .enumerate()
    {
        let fault_app =
            action_router_with_fault(&database, registry.clone(), identity.clone(), Some(fault));
        let before = action_counts(&database, &registry).await;
        let head_before: i64 = database.admin.query_one(
            "SELECT latest_position FROM registry_internal.registry_commit_head WHERE singleton", &[]
        ).await.unwrap().get(0);
        let key = format!("fault-{index}");
        let failed = response_parts(
            send(
                &fault_app,
                Method::POST,
                "/v1/actions/register-household-contact",
                Some(claims.clone()),
                &[
                    ("content-type", "application/json"),
                    ("idempotency-key", &key),
                ],
                serde_json::to_vec(&json!({
                    "input": {
                        "householdId": HOUSEHOLD_ID,
                        "personCode": format!("P-FAULT-{index}"),
                        "legalName": "Faulted Attempt",
                        "jurisdiction": "zone-a"
                    },
                    "preconditions": {"householdId": {"ifMatch": token}}
                }))
                .expect("fault body serializes"),
            )
            .await,
        )
        .await;
        assert_eq!(
            failed.status,
            StatusCode::SERVICE_UNAVAILABLE,
            "fault {fault:?}"
        );
        assert_eq!(
            action_counts(&database, &registry).await.without_audit(),
            before.without_audit()
        );
        let head_after: i64 = database.admin.query_one(
            "SELECT latest_position FROM registry_internal.registry_commit_head WHERE singleton", &[]
        ).await.unwrap().get(0);
        assert_eq!(
            head_after, head_before,
            "fault {fault:?} must roll back history allocation"
        );
    }
    database.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn same_key_concurrent_invocation_commits_once_and_replays_once() {
    let (database, registry, identity) = setup_action_registry().await;
    let app = action_router(&database, registry.clone(), identity);
    let claims = action_claims();
    let condition = response_parts(
        send(
            &app,
            Method::POST,
            "/v1/actions/register-household-contact/target-conditions",
            Some(claims.clone()),
            &[("content-type", "application/json")],
            serde_json::to_vec(&json!({"input":{"householdId":HOUSEHOLD_ID}}))
                .expect("condition body serializes"),
        )
        .await,
    )
    .await;
    let token = condition.body["preconditions"]["householdId"]["ifMatch"]
        .as_str()
        .expect("condition token")
        .to_owned();
    let body = serde_json::to_vec(&json!({
        "input": {
            "householdId": HOUSEHOLD_ID,
            "personCode": "P-CONCURRENT",
            "legalName": "Concurrent Apply",
            "jurisdiction": "zone-a"
        },
        "preconditions": {"householdId": {"ifMatch": token}}
    }))
    .expect("concurrent body serializes");

    let concurrent_headers = [
        ("content-type", "application/json"),
        ("idempotency-key", "same-key-concurrent"),
    ];
    let left = send(
        &app,
        Method::POST,
        "/v1/actions/register-household-contact",
        Some(claims.clone()),
        &concurrent_headers,
        body.clone(),
    );
    let right = send(
        &app,
        Method::POST,
        "/v1/actions/register-household-contact",
        Some(claims),
        &concurrent_headers,
        body,
    );
    let (left, right) = tokio::join!(left, right);
    let left = response_parts(left).await;
    let right = response_parts(right).await;
    assert_eq!(left.status, StatusCode::OK, "{}", left.body);
    assert_eq!(right.status, StatusCode::OK, "{}", right.body);
    assert_eq!(left.body, right.body);
    assert_eq!(entity_count(&database, &registry, "person").await, 1);
    assert_eq!(
        entity_count(&database, &registry, "group-membership").await,
        1
    );
    assert_eq!(immediate_action_receipt_count(&database).await, 1);
    database.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn aliased_patch_effects_share_one_revision_and_distinct_results() {
    let (database, registry, identity) = setup_action_registry().await;
    let app = action_router(&database, registry.clone(), identity);
    let claims = action_claims();
    let condition = response_parts(
        send(
            &app,
            Method::POST,
            "/v1/actions/rename-household-local/target-conditions",
            Some(claims.clone()),
            &[("content-type", "application/json")],
            serde_json::to_vec(&json!({"input":{"householdId":HOUSEHOLD_ID}}))
                .expect("condition body serializes"),
        )
        .await,
    )
    .await;
    assert_eq!(condition.status, StatusCode::OK, "{}", condition.body);
    let before_revision_count =
        revision_count_for_record(&database, "household", HOUSEHOLD_ID).await;
    let before_outbox_count = outbox_count_for_entity(&database, "household").await;
    install_household_group_context_probe(&database, &registry).await;

    let applied = response_parts(
        send(
            &app,
            Method::POST,
            "/v1/actions/rename-household-local",
            Some(claims),
            &[
                ("content-type", "application/json"),
                ("idempotency-key", "alias-fold"),
            ],
            serde_json::to_vec(&json!({
                "input": {
                    "householdId": HOUSEHOLD_ID,
                    "householdCode": "H-RENAMED",
                    "statusNote": "folded alias patch"
                },
                "preconditions": condition.body["preconditions"].clone()
            }))
            .expect("alias patch body serializes"),
        )
        .await,
    )
    .await;
    assert_eq!(applied.status, StatusCode::OK, "{}", applied.body);
    assert_eq!(applied.body["results"].as_object().unwrap().len(), 2);
    let members: i64 = database
        .admin
        .query_one(
            "SELECT count(*) FROM registry_internal.registry_revision_commit_members m
         JOIN registry_internal.registry_commit_head h ON h.latest_position = m.commit_position
         WHERE h.singleton",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(
        members, 1,
        "aliased effects index their one changed record once"
    );
    assert_eq!(
        applied.body["results"]["household-code-update"]["recordId"],
        HOUSEHOLD_ID
    );
    assert_eq!(
        applied.body["results"]["household-note-update"]["recordId"],
        HOUSEHOLD_ID
    );
    assert_eq!(
        applied.body["results"]["household-code-update"]["revision"],
        applied.body["results"]["household-note-update"]["revision"],
        "aliased effects return separate result references for the same final row revision"
    );
    assert_eq!(
        revision_count_for_record(&database, "household", HOUSEHOLD_ID).await,
        before_revision_count + 1,
        "non-overlapping alias effects fold into one revision"
    );
    assert_eq!(
        outbox_count_for_entity(&database, "household").await,
        before_outbox_count + 1,
        "non-overlapping alias effects fold into one outbox event"
    );
    assert_eq!(
        household_code_note_revision(&database, &registry, HOUSEHOLD_ID).await,
        (
            "H-RENAMED".to_owned(),
            Some("folded alias patch".to_owned()),
            2
        )
    );
    assert_eq!(
        household_group_context_probe(&database).await,
        (
            json!(["household-code-update", "household-note-update"]),
            json!(["household-code", "status-note"]),
            1,
        ),
        "the actual folded UPDATE sees the grouped target context and stores the same application id as the receipt"
    );
    database.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn link_only_reference_requires_current_target_authority_without_condition() {
    let (database, registry, identity) = setup_action_registry().await;
    let app = action_router(&database, registry.clone(), identity);
    let claims = action_claims();

    let linked = response_parts(
        send(
            &app,
            Method::POST,
            "/v1/actions/link-household-member",
            Some(claims.clone()),
            &[
                ("content-type", "application/json"),
                ("idempotency-key", "link-only-authorized"),
            ],
            serde_json::to_vec(&json!({
                "input": {
                    "householdId": HOUSEHOLD_ID,
                    "personCode": "P-LINK-OK",
                    "legalName": "Link Only Granted",
                    "jurisdiction": "zone-a"
                }
            }))
            .expect("link-only body serializes"),
        )
        .await,
    )
    .await;
    assert_eq!(linked.status, StatusCode::OK, "{}", linked.body);
    let before_denied = action_counts(&database, &registry).await;

    let denied = response_parts(
        send(
            &app,
            Method::POST,
            "/v1/actions/link-household-member",
            Some(claims),
            &[
                ("content-type", "application/json"),
                ("idempotency-key", "link-only-denied"),
            ],
            serde_json::to_vec(&json!({
                "input": {
                    "householdId": OTHER_HOUSEHOLD_ID,
                    "personCode": "P-LINK-DENIED",
                    "legalName": "Link Only Denied",
                    "jurisdiction": "zone-a"
                }
            }))
            .expect("denied link-only body serializes"),
        )
        .await,
    )
    .await;
    assert_eq!(
        denied.status,
        StatusCode::PRECONDITION_FAILED,
        "{}",
        denied.body
    );
    assert_eq!(
        action_counts(&database, &registry).await.without_audit(),
        before_denied.without_audit(),
        "link-only authority refusal does not create dependent rows or receipts"
    );
    database.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn replay_uses_current_granted_results_without_stale_revision_or_hidden_reads() {
    let (database, registry, identity) = setup_action_registry().await;
    let app = action_router(&database, registry.clone(), identity);
    let claims = action_claims();

    let silent = response_parts(
        send(
            &app,
            Method::POST,
            "/v1/actions/create-silent-person",
            Some(claims.clone()),
            &[
                ("content-type", "application/json"),
                ("idempotency-key", "silent-create"),
            ],
            serde_json::to_vec(&json!({
                "input": {
                    "personCode": "P-SILENT",
                    "legalName": "Silent Result",
                    "jurisdiction": "zone-a"
                }
            }))
            .expect("silent body serializes"),
        )
        .await,
    )
    .await;
    assert_eq!(silent.status, StatusCode::OK, "{}", silent.body);
    assert_eq!(silent.body["results"].as_object().unwrap().len(), 0);
    move_person_by_code_to_jurisdiction(&database, &registry, "P-SILENT", "zone-b").await;
    let silent_replay = response_parts(
        send(
            &app,
            Method::POST,
            "/v1/actions/create-silent-person",
            Some(claims.clone()),
            &[
                ("content-type", "application/json"),
                ("idempotency-key", "silent-create"),
            ],
            serde_json::to_vec(&json!({
                "input": {
                    "personCode": "P-SILENT",
                    "legalName": "Silent Result",
                    "jurisdiction": "zone-a"
                }
            }))
            .expect("silent replay body serializes"),
        )
        .await,
    )
    .await;
    assert_eq!(
        silent_replay.status,
        StatusCode::OK,
        "{}",
        silent_replay.body
    );
    assert_eq!(silent_replay.body, silent.body);

    let condition = response_parts(
        send(
            &app,
            Method::POST,
            "/v1/actions/rename-household-local/target-conditions",
            Some(claims.clone()),
            &[("content-type", "application/json")],
            serde_json::to_vec(&json!({"input":{"householdId":HOUSEHOLD_ID}}))
                .expect("condition body serializes"),
        )
        .await,
    )
    .await;
    let body = json!({
        "input": {
            "householdId": HOUSEHOLD_ID,
            "householdCode": "H-REPLAY-STALE",
            "statusNote": "stored old revision"
        },
        "preconditions": condition.body["preconditions"].clone()
    });
    let first = response_parts(
        send(
            &app,
            Method::POST,
            "/v1/actions/rename-household-local",
            Some(claims.clone()),
            &[
                ("content-type", "application/json"),
                ("idempotency-key", "revision-independent-replay"),
            ],
            serde_json::to_vec(&body).expect("rename body serializes"),
        )
        .await,
    )
    .await;
    assert_eq!(first.status, StatusCode::OK, "{}", first.body);
    bump_household_revision_same_boundary(&database, &registry, HOUSEHOLD_ID).await;
    let replay = response_parts(
        send(
            &app,
            Method::POST,
            "/v1/actions/rename-household-local",
            Some(claims),
            &[
                ("content-type", "application/json"),
                ("idempotency-key", "revision-independent-replay"),
            ],
            serde_json::to_vec(&body).expect("rename replay body serializes"),
        )
        .await,
    )
    .await;
    assert_eq!(replay.status, StatusCode::OK, "{}", replay.body);
    assert_eq!(replay.body, first.body);
    database.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retryable_abort_keeps_one_receipt_and_deadline_cancels_without_late_commit() {
    let (database, registry, identity) = setup_action_registry().await;
    install_person_retry_once_trigger(&database, &registry).await;
    let retry_app = action_router(&database, registry.clone(), identity.clone());
    let claims = action_claims();
    let retried = response_parts(
        send(
            &retry_app,
            Method::POST,
            "/v1/actions/create-local-person",
            Some(claims.clone()),
            &[
                ("content-type", "application/json"),
                ("idempotency-key", "retry-known-abort"),
            ],
            serde_json::to_vec(&json!({
                "input": {
                    "personCode": "P-RETRY",
                    "legalName": "Retry Abort",
                    "jurisdiction": "zone-a"
                }
            }))
            .expect("retry body serializes"),
        )
        .await,
    )
    .await;
    assert_eq!(retried.status, StatusCode::OK, "{}", retried.body);
    assert_eq!(
        retry_probe_value(&database).await,
        2,
        "database raised one known abort before the successful retry"
    );
    assert_eq!(entity_count(&database, &registry, "person").await, 1);
    assert_eq!(immediate_action_receipt_count(&database).await, 1);

    install_person_sleep_trigger(&database, &registry).await;
    let timeout_app = action_router_with_timeout(
        &database,
        registry.clone(),
        identity,
        Duration::from_millis(10),
    );
    let before_timeout = action_counts(&database, &registry).await;
    let timed_out = response_parts(
        send(
            &timeout_app,
            Method::POST,
            "/v1/actions/create-local-person",
            Some(claims),
            &[
                ("content-type", "application/json"),
                ("idempotency-key", "deadline-no-late-commit"),
            ],
            serde_json::to_vec(&json!({
                "input": {
                    "personCode": "P-TIMEOUT",
                    "legalName": "Timeout Abort",
                    "jurisdiction": "zone-a"
                }
            }))
            .expect("timeout body serializes"),
        )
        .await,
    )
    .await;
    assert_eq!(
        timed_out.status,
        StatusCode::SERVICE_UNAVAILABLE,
        "{}",
        timed_out.body
    );
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        action_counts(&database, &registry).await.without_audit(),
        before_timeout.without_audit(),
        "deadline cancellation discards the timed-out connection before a late commit can become visible"
    );
    database.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn action_refusal_audit_records_only_compiled_access_profiles() {
    let (database, registry, identity) = setup_action_registry().await;
    let app = action_router(&database, registry.clone(), identity);

    // Every refusal below names a principal, so the journal records it; a
    // refusal of a request that carries no principal is counted on the metrics
    // listener instead.

    // A caller-chosen profile that no compiled action route grants is refused,
    // and the audit journal records no profile rather than the caller's bytes.
    let unknown = response_parts(
        send(
            &app,
            Method::POST,
            &format!(
                "/v1/actions/register-household-contact?accessProfile={ACCESS_PROFILE_CANARY}"
            ),
            Some(action_claims()),
            &[
                ("content-type", "application/json"),
                ("idempotency-key", "action-refusal-unknown-profile"),
            ],
            serde_json::to_vec(&json!({"input":{}})).expect("invoke body serializes"),
        )
        .await,
    )
    .await;
    assert_eq!(unknown.status, StatusCode::FORBIDDEN);

    // A compiled profile the action route grants is the profile the refusal was
    // evaluated under, so the audit keeps it.
    let compiled_profile = response_parts(
        send(
            &app,
            Method::POST,
            "/v1/actions/register-household-contact?accessProfile=contact-shadow",
            Some(action_claims()),
            &[
                ("content-type", "application/json"),
                ("idempotency-key", "action-refusal-compiled-profile"),
            ],
            serde_json::to_vec(&json!({"input":{}})).expect("invoke body serializes"),
        )
        .await,
    )
    .await;
    assert_eq!(compiled_profile.status, StatusCode::FORBIDDEN);

    // Without a caller-supplied profile and no admitting profile, the route default is recorded.
    let defaulted = response_parts(
        send(
            &app,
            Method::POST,
            "/v1/actions/register-household-contact",
            Some(action_claims_for("registry:contact:unpermitted", "zone-a")),
            &[
                ("content-type", "application/json"),
                ("idempotency-key", "action-refusal-default-profile"),
            ],
            serde_json::to_vec(&json!({"input":{}})).expect("invoke body serializes"),
        )
        .await,
    )
    .await;
    assert_eq!(defaulted.status, StatusCode::FORBIDDEN);

    let refusals = refusal_audit_records(&database).await;
    assert_eq!(refusals.len(), 3);
    let mut selected = refusals
        .iter()
        .map(|record| record["selectedAccessProfile"].as_str().map(str::to_owned))
        .collect::<Vec<_>>();
    selected.sort();
    assert_eq!(
        selected,
        [
            None,
            Some("contact-registrar".to_owned()),
            Some("contact-shadow".to_owned())
        ]
    );
    let audit_text = serde_json::to_string(&refusals).expect("refusal audit serializes");
    assert!(!audit_text.contains(ACCESS_PROFILE_CANARY));

    database.cleanup().await;
}

async fn refusal_audit_records(database: &TestDatabase) -> Vec<Value> {
    database
        .audit_records()
        .into_iter()
        .filter(|record| record["phase"] == "refusal")
        .collect()
}

async fn setup_action_registry() -> (
    TestDatabase,
    Arc<registry_breg::CompiledRegistry>,
    registry_breg::postgres::ExpectedRegistryIdentity,
) {
    let (database, registry, identity) = install_action_registry(compiled_registry()).await;
    seed_household(
        &database,
        &registry,
        &identity,
        HOUSEHOLD_ID,
        "H-001",
        "zone-a",
    )
    .await;
    seed_household(
        &database,
        &registry,
        &identity,
        OTHER_HOUSEHOLD_ID,
        "H-002",
        "zone-b",
    )
    .await;
    (database, registry, identity)
}

async fn install_action_registry(
    registry: registry_breg::CompiledRegistry,
) -> (
    TestDatabase,
    Arc<registry_breg::CompiledRegistry>,
    registry_breg::postgres::ExpectedRegistryIdentity,
) {
    install_action_registry_with_history(registry, false).await
}

async fn install_action_registry_with_history(
    registry: registry_breg::CompiledRegistry,
    _retain_history: bool,
) -> (
    TestDatabase,
    Arc<registry_breg::CompiledRegistry>,
    registry_breg::postgres::ExpectedRegistryIdentity,
) {
    let database = TestDatabase::create(10).await;
    let (migration, migration_task) = database.connect_migration().await;
    let registry = Arc::new(registry);
    database.provision_policy_roles(&registry).await;
    install_compiled_schema(&migration, &registry, &database.runtime_role)
        .await
        .expect("migration installs action RLS with compiled schema");
    let state_identity = RegistryStateTestIdentity {
        package_id: PACKAGE_ID,
        database_id: DATABASE_ID,
        label: "package-action-1",
    };
    // Every normal activation retains the empty history baseline, including
    // packages that do not expose revision reads.
    let identity = initialize_compiled_registry_state_for_test(
        &migration,
        &database.runtime_role,
        &registry,
        state_identity,
    )
    .await
    .expect("migration initializes registry identity");
    drop(migration);
    migration_task.abort();
    (database, registry, identity)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ActionCounts {
    people: i64,
    memberships: i64,
    contacted_households: i64,
    revisions: i64,
    outbox: i64,
    terminal_audit: i64,
    idempotency: i64,
    applications: i64,
    results: i64,
}

impl ActionCounts {
    fn without_audit(self) -> (i64, i64, i64, i64, i64, i64, i64, i64) {
        (
            self.people,
            self.memberships,
            self.contacted_households,
            self.revisions,
            self.outbox,
            self.idempotency,
            self.applications,
            self.results,
        )
    }
}

async fn action_counts(
    database: &TestDatabase,
    registry: &registry_breg::CompiledRegistry,
) -> ActionCounts {
    let person = &registry.entities()["person"];
    let household = &registry.entities()["household"];
    let membership = &registry.entities()["group-membership"];
    let contact = &household.fields["contact-person"].physical_name;
    let row = database
        .admin
        .query_one(
            &format!(
                "SELECT
                   (SELECT count(*) FROM registry_data.{person_table}),
                   (SELECT count(*) FROM registry_data.{membership_table}),
                   (SELECT count(*) FROM registry_data.{household_table} WHERE {contact} IS NOT NULL),
                   (SELECT count(*) FROM registry_internal.registry_revisions),
                   (SELECT count(*) FROM registry_internal.registry_outbox),
                   (SELECT count(*) FROM registry_internal.registry_idempotency
                      WHERE result_kind = 'immediate_action'),
                   (SELECT count(*) FROM registry_internal.registry_immediate_action_applications),
                   (SELECT count(*) FROM registry_internal.registry_immediate_action_results)",
                person_table = q(&person.physical_table),
                membership_table = q(&membership.physical_table),
                household_table = q(&household.physical_table),
                contact = q(contact),
            ),
            &[],
        )
        .await
        .expect("administrator inspects immediate-action effects");
    ActionCounts {
        people: row.get(0),
        memberships: row.get(1),
        contacted_households: row.get(2),
        revisions: row.get(3),
        outbox: row.get(4),
        terminal_audit: i64::try_from(
            database
                .audit_records()
                .iter()
                .filter(|record| record["phase"] == "terminal")
                .count(),
        )
        .expect("terminal audit count fits i64"),
        idempotency: row.get(5),
        applications: row.get(6),
        results: row.get(7),
    }
}

async fn household_code_note_revision(
    database: &TestDatabase,
    registry: &registry_breg::CompiledRegistry,
    household_id: &str,
) -> (String, Option<String>, i64) {
    let household = &registry.entities()["household"];
    let table = &household.physical_table;
    let code = &household.fields["household-code"].physical_name;
    let note = &household.fields["status-note"].physical_name;
    let row = database
        .admin
        .query_one(
            &format!(
                "SELECT {code}, {note}, record_revision FROM registry_data.{table} WHERE record_id = $1",
                table = q(table),
                code = q(code),
                note = q(note),
            ),
            &[&Uuid::parse_str(household_id).expect("household UUID")],
        )
        .await
        .expect("administrator reads household values");
    (row.get(0), row.get(1), row.get(2))
}

async fn revision_count_for_record(
    database: &TestDatabase,
    entity_id: &str,
    record_id: &str,
) -> i64 {
    database
        .admin
        .query_one(
            "SELECT count(*) FROM registry_internal.registry_revisions
              WHERE entity_id = $1 AND record_id = $2",
            &[
                &entity_id,
                &Uuid::parse_str(record_id).expect("record UUID"),
            ],
        )
        .await
        .expect("administrator counts revisions for record")
        .get(0)
}

async fn outbox_count_for_entity(database: &TestDatabase, entity_id: &str) -> i64 {
    database
        .admin
        .query_one(
            "SELECT count(*) FROM registry_internal.registry_outbox
              WHERE entity_id = $1",
            &[&entity_id],
        )
        .await
        .expect("administrator counts outbox for entity")
        .get(0)
}

async fn action_terminal_application_audit_count(database: &TestDatabase) -> i64 {
    let count = database
        .audit_entries()
        .iter()
        .map(Value::to_string)
        .filter(|entry| {
            entry.contains("\"applicationReference\"") && entry.contains("\"actionId\"")
        })
        .count();
    i64::try_from(count).expect("application audit count fits i64")
}

async fn bump_household_revision_same_boundary(
    database: &TestDatabase,
    registry: &registry_breg::CompiledRegistry,
    household_id: &str,
) {
    let household = &registry.entities()["household"];
    database
        .admin
        .execute(
            &format!(
                "UPDATE registry_data.{table}
                    SET record_revision = record_revision + 1
                  WHERE record_id = $1",
                table = q(&household.physical_table),
            ),
            &[&Uuid::parse_str(household_id).expect("household UUID")],
        )
        .await
        .expect("administrator bumps household revision without changing authority boundary");
}

async fn move_person_by_code_to_jurisdiction(
    database: &TestDatabase,
    registry: &registry_breg::CompiledRegistry,
    person_code: &str,
    jurisdiction: &str,
) {
    let person = &registry.entities()["person"];
    let code = &person.fields["person-code"].physical_name;
    let jurisdiction_field = &person.fields["jurisdiction"].physical_name;
    database
        .admin
        .execute(
            &format!(
                "UPDATE registry_data.{table}
                    SET {jurisdiction_field} = $1,
                        record_revision = record_revision + 1
                  WHERE {code} = $2",
                table = q(&person.physical_table),
                jurisdiction_field = q(jurisdiction_field),
                code = q(code),
            ),
            &[&jurisdiction, &person_code],
        )
        .await
        .expect("administrator moves person authority boundary");
}

async fn install_person_retry_once_trigger(
    database: &TestDatabase,
    registry: &registry_breg::CompiledRegistry,
) {
    let person = &registry.entities()["person"];
    database
        .admin
        .batch_execute(&format!(
            "CREATE SEQUENCE registry_internal.immediate_action_retry_probe_seq;
             CREATE FUNCTION registry_internal.immediate_action_retry_once()
             RETURNS trigger
             LANGUAGE plpgsql
             SECURITY DEFINER
             SET search_path = registry_internal, pg_temp
             AS $$
             BEGIN
                 IF nextval('registry_internal.immediate_action_retry_probe_seq') = 1 THEN
                     RAISE EXCEPTION 'immediate action retry probe' USING ERRCODE = '40001';
                 END IF;
                 RETURN NEW;
             END;
             $$;
             CREATE TRIGGER immediate_action_retry_once
             BEFORE INSERT ON registry_data.{table}
             FOR EACH ROW EXECUTE FUNCTION registry_internal.immediate_action_retry_once();",
            table = q(&person.physical_table),
        ))
        .await
        .expect("administrator installs retry-once trigger");
}

async fn retry_probe_value(database: &TestDatabase) -> i64 {
    database
        .admin
        .query_one(
            "SELECT last_value FROM registry_internal.immediate_action_retry_probe_seq",
            &[],
        )
        .await
        .expect("administrator reads retry probe sequence")
        .get(0)
}

async fn install_person_sleep_trigger(
    database: &TestDatabase,
    registry: &registry_breg::CompiledRegistry,
) {
    let person = &registry.entities()["person"];
    database
        .admin
        .batch_execute(&format!(
            "DROP TRIGGER IF EXISTS immediate_action_retry_once ON registry_data.{table};
             CREATE FUNCTION registry_internal.immediate_action_sleep_before_insert()
             RETURNS trigger
             LANGUAGE plpgsql
             SECURITY DEFINER
             SET search_path = registry_internal, pg_temp
             AS $$
             BEGIN
                 PERFORM pg_sleep(0.2);
                 RETURN NEW;
             END;
             $$;
             CREATE TRIGGER immediate_action_sleep_before_insert
             BEFORE INSERT ON registry_data.{table}
             FOR EACH ROW EXECUTE FUNCTION registry_internal.immediate_action_sleep_before_insert();",
            table = q(&person.physical_table),
        ))
        .await
        .expect("administrator installs sleep trigger");
}

async fn install_household_group_context_probe(
    database: &TestDatabase,
    registry: &registry_breg::CompiledRegistry,
) {
    let household = &registry.entities()["household"];
    database
        .admin
        .batch_execute(&format!(
            "CREATE TABLE registry_internal.immediate_action_group_context_probe(
                 application_id uuid NOT NULL,
                 effect_ids jsonb NOT NULL,
                 fields jsonb NOT NULL
             );
             CREATE FUNCTION registry_internal.capture_immediate_action_group_context()
             RETURNS trigger
             LANGUAGE plpgsql
             SECURITY DEFINER
             SET search_path = registry_internal, pg_temp
             AS $$
             DECLARE
                 ctx jsonb;
             BEGIN
                 ctx := NULLIF(current_setting('registry.immediate_action_target_context', true), '')::jsonb;
                 IF ctx ->> 'actionId' = 'rename-household-local'
                    AND ctx ->> 'applicationId' IS NOT NULL THEN
                     INSERT INTO registry_internal.immediate_action_group_context_probe(
                         application_id, effect_ids, fields
                     ) VALUES (
                         (ctx ->> 'applicationId')::uuid,
                         ctx -> 'effectIds',
                         ctx -> 'fields'
                     );
                 END IF;
                 RETURN NEW;
             END;
             $$;
             CREATE TRIGGER capture_immediate_action_group_context
             BEFORE UPDATE ON registry_data.{table}
             FOR EACH ROW EXECUTE FUNCTION registry_internal.capture_immediate_action_group_context();",
            table = q(&household.physical_table),
        ))
        .await
        .expect("administrator installs action group context probe");
}

async fn household_group_context_probe(database: &TestDatabase) -> (Value, Value, i64) {
    let row = database
        .admin
        .query_one(
            "SELECT probe.effect_ids,
                    probe.fields,
                    (SELECT count(*)
                       FROM registry_internal.registry_immediate_action_applications applications
                      WHERE applications.application_id = probe.application_id
                        AND applications.action_id = 'rename-household-local')
               FROM registry_internal.immediate_action_group_context_probe probe",
            &[],
        )
        .await
        .expect("administrator reads action group context probe");
    (row.get(0), row.get(1), row.get(2))
}

async fn action_outbox_application_reference_count(database: &TestDatabase) -> i64 {
    database
        .admin
        .query_one(
            "SELECT count(*) FROM registry_internal.registry_outbox
              WHERE application_reference IS NOT NULL",
            &[],
        )
        .await
        .expect("administrator counts action outbox provenance")
        .get(0)
}

async fn entity_count(
    database: &TestDatabase,
    registry: &registry_breg::CompiledRegistry,
    entity_id: &str,
) -> i64 {
    let entity = &registry.entities()[entity_id];
    database
        .admin
        .query_one(
            &format!(
                "SELECT count(*) FROM registry_data.{}",
                q(&entity.physical_table)
            ),
            &[],
        )
        .await
        .expect("administrator counts entity rows")
        .get(0)
}

async fn immediate_action_receipt_count(database: &TestDatabase) -> i64 {
    database
        .admin
        .query_one(
            "SELECT count(*) FROM registry_internal.registry_idempotency
              WHERE result_kind = 'immediate_action'",
            &[],
        )
        .await
        .expect("administrator counts immediate-action receipts")
        .get(0)
}

async fn move_household_to_jurisdiction(
    database: &TestDatabase,
    registry: &registry_breg::CompiledRegistry,
    household_id: &str,
    jurisdiction: &str,
) {
    let household = &registry.entities()["household"];
    let table = &household.physical_table;
    let jurisdiction_field = &household.fields["jurisdiction"].physical_name;
    database
        .admin
        .execute(
            &format!(
                "UPDATE registry_data.{table}
                    SET {jurisdiction_field} = $1
                  WHERE record_id = $2",
                table = q(table),
                jurisdiction_field = q(jurisdiction_field),
            ),
            &[
                &jurisdiction,
                &Uuid::parse_str(household_id).expect("household UUID"),
            ],
        )
        .await
        .expect("administrator moves household boundary for replay check");
}

fn q(identifier: &str) -> String {
    format!("\"{}\"", identifier.replace('"', "\"\""))
}

fn action_router(
    database: &TestDatabase,
    registry: Arc<registry_breg::CompiledRegistry>,
    identity: registry_breg::postgres::ExpectedRegistryIdentity,
) -> axum::Router {
    action_router_with_fault_and_timeout(database, registry, identity, None, None)
}

fn action_router_with_fault(
    database: &TestDatabase,
    registry: Arc<registry_breg::CompiledRegistry>,
    identity: registry_breg::postgres::ExpectedRegistryIdentity,
    fault: Option<MutationFaultPoint>,
) -> axum::Router {
    action_router_with_fault_and_timeout(database, registry, identity, fault, None)
}

fn action_router_with_timeout(
    database: &TestDatabase,
    registry: Arc<registry_breg::CompiledRegistry>,
    identity: registry_breg::postgres::ExpectedRegistryIdentity,
    timeout: Duration,
) -> axum::Router {
    action_router_with_fault_and_timeout(database, registry, identity, None, Some(timeout))
}

fn action_router_with_fault_and_timeout(
    database: &TestDatabase,
    registry: Arc<registry_breg::CompiledRegistry>,
    identity: registry_breg::postgres::ExpectedRegistryIdentity,
    fault: Option<MutationFaultPoint>,
    action_timeout: Option<Duration>,
) -> axum::Router {
    let pool = database
        .runtime_config
        .build_pool()
        .expect("bounded runtime pool builds");
    let profile = database.audit(
        AuditProfile::production_from_secret_bytes(vec![0x42; 32].into())
            .expect("test owns a keyed audit profile"),
    );
    let lock_key = RegistryLockKey::derive(PACKAGE_ID).expect("lock key derives");
    let cursors = Arc::new(
        CursorCodec::new(Zeroizing::new(vec![0x63; 32]), Duration::from_secs(300))
            .expect("test cursor key is valid"),
    );
    let records = Arc::new(PostgresRecordReadService::new(
        pool.clone(),
        registry.clone(),
        identity.clone(),
        lock_key,
        Duration::from_secs(2),
        profile.clone(),
        cursors.clone(),
    ));
    let revisions = Arc::new(PostgresRevisionReadService::new(
        pool.clone(),
        registry.clone(),
        identity.clone(),
        lock_key,
        Duration::from_secs(2),
        profile.clone(),
    ));
    let snapshots = Arc::new(PostgresSnapshotReadService::new(
        pool.clone(),
        registry.clone(),
        identity.clone(),
        lock_key,
        Duration::from_secs(2),
        profile.clone(),
        cursors.clone(),
    ));
    let read_identity = ReadRuntimeIdentity {
        package_revision: identity.activation_id.clone(),
        schema_fingerprint: identity.schema_fingerprint.clone(),
    };
    let mutations = PostgresRecordMutationService::new(
        pool,
        registry.clone(),
        identity,
        INSTANCE_ID,
        lock_key,
        Duration::from_secs(2),
        profile,
    );
    let mutations = match fault {
        Some(fault) => mutations.with_fault_for_test(fault),
        None => mutations,
    };
    let mutations = match action_timeout {
        Some(timeout) => mutations.with_action_timeout_for_test(timeout),
        None => mutations,
    };
    router(Arc::new(
        HttpService::new(
            registry,
            read_identity,
            records,
            Arc::new(AlwaysReady),
            cursors,
        )
        .with_postgres_revisions(revisions)
        .with_snapshots(snapshots)
        .with_postgres_mutations(Arc::new(mutations)),
    ))
}

async fn seed_household(
    database: &TestDatabase,
    registry: &registry_breg::CompiledRegistry,
    identity: &registry_breg::postgres::ExpectedRegistryIdentity,
    household_id: &str,
    household_code: &str,
    jurisdiction: &str,
) {
    let household = &registry.entities()["household"];
    let table = &household.physical_table;
    let code = &household.fields["household-code"].physical_name;
    let jurisdiction_field = &household.fields["jurisdiction"].physical_name;
    let pool = database
        .runtime_config
        .build_pool()
        .expect("runtime pool builds for RLS-safe seed");
    let mut client = pool
        .get_for_test()
        .await
        .expect("runtime connection is available for RLS-safe seed");
    let claims = seed_claims(registry, jurisdiction);
    let lock_key = RegistryLockKey::derive(PACKAGE_ID).expect("lock key derives");
    let transaction = begin_record_transaction(
        &mut client,
        lock_key,
        Duration::from_secs(2),
        identity,
        &claims,
    )
    .await
    .expect("seed transaction installs compiled RLS context");
    let record_role = registry_breg::postgres::policy_role_name(
        &database.runtime_role,
        registry_breg::postgres::PolicyRoleKind::Record,
        "household-seed-writer",
    );
    transaction
        .transaction_for_test()
        .batch_execute(&format!("SET LOCAL ROLE \"{}\"", record_role.as_str()))
        .await
        .expect("seed transaction switches to record policy role");
    transaction
        .transaction_for_test()
        .execute(
            &format!(
                "INSERT INTO registry_data.{table}
                    (record_id, record_revision, record_lifecycle, active_package_revision, {code}, {jurisdiction_field})
                 VALUES ($1, 1, 'active', $2, $3, $4)",
                table = q(table),
                code = q(code),
                jurisdiction_field = q(jurisdiction_field),
            ),
            &[
                &Uuid::parse_str(household_id).expect("seed UUID"),
                &identity.activation_id,
                &household_code,
                &jurisdiction,
            ],
        )
        .await
        .expect("compiled seed context admits exact household target");
    transaction
        .commit()
        .await
        .expect("RLS-safe seed transaction commits");
}

fn seed_claims(registry: &registry_breg::CompiledRegistry, jurisdiction: &str) -> ClaimContext {
    ClaimContext::for_compiled(
        registry,
        "household",
        Some("seed-principal".to_owned()),
        "household-seed-writer",
        None,
        vec![RowBoundaryContext::Equals {
            field: "jurisdiction".to_owned(),
            value: jurisdiction.to_owned(),
        }],
    )
    .expect("seed claims are compiler-bound")
}

async fn household_contact(
    database: &TestDatabase,
    registry: &registry_breg::CompiledRegistry,
) -> String {
    let household = &registry.entities()["household"];
    let table = &household.physical_table;
    let contact = &household.fields["contact-person"].physical_name;
    let row = database
        .admin
        .query_one(
            &format!("SELECT {contact}::text FROM registry_data.{table} WHERE record_id = $1"),
            &[&Uuid::parse_str(HOUSEHOLD_ID).expect("seed UUID")],
        )
        .await
        .expect("household row exists");
    row.get(0)
}

async fn membership_links(
    database: &TestDatabase,
    registry: &registry_breg::CompiledRegistry,
    membership_id: &str,
) -> (String, String) {
    let membership = &registry.entities()["group-membership"];
    let table = &membership.physical_table;
    let person = &membership.fields["person"].physical_name;
    let household = &membership.fields["household"].physical_name;
    let row = database
        .admin
        .query_one(
            &format!(
                "SELECT {person}::text, {household}::text FROM registry_data.{table} WHERE record_id = $1"
            ),
            &[&Uuid::parse_str(membership_id).expect("membership UUID")],
        )
        .await
        .expect("membership row exists");
    (row.get(0), row.get(1))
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
        .expect("request builds");
    for (name, value) in headers {
        request.headers_mut().append(
            HeaderName::from_bytes(name.as_bytes()).expect("header name is valid"),
            HeaderValue::from_str(value).expect("header value is valid"),
        );
    }
    if let Some(claims) = claims {
        request.extensions_mut().insert(claims);
    }
    let mut app = app.clone();
    app.call(request).await.expect("router responds")
}

struct ResponseParts {
    status: StatusCode,
    body: Value,
    content_type: String,
}

async fn response_parts(response: axum::response::Response) -> ResponseParts {
    let status = response.status();
    let headers = response.headers().clone();
    let body = to_bytes(response.into_body(), 2 * 1024 * 1024)
        .await
        .expect("response body");
    ResponseParts {
        status,
        body: serde_json::from_slice(&body).expect("response is JSON"),
        content_type: headers
            .get("content-type")
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default()
            .to_owned(),
    }
}

#[derive(Clone)]
struct AlwaysReady;

impl ReadinessProbe for AlwaysReady {
    fn is_ready(&self) -> ServiceFuture<'_, bool> {
        Box::pin(async { true })
    }
}

fn action_claims() -> VerifiedRequestClaims {
    action_claims_for("registry:contact:register", "zone-a")
}

fn shadow_claims() -> VerifiedRequestClaims {
    action_claims_for("registry:contact:shadow", "zone-a")
}

fn action_claims_for(scope: &str, jurisdiction: &str) -> VerifiedRequestClaims {
    let mut direct_claims = BTreeMap::new();
    direct_claims.insert(
        "jurisdiction".to_owned(),
        VerifiedClaimValue::direct_string(jurisdiction).expect("direct claim"),
    );
    VerifiedRequestClaims::authenticated(
        "registry_principal",
        "registrar-principal",
        BTreeSet::from([scope.to_owned()]),
        Some("contact-registration".to_owned()),
        direct_claims,
    )
    .expect("authenticated action claims are valid")
}

const ACTION_PROJECT: &[u8] = br#"{
  "apiVersion": "id.registrystack.org/formats/breg/project/v1",
  "kind": "BRegProject",
  "project": {
    "id": "immediate-action-registry",
    "version": "1",
    "defaultLanguage": "en",
    "canonicalBaseIri": "https://authoring.example.test"
  },
  "recordTypes": {
    "person": {
      "primaryDataset": "test-dataset",
      "route": "people",
      "mutationMode": "mutable",
      "constraints": [
        {
          "type": "unique",
          "fields": [
            "person-code"
          ]
        }
      ],
      "fields": [
        {
          "id": "person-code",
          "apiName": "personCode",
          "type": "string",
          "maximumLength": 64,
          "required": true,
          "classification": "restricted"
        },
        {
          "id": "legal-name",
          "apiName": "legalName",
          "type": "string",
          "maximumLength": 160,
          "required": true,
          "classification": "restricted"
        },
        {
          "id": "jurisdiction",
          "apiName": "jurisdiction",
          "type": "string",
          "maximumLength": 64,
          "required": true,
          "classification": "restricted"
        }
      ],
      "hooks": [
        {
          "phase": "after",
          "id": "person-created",
          "trigger": "created",
          "projection": [
            "person-code"
          ]
        }
      ]
    },
    "household": {
      "primaryDataset": "test-dataset",
      "route": "households",
      "mutationMode": "mutable",
      "fields": [
        {
          "id": "household-code",
          "type": "string",
          "maximumLength": 64,
          "required": true,
          "classification": "restricted"
        },
        {
          "id": "jurisdiction",
          "apiName": "jurisdiction",
          "type": "string",
          "maximumLength": 64,
          "required": true,
          "classification": "restricted"
        },
        {
          "id": "contact-person",
          "apiName": "contactPerson",
          "type": "reference",
          "target": "person",
          "classification": "restricted"
        },
        {
          "id": "status-note",
          "apiName": "statusNote",
          "type": "string",
          "maximumLength": 160,
          "classification": "restricted"
        }
      ],
      "hooks": [
        {
          "phase": "after",
          "id": "household-patched",
          "trigger": "patched",
          "projection": [
            "contact-person"
          ]
        }
      ]
    },
    "group-membership": {
      "primaryDataset": "test-dataset",
      "route": "group-memberships",
      "mutationMode": "mutable",
      "fields": [
        {
          "id": "person",
          "type": "reference",
          "target": "person",
          "required": true,
          "classification": "restricted"
        },
        {
          "id": "household",
          "type": "reference",
          "target": "household",
          "required": true,
          "classification": "restricted"
        },
        {
          "id": "jurisdiction",
          "apiName": "jurisdiction",
          "type": "string",
          "maximumLength": 64,
          "required": true,
          "classification": "restricted"
        }
      ],
      "hooks": [
        {
          "phase": "after",
          "id": "membership-created",
          "trigger": "created",
          "projection": [
            "person",
            "household"
          ]
        }
      ]
    }
  },
  "actions": {
    "register-household-contact": {
      "inputs": [
        {
          "id": "household",
          "apiName": "householdId",
          "type": "reference",
          "target": "household",
          "required": true,
          "classification": "restricted"
        },
        {
          "id": "person-code",
          "apiName": "personCode",
          "type": "string",
          "maximumLength": 64,
          "required": true,
          "classification": "restricted"
        },
        {
          "id": "legal-name",
          "apiName": "legalName",
          "type": "string",
          "maximumLength": 160,
          "required": true,
          "classification": "restricted"
        },
        {
          "id": "jurisdiction",
          "apiName": "jurisdiction",
          "type": "string",
          "maximumLength": 64,
          "required": true,
          "classification": "restricted"
        }
      ],
      "execution": {
        "mode": "immediate"
      },
      "plan": {
        "type": "fixed",
        "effects": [
          {
            "id": "person",
            "target": {
              "recordType": "person"
            },
            "operation": "create",
            "set": {
              "person-code": {
                "fromInput": "person-code"
              },
              "legal-name": {
                "fromInput": "legal-name"
              },
              "jurisdiction": {
                "fromInput": "jurisdiction"
              }
            }
          },
          {
            "id": "membership",
            "target": {
              "recordType": "group-membership"
            },
            "operation": "create",
            "set": {
              "person": {
                "fromEffect": "person"
              },
              "household": {
                "fromInput": "household"
              },
              "jurisdiction": {
                "fromInput": "jurisdiction"
              }
            }
          },
          {
            "id": "household",
            "target": {
              "fromInput": "household"
            },
            "operation": "patch",
            "set": {
              "contact-person": {
                "fromEffect": "person"
              }
            }
          }
        ]
      }
    },
    "rename-household-local": {
      "inputs": [
        {
          "id": "household",
          "apiName": "householdId",
          "type": "reference",
          "target": "household",
          "required": true,
          "classification": "restricted"
        },
        {
          "id": "household-code",
          "apiName": "householdCode",
          "type": "string",
          "maximumLength": 64,
          "required": true,
          "classification": "restricted"
        },
        {
          "id": "status-note",
          "apiName": "statusNote",
          "type": "string",
          "maximumLength": 160,
          "required": true,
          "classification": "restricted"
        }
      ],
      "execution": {
        "mode": "immediate"
      },
      "plan": {
        "type": "fixed",
        "effects": [
          {
            "id": "household-code-update",
            "target": {
              "fromInput": "household"
            },
            "operation": "patch",
            "set": {
              "household-code": {
                "fromInput": "household-code"
              }
            }
          },
          {
            "id": "household-note-update",
            "target": {
              "fromInput": "household"
            },
            "operation": "patch",
            "set": {
              "status-note": {
                "fromInput": "status-note"
              }
            }
          }
        ]
      }
    },
    "link-household-member": {
      "inputs": [
        {
          "id": "household",
          "apiName": "householdId",
          "type": "reference",
          "target": "household",
          "required": true,
          "classification": "restricted"
        },
        {
          "id": "person-code",
          "apiName": "personCode",
          "type": "string",
          "maximumLength": 64,
          "required": true,
          "classification": "restricted"
        },
        {
          "id": "legal-name",
          "apiName": "legalName",
          "type": "string",
          "maximumLength": 160,
          "required": true,
          "classification": "restricted"
        },
        {
          "id": "jurisdiction",
          "apiName": "jurisdiction",
          "type": "string",
          "maximumLength": 64,
          "required": true,
          "classification": "restricted"
        }
      ],
      "execution": {
        "mode": "immediate"
      },
      "plan": {
        "type": "fixed",
        "effects": [
          {
            "id": "linked-person",
            "target": {
              "recordType": "person"
            },
            "operation": "create",
            "set": {
              "person-code": {
                "fromInput": "person-code"
              },
              "legal-name": {
                "fromInput": "legal-name"
              },
              "jurisdiction": {
                "fromInput": "jurisdiction"
              }
            }
          },
          {
            "id": "linked-membership",
            "target": {
              "recordType": "group-membership"
            },
            "operation": "create",
            "set": {
              "person": {
                "fromEffect": "linked-person"
              },
              "household": {
                "fromInput": "household"
              },
              "jurisdiction": {
                "fromInput": "jurisdiction"
              }
            }
          }
        ]
      }
    },
    "create-silent-person": {
      "inputs": [
        {
          "id": "person-code",
          "apiName": "personCode",
          "type": "string",
          "maximumLength": 64,
          "required": true,
          "classification": "restricted"
        },
        {
          "id": "legal-name",
          "apiName": "legalName",
          "type": "string",
          "maximumLength": 160,
          "required": true,
          "classification": "restricted"
        },
        {
          "id": "jurisdiction",
          "apiName": "jurisdiction",
          "type": "string",
          "maximumLength": 64,
          "required": true,
          "classification": "restricted"
        }
      ],
      "execution": {
        "mode": "immediate"
      },
      "plan": {
        "type": "fixed",
        "effects": [
          {
            "id": "silent-person",
            "target": {
              "recordType": "person"
            },
            "operation": "create",
            "set": {
              "person-code": {
                "fromInput": "person-code"
              },
              "legal-name": {
                "fromInput": "legal-name"
              },
              "jurisdiction": {
                "fromInput": "jurisdiction"
              }
            }
          }
        ]
      }
    },
    "create-local-person": {
      "inputs": [
        {
          "id": "person-code",
          "apiName": "personCode",
          "type": "string",
          "maximumLength": 64,
          "required": true,
          "classification": "restricted"
        },
        {
          "id": "legal-name",
          "apiName": "legalName",
          "type": "string",
          "maximumLength": 160,
          "required": true,
          "classification": "restricted"
        },
        {
          "id": "jurisdiction",
          "apiName": "jurisdiction",
          "type": "string",
          "maximumLength": 64,
          "required": true,
          "classification": "restricted"
        }
      ],
      "execution": {
        "mode": "immediate"
      },
      "plan": {
        "type": "fixed",
        "effects": [
          {
            "id": "person-only",
            "target": {
              "recordType": "person"
            },
            "operation": "create",
            "set": {
              "person-code": {
                "fromInput": "person-code"
              },
              "legal-name": {
                "fromInput": "legal-name"
              },
              "jurisdiction": {
                "fromInput": "jurisdiction"
              }
            }
          }
        ]
      }
    }
  },
  "accessProfiles": {
    "contact-registrar": {
      "default": true,
      "principalClaim": "registry_principal",
      "requiredScopes": [
        "registry:contact:register"
      ],
      "requiredPurposes": [
        "contact-registration"
      ],
      "permissions": {
        "actions": [
          {
            "action": "register-household-contact",
            "operations": [
              "invoke"
            ],
            "targets": [
              {
                "recordType": "household",
                "rowBoundaries": [
                  {
                    "field": "jurisdiction",
                    "claim": "jurisdiction",
                    "operator": "equals"
                  }
                ]
              },
              {
                "recordType": "person",
                "rowBoundaries": [
                  {
                    "field": "jurisdiction",
                    "claim": "jurisdiction",
                    "operator": "equals"
                  }
                ]
              },
              {
                "recordType": "group-membership",
                "rowBoundaries": [
                  {
                    "field": "jurisdiction",
                    "claim": "jurisdiction",
                    "operator": "equals"
                  }
                ]
              }
            ],
            "results": [
              "person",
              "membership",
              "household"
            ]
          },
          {
            "action": "rename-household-local",
            "operations": [
              "invoke"
            ],
            "targets": [
              {
                "recordType": "household",
                "rowBoundaries": [
                  {
                    "field": "jurisdiction",
                    "claim": "jurisdiction",
                    "operator": "equals"
                  }
                ]
              }
            ],
            "results": [
              "household-code-update",
              "household-note-update"
            ]
          },
          {
            "action": "link-household-member",
            "operations": [
              "invoke"
            ],
            "targets": [
              {
                "recordType": "household",
                "rowBoundaries": [
                  {
                    "field": "jurisdiction",
                    "claim": "jurisdiction",
                    "operator": "equals"
                  }
                ]
              },
              {
                "recordType": "person",
                "rowBoundaries": [
                  {
                    "field": "jurisdiction",
                    "claim": "jurisdiction",
                    "operator": "equals"
                  }
                ]
              },
              {
                "recordType": "group-membership",
                "rowBoundaries": [
                  {
                    "field": "jurisdiction",
                    "claim": "jurisdiction",
                    "operator": "equals"
                  }
                ]
              }
            ],
            "results": [
              "linked-person",
              "linked-membership"
            ]
          },
          {
            "action": "create-silent-person",
            "operations": [
              "invoke"
            ],
            "targets": [
              {
                "recordType": "person",
                "rowBoundaries": [
                  {
                    "field": "jurisdiction",
                    "claim": "jurisdiction",
                    "operator": "equals"
                  }
                ]
              }
            ],
            "results": []
          },
          {
            "action": "create-local-person",
            "operations": [
              "invoke"
            ],
            "targets": [
              {
                "recordType": "person",
                "rowBoundaries": [
                  {
                    "field": "jurisdiction",
                    "claim": "jurisdiction",
                    "operator": "equals"
                  }
                ]
              }
            ],
            "results": [
              "person-only"
            ]
          }
        ]
      }
    },
    "contact-shadow": {
      "principalClaim": "registry_principal",
      "requiredScopes": [
        "registry:contact:shadow"
      ],
      "requiredPurposes": [
        "contact-registration"
      ],
      "permissions": {
        "actions": [
          {
            "action": "register-household-contact",
            "operations": [
              "invoke"
            ],
            "targets": [
              {
                "recordType": "household",
                "rowBoundaries": [
                  {
                    "field": "jurisdiction",
                    "claim": "jurisdiction",
                    "operator": "equals"
                  }
                ]
              },
              {
                "recordType": "person",
                "rowBoundaries": [
                  {
                    "field": "jurisdiction",
                    "claim": "jurisdiction",
                    "operator": "equals"
                  }
                ]
              },
              {
                "recordType": "group-membership",
                "rowBoundaries": [
                  {
                    "field": "jurisdiction",
                    "claim": "jurisdiction",
                    "operator": "equals"
                  }
                ]
              }
            ],
            "results": [
              "household"
            ]
          }
        ]
      }
    },
    "household-seed-writer": {
      "principalClaim": "registry_principal",
      "requiredScopes": ["records:write"],
      "permissions": {
        "records": [
          {
            "recordType": "household",
            "operations": [
              "create"
            ],
            "readableFields": [
              "household-code",
              "jurisdiction"
            ],
            "writableFields": [
              "household-code",
              "jurisdiction"
            ],
            "rowBoundaries": [
              {
                "field": "jurisdiction",
                "claim": "jurisdiction",
                "operator": "equals"
              }
            ]
          }
        ]
      }
    }
  },
  "datasets": {"test-dataset": {}}
}"#;

fn compiled_registry() -> registry_breg::CompiledRegistry {
    let project = parse_project_json(ACTION_PROJECT).expect("action project parses");
    compile_project(&project, &[], CompileProfile::Authoring).expect("action project compiles")
}

/// The action project plus a profile that reads revision history of the
/// records the actions write, and nothing else.
fn history_registry() -> registry_breg::CompiledRegistry {
    let mut source: Value = serde_json::from_slice(ACTION_PROJECT).expect("action project is JSON");
    let boundary = json!([{"field":"jurisdiction","claim":"jurisdiction","operator":"equals"}]);
    source["accessProfiles"]
        .as_object_mut()
        .expect("action project declares access profiles")
        .insert(
            "record-history".to_owned(),
            json!({
                "principalClaim":"registry_principal",
                "requiredScopes":["registry:history:read"],
                "requiredPurposes":["contact-registration"],
                "permissions":{"records":[{
                    "recordType":"person",
                    "operations":["revisions","snapshot"],"revisionAccess":true,
                    "readableFields":["person-code"],
                    "rowBoundaries":boundary.clone()
                },{
                    "recordType":"household",
                    "operations":["revisions","snapshot"],"revisionAccess":true,
                    "readableFields":["household-code","status-note"],
                    "rowBoundaries":boundary
                }]}
            }),
        );
    let project =
        parse_project_json(&serde_json::to_vec(&source).expect("history project serializes"))
            .expect("history project parses");
    compile_project(&project, &[], CompileProfile::Authoring).expect("history project compiles")
}

/// The action project plus `close-household`, a `current-revision` Action
/// whose guard (`status-note` unset) is the write it makes false, and
/// `recode-household`, a condition-required Action that changes another
/// field of the same record.
fn current_revision_registry() -> registry_breg::CompiledRegistry {
    let mut source: Value = serde_json::from_slice(ACTION_PROJECT).expect("action project is JSON");
    let household_input = json!({
        "id": "household", "apiName": "householdId", "type": "reference",
        "target": "household", "required": true, "classification": "restricted"
    });
    source["actions"]["close-household"] = json!({
        "inputs": [household_input.clone()],
        "execution": {"mode": "immediate", "concurrency": "current-revision"},
        "commitGuards": {"targets": [
            {"input": "household", "when": {"field": "status-note", "isNull": true}, "reason": "already-closed"}
        ]},
        "plan": {"type": "fixed", "effects": [
            {"id": "close", "target": {"fromInput": "household"}, "operation": "patch",
             "set": {"status-note": {"value": "closed"}}}
        ]}
    });
    source["actions"]["recode-household"] = json!({
        "inputs": [household_input, {
            "id": "household-code", "apiName": "householdCode", "type": "string",
            "maximumLength": 64, "required": true, "classification": "restricted"
        }],
        "execution": {"mode": "immediate"},
        "plan": {"type": "fixed", "effects": [
            {"id": "recode", "target": {"fromInput": "household"}, "operation": "patch",
             "set": {"household-code": {"fromInput": "household-code"}}}
        ]}
    });
    let boundary = json!([{"field":"jurisdiction","claim":"jurisdiction","operator":"equals"}]);
    let permissions = source["accessProfiles"]["contact-registrar"]["permissions"]["actions"]
        .as_array_mut()
        .expect("the registrar grants Actions");
    for (action, result) in [("close-household", "close"), ("recode-household", "recode")] {
        permissions.push(json!({
            "action": action, "operations": ["invoke"],
            "targets": [{"recordType": "household", "rowBoundaries": boundary.clone()}],
            "results": [result]
        }));
    }
    let project = parse_project_json(&serde_json::to_vec(&source).expect("project serializes"))
        .expect("current-revision project parses");
    compile_project(&project, &[], CompileProfile::Authoring)
        .expect("current-revision project compiles")
}

async fn invoke_close(
    app: &axum::Router,
    household: &str,
    key: &str,
    extra: Value,
) -> ResponseParts {
    let mut body = json!({"input": {"householdId": household}});
    if let Value::Object(extra) = extra {
        body.as_object_mut()
            .expect("body is an object")
            .extend(extra);
    }
    response_parts(
        send(
            app,
            Method::POST,
            "/v1/actions/close-household",
            Some(action_claims()),
            &[
                ("content-type", "application/json"),
                ("idempotency-key", key),
            ],
            serde_json::to_vec(&body).expect("body serializes"),
        )
        .await,
    )
    .await
}

fn without_trace(mut body: Value) -> Value {
    body.as_object_mut().map(|map| map.remove("traceId"));
    body
}

fn assert_fixed_problem_members(body: &Value) {
    assert_eq!(
        body.as_object()
            .expect("problem is an object")
            .keys()
            .map(String::as_str)
            .collect::<BTreeSet<_>>(),
        ["type", "title", "status", "detail", "code", "traceId"]
            .into_iter()
            .collect::<BTreeSet<_>>(),
        "{body}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_current_revision_action_commits_over_plain_http_without_a_condition() {
    let (database, registry, identity) = install_action_registry(current_revision_registry()).await;
    seed_household(
        &database,
        &registry,
        &identity,
        HOUSEHOLD_ID,
        "H-001",
        "zone-a",
    )
    .await;
    let app = action_router(&database, registry.clone(), identity);

    // The contract names no condition route, so a caller has none to ask for.
    let route = response_parts(
        send(
            &app,
            Method::POST,
            "/v1/actions/close-household/target-conditions",
            Some(action_claims()),
            &[("content-type", "application/json")],
            serde_json::to_vec(&json!({"input": {"householdId": HOUSEHOLD_ID}})).unwrap(),
        )
        .await,
    )
    .await;
    assert_eq!(route.status, StatusCode::NOT_FOUND, "{}", route.body);

    let closed = invoke_close(&app, HOUSEHOLD_ID, "close-1", json!({})).await;
    assert_eq!(closed.status, StatusCode::OK, "{}", closed.body);
    assert_eq!(
        closed.body["results"]["close"]["revision"], 2,
        "{}",
        closed.body
    );
    let (code, note, revision) =
        household_code_note_revision(&database, &registry, HOUSEHOLD_ID).await;
    assert_eq!(
        (code.as_str(), note.as_deref(), revision),
        ("H-001", Some("closed"), 2)
    );

    // A second run finds the guard false on the current row.
    let again = invoke_close(&app, HOUSEHOLD_ID, "close-2", json!({})).await;
    assert_eq!(
        again.status,
        StatusCode::PRECONDITION_FAILED,
        "{}",
        again.body
    );
    // The caller holds no read grant on the guarded field, so the refusal
    // is the generic one and names no guard.
    assert_eq!(again.body["code"], "precondition.failed", "{}", again.body);
    assert!(again.body.get("guardReason").is_none(), "{}", again.body);
    database.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_concurrent_current_revision_invocations_commit_exactly_once() {
    let (database, registry, identity) = install_action_registry(current_revision_registry()).await;
    seed_household(
        &database,
        &registry,
        &identity,
        HOUSEHOLD_ID,
        "H-001",
        "zone-a",
    )
    .await;
    let app = action_router(&database, registry.clone(), identity);

    let (first, second) = tokio::join!(
        invoke_close(&app, HOUSEHOLD_ID, "race-a", json!({})),
        invoke_close(&app, HOUSEHOLD_ID, "race-b", json!({})),
    );
    let mut statuses = [first.status, second.status];
    statuses.sort();
    assert_eq!(
        statuses,
        [StatusCode::OK, StatusCode::PRECONDITION_FAILED],
        "{} / {}",
        first.body,
        second.body
    );
    let loser = if first.status == StatusCode::OK {
        &second
    } else {
        &first
    };
    assert_eq!(loser.body["code"], "precondition.failed", "{}", loser.body);
    let (_, note, revision) =
        household_code_note_revision(&database, &registry, HOUSEHOLD_ID).await;
    assert_eq!((note.as_deref(), revision), (Some("closed"), 2));
    database.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn condition_required_still_demands_a_condition_and_current_revision_refuses_one() {
    let (database, registry, identity) = install_action_registry(current_revision_registry()).await;
    seed_household(
        &database,
        &registry,
        &identity,
        HOUSEHOLD_ID,
        "H-001",
        "zone-a",
    )
    .await;
    let app = action_router(&database, registry.clone(), identity);

    let recode = |preconditions: Option<Value>, key: &'static str| {
        let app = app.clone();
        async move {
            let mut body =
                json!({"input": {"householdId": HOUSEHOLD_ID, "householdCode": "H-NEW"}});
            if let Some(preconditions) = preconditions {
                body["preconditions"] = preconditions;
            }
            response_parts(
                send(
                    &app,
                    Method::POST,
                    "/v1/actions/recode-household",
                    Some(action_claims()),
                    &[
                        ("content-type", "application/json"),
                        ("idempotency-key", key),
                    ],
                    serde_json::to_vec(&body).unwrap(),
                )
                .await,
            )
            .await
        }
    };
    let missing = recode(None, "recode-missing").await;
    assert_eq!(missing.status, StatusCode::BAD_REQUEST, "{}", missing.body);
    let (code, _, revision) =
        household_code_note_revision(&database, &registry, HOUSEHOLD_ID).await;
    assert_eq!((code.as_str(), revision), ("H-001", 1));

    // A condition sent to an Action that asks for none is refused, and the
    // row is untouched.
    let stale = json!({"householdId": {"ifMatch": "W/\"anything\""}});
    let unwanted = invoke_close(
        &app,
        HOUSEHOLD_ID,
        "close-conditioned",
        json!({"preconditions": stale}),
    )
    .await;
    assert_eq!(
        unwanted.status,
        StatusCode::BAD_REQUEST,
        "{}",
        unwanted.body
    );
    let (_, note, revision) =
        household_code_note_revision(&database, &registry, HOUSEHOLD_ID).await;
    assert_eq!((note, revision), (None, 1));

    // The conditioned Action changes the code, then the current-revision
    // Action patches the locked current row: the code keeps its new value.
    let condition = response_parts(
        send(
            &app,
            Method::POST,
            "/v1/actions/recode-household/target-conditions",
            Some(action_claims()),
            &[("content-type", "application/json")],
            serde_json::to_vec(&json!({"input": {"householdId": HOUSEHOLD_ID}})).unwrap(),
        )
        .await,
    )
    .await;
    assert_eq!(condition.status, StatusCode::OK, "{}", condition.body);
    let recoded = recode(Some(condition.body["preconditions"].clone()), "recode-ok").await;
    assert_eq!(recoded.status, StatusCode::OK, "{}", recoded.body);
    let closed = invoke_close(&app, HOUSEHOLD_ID, "close-after-recode", json!({})).await;
    assert_eq!(closed.status, StatusCode::OK, "{}", closed.body);
    let (code, note, revision) =
        household_code_note_revision(&database, &registry, HOUSEHOLD_ID).await;
    assert_eq!(
        (code.as_str(), note.as_deref(), revision),
        ("H-NEW", Some("closed"), 3)
    );
    database.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_current_revision_action_does_not_tell_a_hidden_record_from_a_missing_one() {
    let (database, registry, identity) = install_action_registry(current_revision_registry()).await;
    seed_household(
        &database,
        &registry,
        &identity,
        HOUSEHOLD_ID,
        "H-001",
        "zone-a",
    )
    .await;
    seed_household(
        &database,
        &registry,
        &identity,
        OTHER_HOUSEHOLD_ID,
        "H-002",
        "zone-b",
    )
    .await;
    let app = action_router(&database, registry.clone(), identity);

    let missing = invoke_close(
        &app,
        "00000000-0000-4000-8000-0000000009ff",
        "missing",
        json!({}),
    )
    .await;
    let outside = invoke_close(&app, OTHER_HOUSEHOLD_ID, "outside", json!({})).await;
    assert_eq!(
        missing.status,
        StatusCode::PRECONDITION_FAILED,
        "{}",
        missing.body
    );
    assert_eq!(missing.body["code"], "precondition.failed");
    assert_eq!(missing.body["detail"], "The mutation precondition failed.");
    assert_fixed_problem_members(&missing.body);
    assert_eq!(outside.status, missing.status);
    assert_eq!(
        without_trace(outside.body.clone()),
        without_trace(missing.body.clone()),
        "a record outside the caller's boundary answers as a missing record does"
    );
    let (_, note, revision) =
        household_code_note_revision(&database, &registry, OTHER_HOUSEHOLD_ID).await;
    assert_eq!(
        (note, revision),
        (None, 1),
        "the hidden record is untouched"
    );
    database.cleanup().await;
}

/// The action project plus two Actions that create a person beside a guarded
/// household target: `file-person-open` guards on `status-note` being unset,
/// which holds for a seeded household, and `file-person-uncoded` guards on
/// `household-code` being `H-UNCODED`, which fails for one. `contact-registrar`
/// reads no household field, so either guard is unreadable to it;
/// `contact-reader` invokes the same Actions and reads both guarded fields.
fn guarded_create_registry() -> registry_breg::CompiledRegistry {
    let mut source: Value = serde_json::from_slice(ACTION_PROJECT).expect("action project is JSON");
    let inputs = json!([
        {"id": "household", "apiName": "householdId", "type": "reference",
         "target": "household", "required": true, "classification": "restricted"},
        {"id": "person-code", "apiName": "personCode", "type": "string",
         "maximumLength": 64, "required": true, "classification": "restricted"},
        {"id": "legal-name", "apiName": "legalName", "type": "string",
         "maximumLength": 160, "required": true, "classification": "restricted"},
        {"id": "jurisdiction", "apiName": "jurisdiction", "type": "string",
         "maximumLength": 64, "required": true, "classification": "restricted"}
    ]);
    let plan = json!({"type": "fixed", "effects": [
        {"id": "person", "target": {"recordType": "person"}, "operation": "create",
         "set": {"person-code": {"fromInput": "person-code"},
                 "legal-name": {"fromInput": "legal-name"},
                 "jurisdiction": {"fromInput": "jurisdiction"}}}
    ]});
    for (action, guard) in [
        (
            "file-person-open",
            json!({"input": "household", "when": {"field": "status-note", "isNull": true},
                   "reason": "household-closed"}),
        ),
        (
            "file-person-uncoded",
            json!({"input": "household", "when": {"field": "household-code", "equals": "H-UNCODED"},
                   "reason": "household-coded"}),
        ),
    ] {
        source["actions"][action] = json!({
            "inputs": inputs.clone(),
            "execution": {"mode": "immediate"},
            "commitGuards": {"targets": [guard]},
            "plan": plan.clone()
        });
    }
    let boundary = json!([{"field":"jurisdiction","claim":"jurisdiction","operator":"equals"}]);
    let grants = ["file-person-open", "file-person-uncoded"].map(|action| {
        json!({
            "action": action, "operations": ["invoke"],
            "targets": [
                {"recordType": "household", "rowBoundaries": boundary.clone()},
                {"recordType": "person", "rowBoundaries": boundary.clone()}
            ],
            "results": ["person"]
        })
    });
    source["accessProfiles"]["contact-registrar"]["permissions"]["actions"]
        .as_array_mut()
        .expect("the registrar grants Actions")
        .extend(grants.clone());
    source["accessProfiles"]["contact-reader"] = json!({
        "principalClaim": "registry_principal",
        "requiredScopes": ["registry:contact:read-register"],
        "requiredPurposes": ["contact-registration"],
        "permissions": {
            "records": [{
                "recordType": "household", "operations": ["get"],
                "readableFields": ["household-code", "status-note", "jurisdiction"],
                "rowBoundaries": boundary.clone()
            }],
            "actions": grants
        }
    });
    let project = parse_project_json(&serde_json::to_vec(&source).expect("project serializes"))
        .expect("guarded create project parses");
    compile_project(&project, &[], CompileProfile::Authoring)
        .expect("guarded create project compiles")
}

/// Invoke one of the guarded create Actions for `household`, with the
/// condition the caller obtained for the visible household when the Action
/// asks for one.
#[allow(clippy::too_many_arguments)]
async fn invoke_guarded_create(
    app: &axum::Router,
    claims: VerifiedRequestClaims,
    action: &str,
    key: &str,
    household: &str,
    jurisdiction: &str,
    condition: &Value,
) -> ResponseParts {
    let mut body = json!({"input": {
        "householdId": household,
        "personCode": format!("P-{key}"),
        "legalName": "Guarded Person",
        "jurisdiction": jurisdiction
    }});
    if let Some(preconditions) = condition.get("preconditions") {
        body["preconditions"] = preconditions.clone();
    }
    response_parts(
        send(
            app,
            Method::POST,
            &format!("/v1/actions/{action}"),
            Some(claims),
            &[
                ("content-type", "application/json"),
                ("idempotency-key", key),
            ],
            serde_json::to_vec(&body).expect("invoke body serializes"),
        )
        .await,
    )
    .await
}

/// A create whose new row is outside the caller's target row boundary is
/// refused with `403 write.outside-boundary` from the request alone, before
/// any target is read or any guard evaluated. The answer is the same whether
/// the guard passes, fails on a field the caller reads, or fails on a field
/// it cannot read, and whether the named target is visible, hidden or
/// missing, so the refusal discloses nothing about records outside the
/// boundary. The same create inside the boundary is unchanged: it applies, or
/// answers the guard refusal it answered before.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_action_create_outside_the_boundary_is_refused_before_targets_and_guards() {
    let (database, registry, identity) = install_action_registry(guarded_create_registry()).await;
    for (id, code, jurisdiction) in [
        (HOUSEHOLD_ID, "H-001", "zone-a"),
        (OTHER_HOUSEHOLD_ID, "H-002", "zone-b"),
    ] {
        seed_household(&database, &registry, &identity, id, code, jurisdiction).await;
    }
    let app = action_router(&database, registry.clone(), identity);
    let registrar = action_claims();
    let reader = action_claims_for("registry:contact:read-register", "zone-a");
    let mut conditions = BTreeMap::new();
    for (profile, claims) in [("registrar", &registrar), ("reader", &reader)] {
        for action in ["file-person-open", "file-person-uncoded"] {
            let compiled = registry
                .actions()
                .actions
                .iter()
                .find(|compiled| compiled.id == action)
                .expect("guarded Action compiles");
            // A guard-only target asks for no condition and serves no
            // target-conditions route.
            if registry_breg::plan::condition_inputs(compiled).is_empty() {
                conditions.insert((profile, action), json!({}));
                continue;
            }
            let condition = response_parts(
                send(
                    &app,
                    Method::POST,
                    &format!("/v1/actions/{action}/target-conditions"),
                    Some(claims.clone()),
                    &[("content-type", "application/json")],
                    serde_json::to_vec(&json!({"input": {"householdId": HOUSEHOLD_ID}}))
                        .expect("condition body serializes"),
                )
                .await,
            )
            .await;
            assert_eq!(condition.status, StatusCode::OK, "{profile} {action}");
            conditions.insert((profile, action), condition.body);
        }
    }
    let before = action_counts(&database, &registry).await;
    let people_before = entity_count(&database, &registry, "person").await;
    let missing_household = Uuid::new_v4().to_string();

    let mut refusals = Vec::new();
    for (profile, claims, action, household, key) in [
        (
            "registrar",
            &registrar,
            "file-person-open",
            HOUSEHOLD_ID,
            "out-open",
        ),
        (
            "registrar",
            &registrar,
            "file-person-uncoded",
            HOUSEHOLD_ID,
            "out-hidden-guard",
        ),
        (
            "reader",
            &reader,
            "file-person-uncoded",
            HOUSEHOLD_ID,
            "out-read-guard",
        ),
        (
            "registrar",
            &registrar,
            "file-person-open",
            OTHER_HOUSEHOLD_ID,
            "out-hidden-target",
        ),
        (
            "registrar",
            &registrar,
            "file-person-open",
            missing_household.as_str(),
            "out-missing",
        ),
    ] {
        let refused = invoke_guarded_create(
            &app,
            claims.clone(),
            action,
            key,
            household,
            "zone-b",
            &conditions[&(profile, action)],
        )
        .await;
        assert_eq!(
            refused.status,
            StatusCode::FORBIDDEN,
            "{key}: {}",
            refused.body
        );
        assert_eq!(refused.body["code"], "write.outside-boundary", "{key}");
        for concealed in ["zone-b", "P-out", "Guarded Person"] {
            assert!(
                !refused.body.to_string().contains(concealed),
                "{key} disclosed {concealed}: {}",
                refused.body
            );
        }
        refusals.push((key, without_trace(refused.body)));
    }
    for (key, body) in &refusals {
        assert_eq!(body, &refusals[0].1, "{key} answers differently");
    }
    assert_eq!(
        entity_count(&database, &registry, "person").await,
        people_before
    );
    assert_eq!(
        action_counts(&database, &registry).await.without_audit(),
        before.without_audit()
    );

    // Inside the boundary nothing changes: a guard the caller cannot read
    // fails with the generic 412, one it reads names the guard, and a passing
    // guard applies the create.
    let unreadable_guard = invoke_guarded_create(
        &app,
        registrar.clone(),
        "file-person-uncoded",
        "in-hidden-guard",
        HOUSEHOLD_ID,
        "zone-a",
        &conditions[&("registrar", "file-person-uncoded")],
    )
    .await;
    assert_eq!(unreadable_guard.status, StatusCode::PRECONDITION_FAILED);
    assert_eq!(unreadable_guard.body["code"], "precondition.failed");
    let readable_guard = invoke_guarded_create(
        &app,
        reader.clone(),
        "file-person-uncoded",
        "in-read-guard",
        HOUSEHOLD_ID,
        "zone-a",
        &conditions[&("reader", "file-person-uncoded")],
    )
    .await;
    assert_eq!(readable_guard.status, StatusCode::PRECONDITION_FAILED);
    assert_eq!(readable_guard.body["code"], "action.guard-failed");
    let applied = invoke_guarded_create(
        &app,
        registrar,
        "file-person-open",
        "in-open",
        HOUSEHOLD_ID,
        "zone-a",
        &conditions[&("registrar", "file-person-open")],
    )
    .await;
    assert_eq!(applied.status, StatusCode::OK, "{}", applied.body);
    assert_eq!(
        entity_count(&database, &registry, "person").await,
        people_before + 1
    );
    database.cleanup().await;
}
