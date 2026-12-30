#![allow(
    clippy::disallowed_methods,
    reason = "tests read back the YAML the code under test wrote, or a published contract or fixture, to assert on it; they read no operator configuration"
)]
// SPDX-License-Identifier: Apache-2.0
#![cfg(all(feature = "postgres-test", feature = "tooling", unix))]

#[path = "support/postgres_harness.rs"]
#[allow(dead_code)]
mod postgres_harness;

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

const DEVELOPMENT_POSTURE: registry_platform_config::DeclaredPosture =
    registry_platform_config::DeclaredPosture {
        posture: registry_platform_config::Posture::Development,
        source: registry_platform_config::PostureSource::Flag,
    };

use axum::Router;
use postgres_harness::TestDatabase;
use registry_breg::compiler::{
    compile_project, compile_project_with_assets, module_digest, CompileProfile,
};
use registry_breg::contract::{parse_module_yaml, parse_project_yaml, ModuleAssetSource};
use registry_breg::fixtures::{
    execute_schema_test, validate_fixture_journeys, validate_schema_test_receipt_for_package,
    FixtureError, FixtureModuleSource, FixtureSourceFile, PostgresFixtureTestRunner,
    SchemaTestCredentialBinding, SchemaTestCredentialBindings, SchemaTestRuntimeSetupError,
    SchemaTestSources,
};
use registry_breg::package::{
    load_package, prepare_package, PackageBuildRequest, PackageLoadContext,
    PackageMigrationPlanInput, PackageModuleSource, PackageSourceFile, PreparedPackage,
    VerifiedPackage, FIXTURE_JOURNEYS_PATH,
};
use registry_breg::postgres::{
    initialize_compiled_registry_state_with_posture_for_test, install_compiled_schema,
    managed_schema_fingerprint, provision_postgis_prerequisites, spatial_bbox_role,
    ExpectedManagedCatalog, RegistryStateTestIdentity,
};
use registry_breg::runtime_config::load_runtime_config;
use registry_breg::startup::{
    prepare_schema_test_database_with_connection_configs_for_test,
    prepare_with_connection_config_for_test, PreparedServer,
};
use registry_platform_crypto::PrivateJwk;
use registry_platform_testing::{fixtures as testing_fixtures, jwks_from_private_jwk, MockIdp};
use serde_json::json;
use tempfile::TempDir;
use zeroize::Zeroizing;

const PROJECT_TEMPLATE: &[u8] = include_bytes!("fixtures/fixture-tooling/project.yaml");
const MODULE_SOURCE: &[u8] = include_bytes!("fixtures/fixture-tooling/module.yaml");
const JOURNEY_SOURCE: &[u8] = include_bytes!("fixtures/fixture-tooling/journeys.yaml");
const TERMINAL_FAILURE_SOURCE: &[u8] =
    include_bytes!("fixtures/fixture-tooling/terminal-failure.yaml");
const SPATIAL_PROJECT_SOURCE: &[u8] =
    include_bytes!("../../../products/breg/acceptance/spatial-service-sites/registry.yaml");
const SPATIAL_MODULE_SOURCE: &[u8] = include_bytes!(
    "../../../products/breg/acceptance/spatial-service-sites/modules/spatial-service-sites-core/module.yaml"
);
const SPATIAL_MAP_LABELS_SQL: &[u8] = include_bytes!(
    "../../../products/breg/acceptance/spatial-service-sites/modules/spatial-service-sites-core/sql/map-labels.sql"
);
const SPATIAL_JOURNEY_SOURCE: &[u8] =
    include_bytes!("../../../products/breg/acceptance/spatial-service-sites/tests/journeys.yaml");
const COMPILER_SOURCE_REVISION: &str = "fixture-project-source";
const DATABASE_ID: &str = "fixture-database";
const INSTANCE_ID: &str = "fixture-instance";
const AUDIENCE: &str = "urn:breg:fixture-journeys";
const QUICKSTART_DATABASE_ID: &str = "generic-registry-local-db";
const QUICKSTART_INSTANCE_ID: &str = "generic_registry_local";

const IMPORT_JOURNEY_SOURCE: &[u8] = br#"apiVersion: id.registrystack.org/formats/breg/journeys/v1
kind: BRegJourneys
journeys:
  - id: import-reference-data
    steps:
      - id: import-widget
        recordType: widget
        accessProfile: operator
        claims:
          principal: fixture-operator
          scopes: [fixture:write]
          purpose: case-management
          directClaims: {jurisdiction: zone-a}
        request:
          type: import
          items:
            - {jurisdiction: zone-a, label: imported, note: reference, quantity: 1}
        expect: {outcome: success, status: 200}
      - id: list-imported-widget
        recordType: widget
        accessProfile: operator
        claims:
          principal: fixture-operator
          scopes: [fixture:write]
          purpose: case-management
          directClaims: {jurisdiction: zone-a}
        request: {type: list}
        expect: {outcome: success, status: 200, count: 1}
  - id: refuse-import-outside-boundary
    steps:
      - id: import-other-jurisdiction
        recordType: widget
        accessProfile: operator
        claims:
          principal: fixture-operator
          scopes: [fixture:write]
          purpose: case-management
          directClaims: {jurisdiction: zone-a}
        request:
          type: import
          items:
            - {jurisdiction: zone-b, label: refused, note: reference, quantity: 1}
        expect: {outcome: refusal, status: 412, problemCode: precondition.failed}
"#;

const COMPARE_CONSTRAINT_JOURNEY_SOURCE: &[u8] = br#"apiVersion: id.registrystack.org/formats/breg/journeys/v1
kind: BRegJourneys
journeys:
  - id: compare-constraint-refusals
    steps:
      - id: create-out-of-order
        recordType: widget
        accessProfile: operator
        claims:
          principal: fixture-operator
          scopes: [fixture:write]
          purpose: case-management
          directClaims: {jurisdiction: zone-a}
        request:
          type: create
          data: {jurisdiction: zone-a, label: first, quantity: 1, validFrom: 2, validTo: 1}
        expect: {outcome: refusal, status: 422, problemCode: field.rule-failed}
      - id: batch-create-out-of-order
        recordType: widget
        accessProfile: operator
        claims:
          principal: fixture-operator
          scopes: [fixture:write]
          purpose: case-management
          directClaims: {jurisdiction: zone-a}
        request:
          type: batch
          items:
            - {type: create, data: {jurisdiction: zone-a, label: second, quantity: 1, validFrom: 2, validTo: 1}}
        expect: {outcome: refusal, status: 422, problemCode: field.rule-failed}
      - id: create-out-of-order-without-reading-valid-to
        recordType: widget
        accessProfile: write-only-end
        claims:
          principal: fixture-operator
          scopes: [fixture:write]
          purpose: case-management
          directClaims: {jurisdiction: zone-a}
        request:
          type: create
          data: {jurisdiction: zone-a, label: third, quantity: 1, validFrom: 2, validTo: 1}
        expect: {outcome: refusal, status: 422, problemCode: field.rule-failed}
"#;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fixture_import_uses_real_ingestion_and_leaves_no_open_authority() {
    let (compiled, project_source, module_source) = compiled_import_fixture();
    let schema_fingerprint = measure_compiled_schema_fingerprint(&compiled).await;
    let package = package_fixture_with_modules(
        &project_source,
        &schema_fingerprint,
        IMPORT_JOURNEY_SOURCE,
        vec![PackageModuleSource {
            id: "fixture-core".to_owned(),
            path: "sources/modules/fixture-core.yaml".to_owned(),
            bytes: module_source,
            assets: Vec::new(),
        }],
    );
    let suite = validate_fixture_journeys(IMPORT_JOURNEY_SOURCE, &compiled)
        .expect("import journey preflights");
    let database = TestDatabase::create(8).await;
    let idp = MockIdp::start().await;
    let config_path = package.write_runtime_config(&database, &idp);
    let config =
        load_runtime_config(&config_path, DEVELOPMENT_POSTURE).expect("runtime config loads");
    database.provision_policy_roles(&compiled).await;
    let prepared_database = prepare_schema_test_database_with_connection_configs_for_test(
        &config,
        &package.prepared,
        &database.migration_config,
        &database.runtime_config,
    )
    .await
    .expect("database prepares");
    let credentials = credential_bindings_for_tokens(
        &suite,
        [
            (
                "import-reference-data",
                "import-widget",
                operator_token(&idp, true),
            ),
            (
                "import-reference-data",
                "list-imported-widget",
                operator_token(&idp, true),
            ),
            (
                "refuse-import-outside-boundary",
                "import-other-jurisdiction",
                operator_token(&idp, true),
            ),
        ],
    );

    let receipt = execute_schema_test(
        prepared_database,
        &config,
        &package.prepared,
        &suite,
        credentials,
    )
    .await
    .expect("real import journey completes");
    assert_eq!(
        receipt.successful_journey_ids(),
        ["import-reference-data", "refuse-import-outside-boundary"]
    );
    let rows = database
        .admin
        .query(
            "SELECT status, committed_items FROM registry_internal.registry_import_authorities",
            &[],
        )
        .await
        .expect("authority state reads");
    assert_eq!(rows.len(), 2);
    assert!(rows.iter().all(|row| row.get::<_, String>(0) != "open"));
    assert_eq!(rows.iter().map(|row| row.get::<_, i64>(1)).sum::<i64>(), 1);

    idp.stop().await;
    drop(package);
    database.cleanup().await;
}

const AUTOMATIC_PROJECT_SOURCE: &[u8] =
    include_bytes!("fixtures/automatic-application/project.yaml");
const AUTOMATIC_JOURNEY_SOURCE: &[u8] =
    include_bytes!("fixtures/automatic-application/journeys.yaml");
const NEVER_APPLIED_JOURNEY_SOURCE: &[u8] =
    include_bytes!("fixtures/automatic-application/never-applied.yaml");

fn clerk_token(idp: &MockIdp) -> String {
    idp.mint_token(json!({
        "aud": AUDIENCE,
        "registry_actor_kind": "service",
        "registry_principal": "synthetic-clerk",
        "scope": "notes:file",
        "purpose": "note-handling",
    }))
}

/// Run one journeys document over the automatic-application project with
/// the clerk's credential on every step.
async fn run_automatic_application_journeys(
    journeys: &[u8],
    steps: [(&'static str, &'static str); 3],
    read_step: Option<(&'static str, &'static str)>,
    block_application: bool,
) -> (
    Result<registry_breg::fixtures::SchemaTestReceipt, FixtureError>,
    i64,
) {
    let compiled = compile_project(
        &parse_project_yaml(AUTOMATIC_PROJECT_SOURCE).expect("automatic project parses"),
        &[],
        CompileProfile::Authoring,
    )
    .expect("automatic project compiles");
    let schema_fingerprint = measure_compiled_schema_fingerprint(&compiled).await;
    let package = package_fixture_with_modules(
        AUTOMATIC_PROJECT_SOURCE,
        &schema_fingerprint,
        journeys,
        Vec::new(),
    );
    let suite = validate_fixture_journeys(journeys, &compiled).expect("journeys preflight");
    let mut database = TestDatabase::create(8).await;
    let idp = MockIdp::start().await;
    let config_path = package.write_runtime_config(&database, &idp);
    let config =
        load_runtime_config(&config_path, DEVELOPMENT_POSTURE).expect("runtime config loads");
    database.provision_policy_roles(&compiled).await;
    let prepared_database = prepare_schema_test_database_with_connection_configs_for_test(
        &config,
        &package.prepared,
        &database.migration_config,
        &database.runtime_config,
    )
    .await
    .expect("database prepares");
    let bindings = steps
        .into_iter()
        .chain(read_step)
        .map(|(journey, step)| {
            SchemaTestCredentialBinding::bearer(journey, step, Zeroizing::new(clerk_token(&idp)))
        })
        .collect();
    let credentials =
        SchemaTestCredentialBindings::new(&suite, bindings).expect("credentials bind");
    let execution = execute_schema_test(
        prepared_database,
        &config,
        &package.prepared,
        &suite,
        credentials,
    );
    let result = if block_application {
        let table = format!(
            "registry_data.{}",
            quote_identifier(&compiled.entities()["note"].physical_table)
        );
        let barrier = database.admin.transaction().await.expect("barrier begins");
        barrier
            .batch_execute(&format!("LOCK TABLE {table} IN SHARE MODE"))
            .await
            .expect("the barrier holds the application's insert");
        tokio::pin!(execution);
        let observe_blocked_insert = async {
            loop {
                let blocked: bool = barrier
                    .query_one(
                        "SELECT EXISTS (SELECT 1 FROM pg_locks
                         WHERE relation=$1::text::regclass AND mode='RowExclusiveLock'
                           AND NOT granted AND pg_backend_pid()=ANY(pg_blocking_pids(pid)))",
                        &[&table],
                    )
                    .await
                    .expect("application lock status reads")
                    .get(0);
                if blocked {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        tokio::select! {
            result = &mut execution => panic!("journey finished before Apply reached the barrier: {result:?}"),
            observed = tokio::time::timeout(Duration::from_secs(30), observe_blocked_insert) => {
                observed.expect("Apply reaches the PostgreSQL barrier");
            }
        }
        // The wait started before this insert. Hold it beyond the one-second
        // journey deadline, then let the same leased attempt finish normally.
        let timed = tokio::time::timeout(Duration::from_millis(1250), &mut execution).await;
        assert!(
            timed.is_err(),
            "the test must join the leased attempt during cleanup"
        );
        barrier
            .commit()
            .await
            .expect("application barrier releases");
        let result = execution.await;
        tokio::time::timeout(Duration::from_secs(30), async {
            loop {
                let job = database
                    .admin
                    .query_one(
                        "SELECT state, attempt_count FROM registry_internal.registry_proposal_application_jobs",
                        &[],
                    )
                    .await
                    .expect("application job reads");
                assert_eq!(job.get::<_, i32>(1), 1);
                match job.get::<_, String>(0).as_str() {
                    "applied" => break,
                    "applying" => tokio::time::sleep(Duration::from_millis(10)).await,
                    state => panic!("the leased attempt ended in {state}"),
                }
            }
        })
        .await
        .expect("the in-flight attempt commits after the barrier releases");
        result
    } else {
        execution.await
    };
    let notes: i64 = database
        .admin
        .query_one(
            "SELECT count(*) FROM registry_internal.registry_proposal_results",
            &[],
        )
        .await
        .expect("results read")
        .get(0);
    idp.stop().await;
    drop(package);
    database.cleanup().await;
    (result, notes)
}

/// A journey waits on a Get step while the built-in executor applies a
/// review-free automatic Proposal, then reads the record it created.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fixture_journey_waits_for_automatic_application_and_reads_the_result() {
    let (result, results) = run_automatic_application_journeys(
        AUTOMATIC_JOURNEY_SOURCE,
        [
            ("applied", "start-note"),
            ("applied", "submit-note"),
            ("applied", "await-application"),
        ],
        Some(("applied", "read-note")),
        false,
    )
    .await;
    let receipt = result.expect("the waiting journey completes");
    assert_eq!(receipt.successful_journey_ids(), ["applied"]);
    assert_eq!(results, 1);
}

/// A wait that never sees its expectation stops at its bound with a named
/// refusal instead of hanging or reporting an ordinary mismatch.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fixture_journey_wait_times_out_with_a_named_failure() {
    let started = std::time::Instant::now();
    let (result, results) = run_automatic_application_journeys(
        NEVER_APPLIED_JOURNEY_SOURCE,
        [
            ("held", "start-note"),
            ("held", "submit-note"),
            ("held", "await-application"),
        ],
        None,
        false,
    )
    .await;
    assert_named_application_wait_timeout(result);
    assert_eq!(results, 0);
    assert!(started.elapsed() < Duration::from_secs(60));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fixture_journey_wait_times_out_during_an_in_flight_application() {
    let journeys = std::str::from_utf8(AUTOMATIC_JOURNEY_SOURCE)
        .expect("journeys are UTF-8")
        .replace("waitSeconds: 10", "waitSeconds: 1");
    let (result, results) = run_automatic_application_journeys(
        journeys.as_bytes(),
        [
            ("applied", "start-note"),
            ("applied", "submit-note"),
            ("applied", "await-application"),
        ],
        Some(("applied", "read-note")),
        true,
    )
    .await;
    assert_named_application_wait_timeout(result);
    assert_eq!(results, 1);
}

fn assert_named_application_wait_timeout(
    result: Result<registry_breg::fixtures::SchemaTestReceipt, FixtureError>,
) {
    let Err(FixtureError::StepFailed {
        journey_index: 0,
        step_index: 2,
        error,
    }) = result
    else {
        panic!("the wait must fail on its own step: {result:?}");
    };
    assert!(matches!(
        *error,
        FixtureError::ProposalWaitTimedOut { wait_seconds: 1 }
    ));
    assert!(error
        .to_string()
        .starts_with("fixture.proposal.wait-timed-out"));
}

const MESSAGE_PROJECT_SOURCE: &[u8] = include_bytes!("fixtures/message-journeys/project.yaml");
const MESSAGE_JOURNEY_SOURCE: &[u8] = include_bytes!("fixtures/message-journeys/journeys.yaml");

fn person_token(idp: &MockIdp, principal: &str, scope: &str) -> String {
    idp.mint_token(json!({
        "aud": AUDIENCE,
        "registry_actor_kind": "human",
        "registry_principal": principal,
        "scope": scope,
        "purpose": "note-handling",
    }))
}

/// The `message` and `read-messages` journey steps drive the real thread
/// routes: the office writes, the applicant sees it is their turn, and
/// reading the thread hands the turn back without moving the status.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fixture_message_journey_writes_reads_and_moves_the_turn() {
    let compiled = compile_project(
        &parse_project_yaml(MESSAGE_PROJECT_SOURCE).expect("message project parses"),
        &[],
        CompileProfile::Authoring,
    )
    .expect("message project compiles");
    let schema_fingerprint = measure_compiled_schema_fingerprint(&compiled).await;
    let package = package_fixture_with_modules(
        MESSAGE_PROJECT_SOURCE,
        &schema_fingerprint,
        MESSAGE_JOURNEY_SOURCE,
        Vec::new(),
    );
    let suite = validate_fixture_journeys(MESSAGE_JOURNEY_SOURCE, &compiled)
        .expect("message journey preflights");
    let database = TestDatabase::create(8).await;
    let idp = MockIdp::start().await;
    let config_path = package.write_runtime_config_for_actor_kind(&database, &idp, "human");
    let config =
        load_runtime_config(&config_path, DEVELOPMENT_POSTURE).expect("runtime config loads");
    database.provision_policy_roles(&compiled).await;
    let prepared_database = prepare_schema_test_database_with_connection_configs_for_test(
        &config,
        &package.prepared,
        &database.migration_config,
        &database.runtime_config,
    )
    .await
    .expect("database prepares");
    let applicant = || person_token(&idp, "synthetic-applicant", "notes:file");
    let officer = || person_token(&idp, "synthetic-officer", "notes:office");
    let credentials = credential_bindings_for_tokens(
        &suite,
        [
            ("thread", "start-note", applicant()),
            ("thread", "submit-note", applicant()),
            ("thread", "office-view", officer()),
            ("thread", "office-writes", officer()),
            ("thread", "applicant-view", applicant()),
            ("thread", "applicant-reads", applicant()),
        ],
    );
    let receipt = execute_schema_test(
        prepared_database,
        &config,
        &package.prepared,
        &suite,
        credentials,
    )
    .await
    .expect("message journey completes");
    assert_eq!(receipt.successful_journey_ids(), ["thread"]);
    let messages: i64 = database
        .admin
        .query_one(
            "SELECT count(*) FROM registry_internal.registry_proposal_messages WHERE side='official'",
            &[],
        )
        .await
        .expect("thread reads")
        .get(0);
    assert_eq!(messages, 1);

    idp.stop().await;
    drop(package);
    database.cleanup().await;
}

const FIELD_RULE_PROJECT_SOURCE: &[u8] =
    include_bytes!("fixtures/field-rule-journeys/project.yaml");
const FIELD_RULE_JOURNEY_SOURCE: &[u8] =
    include_bytes!("fixtures/field-rule-journeys/journeys.yaml");

/// Each refused step breaks a `requiredWhen` or `allowedWhen` rule, on a
/// Record write, on an Action input or on the Record a Proposal patches. The runtime names the rule to a profile that reads
/// its fields and withholds it from the others, and the journeys accept both.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fixture_journeys_accept_the_real_conditional_rule_refusals() {
    let compiled = compile_project(
        &parse_project_yaml(FIELD_RULE_PROJECT_SOURCE).expect("field rule project parses"),
        &[],
        CompileProfile::Authoring,
    )
    .expect("field rule project compiles");
    let schema_fingerprint = measure_compiled_schema_fingerprint(&compiled).await;
    let package = package_fixture_with_modules(
        FIELD_RULE_PROJECT_SOURCE,
        &schema_fingerprint,
        FIELD_RULE_JOURNEY_SOURCE,
        Vec::new(),
    );
    let suite = validate_fixture_journeys(FIELD_RULE_JOURNEY_SOURCE, &compiled)
        .expect("field rule journeys preflight");
    let database = TestDatabase::create(8).await;
    database.provision_policy_roles(&compiled).await;
    let idp = MockIdp::start().await;
    let config_path = package.write_runtime_config(&database, &idp);
    let config =
        load_runtime_config(&config_path, DEVELOPMENT_POSTURE).expect("runtime config loads");
    let prepared_database = prepare_schema_test_database_with_connection_configs_for_test(
        &config,
        &package.prepared,
        &database.migration_config,
        &database.runtime_config,
    )
    .await
    .expect("database prepares");
    let credentials = credential_bindings_for_tokens(
        &suite,
        [
            ("record-rules", "create-without-reason"),
            ("record-rules", "create-with-unneeded-reason"),
            ("action-rules", "invoke-without-approver"),
            ("action-rules", "invoke-without-reason"),
            ("action-rules", "intake-without-reason"),
            ("submit-rules", "create-early-note"),
            ("submit-rules", "start-correction"),
            ("submit-rules", "submit-unneeded-reason"),
            ("submit-rules", "intake-start-correction"),
            ("submit-rules", "intake-submit-unneeded-reason"),
            ("submit-created-note-rules", "start-early-note"),
            ("submit-created-note-rules", "submit-early-note-with-reason"),
            ("submit-outside-read-rules", "create-unread-note"),
            ("submit-outside-read-rules", "desk-start-correction"),
            ("submit-outside-read-rules", "desk-submit-unneeded-reason"),
            ("pattern-rules", "create-bad-mark"),
            ("pattern-rules", "invoke-bad-mark"),
            ("pattern-rules", "create-late-note"),
            ("pattern-rules", "start-bad-mark"),
            ("pattern-rules", "submit-bad-mark"),
            ("pattern-rules", "apply-bad-mark"),
        ]
        .map(|(journey, step)| (journey, step, clerk_token(&idp))),
    );
    let receipt = execute_schema_test(
        prepared_database,
        &config,
        &package.prepared,
        &suite,
        credentials,
    )
    .await
    .expect("every conditional rule refusal matches its step");
    assert_eq!(
        receipt.successful_journey_ids(),
        [
            "action-rules",
            "pattern-rules",
            "record-rules",
            "submit-created-note-rules",
            "submit-outside-read-rules",
            "submit-rules"
        ]
    );

    idp.stop().await;
    drop(package);
    database.cleanup().await;
}

const ENCRYPTED_FIELD_PROJECT_SOURCE: &[u8] = br#"apiVersion: id.registrystack.org/formats/breg/project/v1
kind: BRegProject
project: {id: journey-encrypted-fields, version: '1', defaultLanguage: en, canonicalBaseIri: 'https://journey-encrypted-fields.example.test'}
package: {sourceRevision: fixture-project-source}
datasets: {holders: {}}
recordTypes:
  holder:
    route: holders
    primaryDataset: holders
    mutationMode: mutable
    classification: restricted
    lookups:
      - {id: by-secret, fields: [secret]}
    fields:
      - {id: label, type: string, maximumLength: 40, required: true, classification: internal}
      - {id: secret, type: string, maximumLength: 40, classification: restricted, encrypted: true, lookup: {normalization: [trim, uppercase], unique: true}}
accessProfiles:
  clerk:
    default: true
    principalClaim: registry_principal
    requiredScopes: ["notes:file"]
    requiredPurposes: [note-handling]
    permissions:
      records:
        - recordType: holder
          operations: [create, get, list, patch, lookup, revisions]
          revisionAccess: true
          readableFields: [label, secret]
          writableFields: [label, secret]
          rowBoundaries: unrestricted
          lookups:
            - {selector: by-secret, valueOrigin: request}
"#;

const ENCRYPTED_FIELD_JOURNEY_SOURCE: &[u8] =
    br#"apiVersion: id.registrystack.org/formats/breg/journeys/v1
kind: BRegJourneys
journeys:
  - id: encrypted-holder
    steps:
      - id: create-holder
        recordType: holder
        accessProfile: clerk
        claims: {principal: synthetic-clerk, scopes: ["notes:file"], purpose: note-handling}
        request: {type: create, data: {label: first, secret: Canary-7}}
        expect: {outcome: success, status: 201, fields: {label: first, secret: Canary-7}}
        capture: holder
      - id: get-holder
        recordType: holder
        accessProfile: clerk
        claims: {principal: synthetic-clerk, scopes: ["notes:file"], purpose: note-handling}
        request: {type: get, recordCapture: holder}
        expect: {outcome: success, status: 200, fields: {label: first, secret: Canary-7}}
      - id: list-holders
        recordType: holder
        accessProfile: clerk
        claims: {principal: synthetic-clerk, scopes: ["notes:file"], purpose: note-handling}
        request: {type: list}
        expect: {outcome: success, status: 200, count: 1}
      - id: find-holder
        recordType: holder
        accessProfile: clerk
        claims: {principal: synthetic-clerk, scopes: ["notes:file"], purpose: note-handling}
        request: {type: lookup, selector: by-secret, values: {secret: canary-7}}
        expect: {outcome: success, status: 200, fields: {secret: Canary-7}}
      - id: correct-holder
        recordType: holder
        accessProfile: clerk
        claims: {principal: synthetic-clerk, scopes: ["notes:file"], purpose: note-handling}
        request:
          type: patch
          recordCapture: holder
          etagCapture: holder
          changes: [{field: secret, value: Canary-8}]
        expect: {outcome: success, status: 200, fields: {label: first, secret: Canary-8}}
"#;

/// The schema test has a key of its own, so it needs no `fieldEncryption` in
/// the runtime file, and leaves no key and no plain value behind.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fixture_journeys_run_against_encrypted_fields_with_a_key_of_their_own() {
    let compiled = compile_project(
        &parse_project_yaml(ENCRYPTED_FIELD_PROJECT_SOURCE).expect("encrypted project parses"),
        &[],
        CompileProfile::Authoring,
    )
    .expect("encrypted project compiles");
    let schema_fingerprint = measure_compiled_schema_fingerprint(&compiled).await;
    let package = package_fixture_with_modules(
        ENCRYPTED_FIELD_PROJECT_SOURCE,
        &schema_fingerprint,
        ENCRYPTED_FIELD_JOURNEY_SOURCE,
        Vec::new(),
    );
    let suite = validate_fixture_journeys(ENCRYPTED_FIELD_JOURNEY_SOURCE, &compiled)
        .expect("encrypted journeys preflight");
    let database = TestDatabase::create(8).await;
    database.provision_policy_roles(&compiled).await;
    let idp = MockIdp::start().await;
    let config_path = package.write_runtime_config(&database, &idp);
    let config =
        load_runtime_config(&config_path, DEVELOPMENT_POSTURE).expect("runtime config loads");
    let prepared_database = prepare_schema_test_database_with_connection_configs_for_test(
        &config,
        &package.prepared,
        &database.migration_config,
        &database.runtime_config,
    )
    .await
    .expect("database prepares");
    let credentials = credential_bindings_for_tokens(
        &suite,
        [
            "create-holder",
            "get-holder",
            "list-holders",
            "find-holder",
            "correct-holder",
        ]
        .map(|step| ("encrypted-holder", step, clerk_token(&idp))),
    );
    let receipt = execute_schema_test(
        prepared_database,
        &config,
        &package.prepared,
        &suite,
        credentials,
    )
    .await
    .expect("every step reaches the encrypted field");
    assert_eq!(receipt.successful_journey_ids(), ["encrypted-holder"]);

    // The schema test writes beside the audit file of the runtime.
    let audit = fs::read_to_string(package.directory.join("audit").join("audit.bregctl.jsonl"))
        .expect("the schema test audits its requests");
    assert!(!audit.is_empty());
    let receipt = String::from_utf8(receipt.canonical_bytes().expect("receipt canonicalizes"))
        .expect("receipt is UTF-8");
    for written in [audit, receipt] {
        assert!(!written.to_lowercase().contains("canary-"), "{written}");
    }
    idp.stop().await;
    drop(package);
    database.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fixture_test_runs_strict_journeys_through_the_real_postgres_router() {
    let database = TestDatabase::create(8).await;
    let (migration, migration_task) = database.connect_migration().await;
    let (compiled, project_source) = compiled_fixture();
    let registry = Arc::new(compiled);
    database.provision_policy_roles(&registry).await;
    let expected_catalog = ExpectedManagedCatalog::compiled(&registry);
    install_compiled_schema(&migration, &registry, &database.runtime_role)
        .await
        .expect("administrator installs the compiler-owned schema");
    let schema_fingerprint =
        managed_schema_fingerprint(&migration, &database.runtime_role, &expected_catalog)
            .await
            .expect("closed managed schema fingerprint computes");
    let package = package_fixture(&project_source, &schema_fingerprint);
    let identity = initialize_compiled_registry_state_with_posture_for_test(
        &migration,
        &database.runtime_role,
        &registry,
        RegistryStateTestIdentity {
            package_id: &package.package.manifest().package_id,
            database_id: DATABASE_ID,
            label: &package.revision,
        },
        registry_platform_config::Posture::Development,
    )
    .await
    .expect("administrator activates the exact verified package identity");
    assert_eq!(identity.schema_fingerprint, schema_fingerprint);
    drop(migration);
    migration_task.abort();

    let idp = MockIdp::start().await;
    let config_path = package.write_runtime_config(&database, &idp);
    let prepared = prepare_with_connection_config_for_test(
        &config_path,
        database.runtime_config.clone(),
        DEVELOPMENT_POSTURE,
    )
    .await
    .expect("verified startup constructs the authenticated fixture runtime");
    let audit_path = package.directory.join("audit").join("audit.jsonl");

    let suite = validate_fixture_journeys(JOURNEY_SOURCE, &registry).expect("journeys preflight");
    let raw = PreparedServer::from_parts_for_test(
        "127.0.0.1:0".parse().expect("test address parses"),
        Router::new(),
        Duration::from_secs(1),
    );
    assert_eq!(
        prepare_runner(&package, &suite, &raw, successful_tokens(&idp))
            .await
            .err(),
        Some(FixtureError::ExecutionRefused),
        "a raw caller-selected Router cannot obtain fixture runtime provenance"
    );

    let runner = prepare_runner(&package, &suite, &prepared, successful_tokens(&idp))
        .await
        .expect("runner derives exact package and same-database facts");
    let completed = runner
        .run_all()
        .await
        .expect("every journey passes through the prepared HTTP router");
    let receipt = completed
        .build_receipt(&suite)
        .expect("complete real-router journey emits a bound receipt");
    let receipt_bytes = receipt.canonical_bytes().expect("receipt canonicalizes");
    completed
        .revalidate_receipt(&receipt_bytes, &suite)
        .expect("exact real execution facts revalidate the receipt");
    assert_eq!(receipt.successful_journey_ids(), ["widget-lifecycle"]);
    assert!(!format!("{receipt:?}").contains("zone-a"));

    let failure_suite = validate_fixture_journeys(TERMINAL_FAILURE_SOURCE, &registry)
        .expect("terminal-failure journey preflights");
    assert_eq!(
        prepare_runner(
            &package,
            &failure_suite,
            &prepared,
            vec![operator_token(&idp, true), operator_token(&idp, true)],
        )
        .await
        .err(),
        Some(FixtureError::CandidateBindingRefused),
        "a journey suite outside the signed package closure cannot execute"
    );

    assert_exact_durable_journey_outcomes(&database, &registry, &audit_path).await;
    drop(prepared);
    idp.stop().await;
    drop(package);
    database.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fixture_test_accepts_the_real_runtime_row_local_constraint_refusal() {
    let database = TestDatabase::create(8).await;
    let (migration, migration_task) = database.connect_migration().await;
    let (compiled, project_source) = compiled_compare_constraint_fixture();
    let registry = Arc::new(compiled);
    database.provision_policy_roles(&registry).await;
    let expected_catalog = ExpectedManagedCatalog::compiled(&registry);
    install_compiled_schema(&migration, &registry, &database.runtime_role)
        .await
        .expect("administrator installs the compiler-owned schema");
    let schema_fingerprint =
        managed_schema_fingerprint(&migration, &database.runtime_role, &expected_catalog)
            .await
            .expect("closed managed schema fingerprint computes");
    let package = package_fixture_with_journeys(
        &project_source,
        &schema_fingerprint,
        COMPARE_CONSTRAINT_JOURNEY_SOURCE,
    );
    initialize_compiled_registry_state_with_posture_for_test(
        &migration,
        &database.runtime_role,
        &registry,
        RegistryStateTestIdentity {
            package_id: &package.package.manifest().package_id,
            database_id: DATABASE_ID,
            label: &package.revision,
        },
        registry_platform_config::Posture::Development,
    )
    .await
    .expect("administrator activates the exact verified package identity");
    drop(migration);
    migration_task.abort();

    let idp = MockIdp::start().await;
    let config_path = package.write_runtime_config(&database, &idp);
    let prepared = prepare_with_connection_config_for_test(
        &config_path,
        database.runtime_config.clone(),
        DEVELOPMENT_POSTURE,
    )
    .await
    .expect("verified startup constructs the authenticated fixture runtime");
    let suite = validate_fixture_journeys(COMPARE_CONSTRAINT_JOURNEY_SOURCE, &registry)
        .expect("constraint journeys preflight");
    let tokens = (0..3).map(|_| operator_token(&idp, true)).collect();
    let runner = prepare_runner(&package, &suite, &prepared, tokens)
        .await
        .expect("runner derives exact package and same-database facts");
    // The runtime names the constraint to `operator`, which reads both
    // compared fields, and withholds it from `write-only-end`. The runner
    // accepts the answer without names from either, and refuses one that
    // names a rule or constraint the step's profile cannot read.
    let completed = runner
        .run_all()
        .await
        .expect("every constraint refusal passes through the prepared HTTP router");
    let receipt = completed
        .build_receipt(&suite)
        .expect("complete real-router journey emits a bound receipt");
    assert_eq!(
        receipt.successful_journey_ids(),
        ["compare-constraint-refusals"]
    );

    drop(prepared);
    idp.stop().await;
    drop(package);
    database.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn production_schema_test_setup_failures_identify_configuration_without_secret_values() {
    use registry_breg::event_destination::EventDestinationActivationError;

    let (compiled, project_source) = compiled_fixture();
    let schema_fingerprint = measure_compiled_schema_fingerprint(&compiled).await;
    let package = package_fixture(&project_source, &schema_fingerprint);
    let suite = validate_fixture_journeys(JOURNEY_SOURCE, &compiled).expect("journeys preflight");
    let idp = MockIdp::start().await;
    for (secret_file, expected) in [
        (Some("cursor-key"), SchemaTestRuntimeSetupError::Cursor),
        (Some("audit-key"), SchemaTestRuntimeSetupError::Audit),
        (
            Some("oidc-jwks"),
            SchemaTestRuntimeSetupError::Authentication,
        ),
        (
            None,
            SchemaTestRuntimeSetupError::EventDestinations(
                EventDestinationActivationError::InventoryMismatch,
            ),
        ),
    ] {
        let database = TestDatabase::create(8).await;
        let config_path = package.write_runtime_config(&database, &idp);
        if let Some(secret_file) = secret_file {
            write_private(
                &package.directory.join("secrets").join(secret_file),
                b"bad-canary",
            );
        } else {
            let mut source = fs::read_to_string(&config_path).expect("runtime config reads");
            source.push_str(
                r#"destinations:
  hooks:
    destination-canary:
      origin: https://receiver-canary.example
      path: /payload-canary
      networkProfile: production-https
      dnsFamily: dual-stack-strict
      allowedPrivateCidrs: []
      hmacSha256KeyRef: secret:file/key-canary
      classificationCeiling: restricted
      deliveryCeilings:
        attemptTimeoutMilliseconds: 1000
        maximumAttempts: 1
"#,
            );
            fs::write(&config_path, source).expect("extra destination config writes");
        }
        let config = load_runtime_config(&config_path, DEVELOPMENT_POSTURE)
            .expect("runtime config shape is valid");
        database.provision_policy_roles(&compiled).await;
        let prepared_database = prepare_schema_test_database_with_connection_configs_for_test(
            &config,
            &package.prepared,
            &database.migration_config,
            &database.runtime_config,
        )
        .await
        .expect("database prepares before runtime setup");
        let error = execute_schema_test(
            prepared_database,
            &config,
            &package.prepared,
            &suite,
            successful_credential_bindings(&suite, &idp),
        )
        .await
        .expect_err("invalid runtime setup refuses fixture execution");
        assert_eq!(error, FixtureError::RuntimeSetup(expected));
        assert!(!format!("{error:?}: {error}").contains("canary"));
        database.cleanup().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn deployed_and_rehearsed_delivery_bindings_refuse_shared_or_invalid_keys() {
    use registry_breg::startup::{check_with_connection_config_for_test, StartupError};

    let baseline = String::from_utf8(compiled_fixture().1).unwrap();
    let project_source = baseline.replacen(
        "    fields:\n",
        r#"    hooks:
      - id: widget-created
        phase: after
        trigger: created
        projection: [label]
        handler: {type: url, destinationId: receiver}
    fields:
"#,
        1,
    );
    let project = parse_project_yaml(project_source.as_bytes()).unwrap();
    let module = parse_module_yaml(MODULE_SOURCE).unwrap();
    let compiled = compile_project(&project, &[module], CompileProfile::Production).unwrap();
    let schema_fingerprint = measure_compiled_schema_fingerprint(&compiled).await;
    let package = package_fixture(project_source.as_bytes(), &schema_fingerprint);
    let suite = validate_fixture_journeys(JOURNEY_SOURCE, &compiled).unwrap();
    let idp = MockIdp::start().await;
    let current = "reviewAuthorities.casework.completion.hmacSha256KeyRef";
    let previous = "reviewAuthorities.casework.completion.previousHmacSha256KeyRef";
    let hook = "destinations.hooks.receiver.hmacSha256KeyRef";
    let repeated = format!("{hook} and {current} resolve to the same key bytes. Give {current} its own key by writing 32 new random bytes to another secret and referencing it there.");
    for (key, rotation, expected) in [
        (&[0x22; 32][..], "", repeated.clone()),
        (&[0x13; 31][..], "", format!("{current} has 31 bytes (trailing newline: false). Supply 32 to 64 exact key bytes.")),
        (&[0x13; 32][..], "      previousHmacSha256KeyRef: secret:file/old-key\n", format!("{previous} holds the same bytes as {current}. To rotate, write 32 new random bytes to the secret {current} references and keep the old bytes behind {previous}.")),
    ] {
        let database = TestDatabase::create(8).await;
        let path = package.write_runtime_config(&database, &idp);
        let secrets = package.directory.join("secrets");
        write_private(&secrets.join("completion-key"), key);
        write_private(&secrets.join("old-key"), key);
        write_private(&secrets.join("hook-key"), &[0x22; 32]);
        write_private(&secrets.join("review-token"), b"synthetic-review-token");
        let bindings = r#"destinations:
  hooks:
    receiver:
      origin: https://receiver.example.test
      path: /events
      networkProfile: production-https
      dnsFamily: ipv4-only
      allowedPrivateCidrs: []
      hmacSha256KeyRef: secret:file/hook-key
      classificationCeiling: public
      deliveryCeilings:
        attemptTimeoutMilliseconds: 1000
        maximumAttempts: 1
reviewAuthorities:
  casework:
    endpoint: https://review.example.test/
    profile: producer
    producerId: registry-producer
    recoveryDays: 7
    tokenRef: secret:file/review-token
    completion:
      recipientBinding: registry
      hmacSha256KeyRef: secret:file/completion-key
"#;
        let append_bindings = |path: &Path| {
            let mut source = fs::read_to_string(path).unwrap();
            source.push_str(bindings);
            source.push_str(rotation);
            fs::write(path, source).unwrap();
        };
        append_bindings(&path);
        let config = load_runtime_config(&path, DEVELOPMENT_POSTURE).unwrap();
        database.provision_policy_roles(&compiled).await;
        let database_for_test = prepare_schema_test_database_with_connection_configs_for_test(
            &config,
            &package.prepared,
            &database.migration_config,
            &database.runtime_config,
        )
        .await
        .unwrap();
        if expected == repeated {
            let serving = TestDatabase::create(8).await;
            serving.provision_policy_roles(&compiled).await;
            let (migration, task) = serving.connect_migration().await;
            install_compiled_schema(&migration, &compiled, &serving.runtime_role)
                .await
                .unwrap();
            initialize_compiled_registry_state_with_posture_for_test(
                &migration,
                &serving.runtime_role,
                &compiled,
                RegistryStateTestIdentity {
                    package_id: &package.package.manifest().package_id,
                    database_id: DATABASE_ID,
                    label: &package.revision,
                },
                registry_platform_config::Posture::Development,
            )
            .await
            .unwrap();
            drop(migration);
            task.abort();
            let serving_path = package.write_runtime_config(&serving, &idp);
            append_bindings(&serving_path);
            let serve = prepare_with_connection_config_for_test(
                &serving_path,
                serving.runtime_config.clone(),
                DEVELOPMENT_POSTURE,
            )
            .await
            .err()
            .unwrap();
            let doctor = check_with_connection_config_for_test(
                &serving_path,
                serving.runtime_config.clone(),
                DEVELOPMENT_POSTURE,
            )
            .await
            .unwrap_err();
            for error in [serve, doctor] {
                assert!(matches!(error, StartupError::EventDestinations(ref message) if message == &repeated), "{error:?}");
            }
            serving.cleanup().await;
        }
        let error = execute_schema_test(
            database_for_test, &config, &package.prepared, &suite,
            successful_credential_bindings(&suite, &idp),
        )
        .await
        .unwrap_err();
        let FixtureError::RuntimeSetup(cause) = error else {
            panic!("expected the runtime setup refusal, got {error:?}");
        };
        let detail = cause.to_string();
        assert_eq!(detail.strip_prefix("schema-test ").unwrap_or(&detail), expected);
        database.cleanup().await;
    }
    idp.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn production_schema_test_executor_uses_only_prepared_database_and_private_credentials() {
    let (compiled, project_source) = compiled_fixture();
    let schema_fingerprint = measure_compiled_schema_fingerprint(&compiled).await;
    let package = package_fixture(&project_source, &schema_fingerprint);
    let suite = validate_fixture_journeys(JOURNEY_SOURCE, &compiled).expect("journeys preflight");
    let failure_suite = validate_fixture_journeys(TERMINAL_FAILURE_SOURCE, &compiled)
        .expect("terminal failure journey preflights");
    let idp = MockIdp::start().await;

    let first = TestDatabase::create(8).await;
    let first_config_path = package.write_runtime_config(&first, &idp);
    let first_config = load_runtime_config(&first_config_path, DEVELOPMENT_POSTURE)
        .expect("strict runtime config loads");
    first.provision_policy_roles(&compiled).await;
    let first_database = prepare_schema_test_database_with_connection_configs_for_test(
        &first_config,
        &package.prepared,
        &first.migration_config,
        &first.runtime_config,
    )
    .await
    .expect("clean pre-provisioned database prepares");
    let first_receipt = execute_schema_test(
        first_database,
        &first_config,
        &package.prepared,
        &suite,
        successful_credential_bindings(&suite, &idp),
    )
    .await
    .expect("production executor dispatches validated journeys");
    assert_eq!(first_receipt.successful_journey_ids(), ["widget-lifecycle"]);
    let first_bytes = first_receipt
        .canonical_bytes()
        .expect("receipt canonicalizes");
    let first_value: serde_json::Value =
        serde_json::from_slice(&first_bytes).expect("receipt JSON parses");
    validate_schema_test_receipt_for_package(&first_bytes, &package.prepared, &suite)
        .expect("real PostgreSQL receipt revalidates against the exact unsigned package");
    assert!(first_value.get("registryRevision").is_some());
    assert!(first_value.get("sourceClosureSha256").is_some());
    assert!(first_value.get("candidatePackageRevision").is_none());
    assert!(first_value.get("signingInputSha256").is_none());
    assert!(first_value.get("currentDatabase").is_none());
    assert!(first_value.get("executionBinding").is_none());

    let second = TestDatabase::create(8).await;
    let second_config_path = package.write_runtime_config(&second, &idp);
    let second_config = load_runtime_config(&second_config_path, DEVELOPMENT_POSTURE)
        .expect("second strict runtime config loads");
    second.provision_policy_roles(&compiled).await;
    let second_database = prepare_schema_test_database_with_connection_configs_for_test(
        &second_config,
        &package.prepared,
        &second.migration_config,
        &second.runtime_config,
    )
    .await
    .expect("second physical database prepares");
    let second_receipt = execute_schema_test(
        second_database,
        &second_config,
        &package.prepared,
        &suite,
        successful_credential_bindings(&suite, &idp),
    )
    .await
    .expect("second production execution succeeds");
    assert_eq!(
        first_bytes,
        second_receipt
            .canonical_bytes()
            .expect("second receipt canonicalizes"),
        "receipt must not bind to physical database or role names"
    );

    let dirty = TestDatabase::create(8).await;
    dirty
        .admin
        .batch_execute("CREATE TABLE registry_data.existing_managed_object(id bigint)")
        .await
        .expect("administrator can create a dirty managed object");
    let dirty_config_path = package.write_runtime_config(&dirty, &idp);
    let dirty_config = load_runtime_config(&dirty_config_path, DEVELOPMENT_POSTURE)
        .expect("dirty runtime config loads");
    dirty.provision_policy_roles(&compiled).await;
    assert!(
        prepare_schema_test_database_with_connection_configs_for_test(
            &dirty_config,
            &package.prepared,
            &dirty.migration_config,
            &dirty.runtime_config,
        )
        .await
        .is_err(),
        "candidate DDL must not run against a nonempty managed database"
    );

    let wrong_role = TestDatabase::create(8).await;
    let wrong_role_config_path = package.write_runtime_config(&wrong_role, &idp);
    let wrong_role_config = load_runtime_config(&wrong_role_config_path, DEVELOPMENT_POSTURE)
        .expect("wrong-role runtime config loads");
    wrong_role.provision_policy_roles(&compiled).await;
    assert!(
        prepare_schema_test_database_with_connection_configs_for_test(
            &wrong_role_config,
            &package.prepared,
            &wrong_role.runtime_config,
            &wrong_role.runtime_config,
        )
        .await
        .is_err(),
        "runtime role cannot stand in for the migration role"
    );

    let claim_mismatch = TestDatabase::create(8).await;
    let claim_mismatch_config_path = package.write_runtime_config(&claim_mismatch, &idp);
    let claim_mismatch_config =
        load_runtime_config(&claim_mismatch_config_path, DEVELOPMENT_POSTURE)
            .expect("claim-mismatch runtime config loads");
    claim_mismatch.provision_policy_roles(&compiled).await;
    let claim_mismatch_database = prepare_schema_test_database_with_connection_configs_for_test(
        &claim_mismatch_config,
        &package.prepared,
        &claim_mismatch.migration_config,
        &claim_mismatch.runtime_config,
    )
    .await
    .expect("claim-mismatch database prepares");
    let claim_mismatch_error = execute_schema_test(
        claim_mismatch_database,
        &claim_mismatch_config,
        &package.prepared,
        &suite,
        overprivileged_credential_bindings(&suite, &idp),
    )
    .await
    .unwrap_err();
    assert!(
        matches!(
            &claim_mismatch_error,
            FixtureError::StepFailed {
                journey_index: 0,
                step_index: 0,
                error,
            } if matches!(&**error, FixtureError::StepRefused(refusal)
                if refusal.code == "breg.journeys.credential-claims"
                    && refusal.pointer == "/claims/scopes")
        ),
        "{claim_mismatch_error:?}"
    );

    let changed = TestDatabase::create(8).await;
    let changed_config_path = package.write_runtime_config(&changed, &idp);
    let changed_config = load_runtime_config(&changed_config_path, DEVELOPMENT_POSTURE)
        .expect("changed runtime config loads");
    changed.provision_policy_roles(&compiled).await;
    let changed_database = prepare_schema_test_database_with_connection_configs_for_test(
        &changed_config,
        &package.prepared,
        &changed.migration_config,
        &changed.runtime_config,
    )
    .await
    .expect("changed database prepares");
    changed
        .admin
        .batch_execute("CREATE TABLE registry_data.added_after_setup(id bigint)")
        .await
        .expect("administrator changes the prepared database");
    assert_eq!(
        execute_schema_test(
            changed_database,
            &changed_config,
            &package.prepared,
            &suite,
            successful_credential_bindings(&suite, &idp),
        )
        .await
        .unwrap_err(),
        FixtureError::ExecutionRefused,
        "a changed database is not the candidate's fault"
    );

    let substituted = TestDatabase::create(8).await;
    let substituted_config_path = package.write_runtime_config(&substituted, &idp);
    let substituted_config = load_runtime_config(&substituted_config_path, DEVELOPMENT_POSTURE)
        .expect("substituted runtime config loads");
    substituted.provision_policy_roles(&compiled).await;
    let substituted_database = prepare_schema_test_database_with_connection_configs_for_test(
        &substituted_config,
        &package.prepared,
        &substituted.migration_config,
        &substituted.runtime_config,
    )
    .await
    .expect("substitution database prepares");
    let mut other_project_source = project_source.clone();
    other_project_source.extend_from_slice(b"# substituted source bytes\n");
    let other_package = package_fixture(&other_project_source, &schema_fingerprint);
    assert_eq!(
        execute_schema_test(
            substituted_database,
            &substituted_config,
            &other_package.prepared,
            &suite,
            successful_credential_bindings(&suite, &idp),
        )
        .await
        .unwrap_err(),
        FixtureError::CandidateBindingRefused
    );

    let terminal_package = package_fixture_with_journeys(
        &project_source,
        &schema_fingerprint,
        TERMINAL_FAILURE_SOURCE,
    );
    let terminal = TestDatabase::create(8).await;
    let terminal_config_path = terminal_package.write_runtime_config(&terminal, &idp);
    let terminal_config = load_runtime_config(&terminal_config_path, DEVELOPMENT_POSTURE)
        .expect("terminal runtime config loads");
    terminal.provision_policy_roles(&compiled).await;
    let terminal_database = prepare_schema_test_database_with_connection_configs_for_test(
        &terminal_config,
        &terminal_package.prepared,
        &terminal.migration_config,
        &terminal.runtime_config,
    )
    .await
    .expect("terminal database prepares");
    assert_eq!(
        execute_schema_test(
            terminal_database,
            &terminal_config,
            &terminal_package.prepared,
            &failure_suite,
            terminal_failure_credential_bindings(&failure_suite, &idp),
        )
        .await
        .unwrap_err(),
        FixtureError::StepFailed {
            journey_index: 0,
            step_index: 1,
            error: Box::new(FixtureError::ResponseStatusMismatch {
                expected: 201,
                actual: 409,
                problem_code: Some("mutation.conflict".to_owned()),
                problem_detail: Some("The mutation conflicts with current state.".to_owned()),
            }),
        }
    );

    first.cleanup().await;
    second.cleanup().await;
    dirty.cleanup().await;
    wrong_role.cleanup().await;
    claim_mismatch.cleanup().await;
    substituted.cleanup().await;
    terminal.cleanup().await;
    idp.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn public_spatial_fixture_schema_test_runs_through_the_production_executor() {
    let (compiled, project_source) = compiled_spatial_fixture();
    let schema_fingerprint = measure_spatial_compiled_schema_fingerprint(&compiled).await;
    let package = spatial_package_fixture(&project_source, &schema_fingerprint);
    let suite =
        validate_fixture_journeys(SPATIAL_JOURNEY_SOURCE, &compiled).expect("journeys preflight");
    let idp = MockIdp::start().await;

    let database = TestDatabase::create(8).await;
    provision_postgis_prerequisites(
        &database.admin,
        &database.migration_role,
        &database.runtime_role,
    )
    .await
    .expect("administrator provisions spatial schema-test prerequisites");
    let config_path = package.write_spatial_runtime_config(&database, &idp);
    let config = load_runtime_config(&config_path, DEVELOPMENT_POSTURE)
        .expect("spatial runtime config loads");
    database.provision_policy_roles(&compiled).await;
    let schema_test_database = prepare_schema_test_database_with_connection_configs_for_test(
        &config,
        &package.prepared,
        &database.migration_config,
        &database.runtime_config,
    )
    .await
    .expect("spatial schema-test database prepares");

    let receipt = execute_schema_test(
        schema_test_database,
        &config,
        &package.prepared,
        &suite,
        spatial_credential_bindings(&suite, &idp),
    )
    .await
    .expect("public spatial fixture schema-test succeeds");
    assert_eq!(
        receipt.successful_journey_ids(),
        ["service-site-source-profile-smoke"]
    );

    cleanup_spatial_prerequisites(&database).await;
    database.cleanup().await;
    idp.stop().await;
}

async fn prepare_runner(
    package: &PackageFixture,
    suite: &registry_breg::fixtures::ValidatedFixtureJourneys,
    prepared: &PreparedServer,
    bearer_tokens: Vec<String>,
) -> Result<PostgresFixtureTestRunner, FixtureError> {
    let modules = [FixtureModuleSource {
        id: "fixture-core",
        path: "sources/modules/fixture-core.yaml",
        bytes: MODULE_SOURCE,
        assets: &[],
    }];
    PostgresFixtureTestRunner::prepare(
        &package.package,
        &SchemaTestSources {
            project: FixtureSourceFile {
                path: "sources/project.yaml",
                bytes: &package.project,
            },
            project_assets: &[],
            modules: &modules,
            migration_plan: FixtureSourceFile {
                path: "database/migration-plan.json",
                bytes: &package.migration_plan,
            },
        },
        suite,
        prepared,
        bearer_tokens,
    )
    .await
}

async fn assert_exact_durable_journey_outcomes(
    database: &TestDatabase,
    registry: &registry_breg::CompiledRegistry,
    audit_path: &Path,
) {
    let table = &registry.physical_names().entities["widget"].table;
    let fields = &registry.physical_names().entities["widget"].fields;
    let quoted = |value: &str| format!("\"{}\"", value.replace('"', "\"\""));
    let rows = database
        .admin
        .query(
            &format!(
                "SELECT {label}, {note}, {quantity}, record_revision, record_lifecycle
                   FROM registry_data.{table}
                  ORDER BY {label}",
                label = quoted(&fields["label"]),
                note = quoted(&fields["note"]),
                quantity = quoted(&fields["quantity"]),
                table = quoted(table),
            ),
            &[],
        )
        .await
        .expect("administrator inspects exact current records");
    assert_eq!(rows.len(), 3);
    let current = rows
        .iter()
        .map(|row| {
            (
                row.get::<_, String>(0),
                row.get::<_, Option<String>>(1),
                row.get::<_, i64>(2),
                row.get::<_, i64>(3),
                row.get::<_, String>(4),
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(
        current,
        vec![
            (
                "first".to_owned(),
                Some("revised".to_owned()),
                1,
                2,
                "active".to_owned()
            ),
            ("second".to_owned(), None, 2, 1, "active".to_owned()),
            ("third".to_owned(), None, 3, 1, "active".to_owned()),
        ]
    );

    let counts = database
        .admin
        .query_one(
            "SELECT
                 (SELECT count(*) FROM registry_internal.registry_revisions),
                 (SELECT count(*) FROM registry_internal.registry_revisions
                   WHERE mutation_kind = 'create'),
                 (SELECT count(*) FROM registry_internal.registry_revisions
                   WHERE mutation_kind = 'patch'),
                 (SELECT count(*) FROM registry_internal.registry_idempotency),
                 (SELECT count(*) FROM registry_internal.registry_idempotency
                   WHERE result_kind = 'record'),
                 (SELECT count(*) FROM registry_internal.registry_idempotency
                   WHERE result_kind = 'batch' AND result_count = 2),
                 (SELECT count(*) FROM registry_internal.registry_idempotency
                   WHERE response_status = 201),
                 (SELECT count(*) FROM registry_internal.registry_idempotency
                   WHERE response_status = 200),
                 (SELECT count(*) FROM registry_internal.registry_outbox)",
            &[],
        )
        .await
        .expect("administrator inspects exact durable counts");
    assert_eq!(counts.get::<_, i64>(0), 4);
    assert_eq!(counts.get::<_, i64>(1), 3);
    assert_eq!(counts.get::<_, i64>(2), 1);
    assert_eq!(counts.get::<_, i64>(3), 3);
    assert_eq!(counts.get::<_, i64>(4), 2);
    assert_eq!(counts.get::<_, i64>(5), 1);
    assert_eq!(counts.get::<_, i64>(6), 1);
    assert_eq!(counts.get::<_, i64>(7), 2);
    assert_eq!(counts.get::<_, i64>(8), 0);

    let audit_text = fs::read_to_string(audit_path).expect("the runtime audit file reads");
    let entries = audit_text
        .lines()
        .map(|line| serde_json::from_str::<serde_json::Value>(line).expect("audit line is JSON"))
        .collect::<Vec<_>>();
    assert_eq!(entries.len(), 11);
    let mut phases = BTreeMap::<(String, String), usize>::new();
    for entry in &entries {
        assert_eq!(entry["schema"], registry_breg::audit::AUDIT_SCHEMA);
        let phase = (
            entry["phase"]
                .as_str()
                .expect("envelope phase is closed")
                .to_owned(),
            entry["record"]["phase"]
                .as_str()
                .expect("record phase is closed")
                .to_owned(),
        );
        *phases.entry(phase).or_default() += 1;
    }
    assert_eq!(
        phases,
        BTreeMap::from([
            (("request".to_owned(), "attempt".to_owned()), 5),
            (("response".to_owned(), "refusal".to_owned()), 1),
            (("response".to_owned(), "terminal".to_owned()), 5),
        ])
    );
    for terminal in entries
        .iter()
        .filter(|entry| entry["record"]["phase"] == "terminal")
    {
        assert_eq!(
            entries
                .iter()
                .filter(|entry| {
                    entry["phase"] == "request" && entry["correlation"] == terminal["correlation"]
                })
                .count(),
            1,
            "every terminal response shares its request correlation"
        );
    }
    for canary in ["fixture-operator", "zone-a", "terminal-first"] {
        assert!(!audit_text.contains(canary));
    }
}

struct PackageFixture {
    _root: TempDir,
    directory: PathBuf,
    package_root: PathBuf,
    revision: String,
    prepared: PreparedPackage,
    package: VerifiedPackage,
    project: Vec<u8>,
    migration_plan: Vec<u8>,
}

fn package_fixture(project: &[u8], schema_fingerprint: &str) -> PackageFixture {
    package_fixture_with_journeys(project, schema_fingerprint, JOURNEY_SOURCE)
}

fn package_fixture_with_journeys(
    project: &[u8],
    schema_fingerprint: &str,
    journey_source: &[u8],
) -> PackageFixture {
    package_fixture_with_modules(
        project,
        schema_fingerprint,
        journey_source,
        vec![PackageModuleSource {
            id: "fixture-core".to_owned(),
            path: "sources/modules/fixture-core.yaml".to_owned(),
            bytes: MODULE_SOURCE.to_vec(),
            assets: Vec::new(),
        }],
    )
}

fn package_fixture_with_modules(
    project: &[u8],
    schema_fingerprint: &str,
    journey_source: &[u8],
    modules: Vec<PackageModuleSource>,
) -> PackageFixture {
    let prepared = prepare_package(PackageBuildRequest {
        from_package_digest: None,
        compiler_source_revision: COMPILER_SOURCE_REVISION.to_owned(),
        schema_fingerprint: schema_fingerprint.to_owned(),
        project: PackageSourceFile {
            path: "sources/project.yaml".to_owned(),
            bytes: project.to_vec(),
        },
        modules,
        fixture_journeys: PackageSourceFile {
            path: FIXTURE_JOURNEYS_PATH.to_owned(),
            bytes: journey_source.to_vec(),
        },
        migration_plan: PackageMigrationPlanInput::InitialCompiledDdl,
    })
    .expect("fixture package prepares");
    let migration_plan = prepared
        .file_bytes()
        .get("database/migration-plan.json")
        .expect("prepared package includes migration plan")
        .clone();
    let root = tempfile::tempdir().expect("temporary package root creates");
    let directory = root
        .path()
        .canonicalize()
        .expect("temporary package root canonicalizes");
    let package_root = directory.join("package");
    let revision = prepared.package_digest().unwrap().to_owned();
    prepared
        .publish_to_directory(&package_root)
        .expect("Production package publishes");
    let package = load_package(
        &package_root,
        &PackageLoadContext {
            posture: registry_platform_config::Posture::Production,
        },
    )
    .expect("package closure rederives into VerifiedPackage");
    PackageFixture {
        _root: root,
        directory,
        package_root,
        revision,
        prepared,
        package,
        project: project.to_vec(),
        migration_plan,
    }
}

fn spatial_package_fixture(project: &[u8], schema_fingerprint: &str) -> PackageFixture {
    let source_revision = parse_project_yaml(project)
        .expect("spatial project fixture parses")
        .package
        .expect("spatial project declares its package identity")
        .source_revision;
    let prepared = prepare_package(PackageBuildRequest {
        from_package_digest: None,
        compiler_source_revision: source_revision,
        schema_fingerprint: schema_fingerprint.to_owned(),
        project: PackageSourceFile {
            path: "sources/project.yaml".to_owned(),
            bytes: project.to_vec(),
        },
        modules: vec![PackageModuleSource {
            id: "spatial-service-sites-core".to_owned(),
            path: "sources/modules/spatial-service-sites-core/module.yaml".to_owned(),
            bytes: SPATIAL_MODULE_SOURCE.to_vec(),
            assets: vec![PackageSourceFile {
                path: "sql/map-labels.sql".to_owned(),
                bytes: SPATIAL_MAP_LABELS_SQL.to_vec(),
            }],
        }],
        fixture_journeys: PackageSourceFile {
            path: FIXTURE_JOURNEYS_PATH.to_owned(),
            bytes: SPATIAL_JOURNEY_SOURCE.to_vec(),
        },
        migration_plan: PackageMigrationPlanInput::InitialCompiledDdl,
    })
    .expect("spatial package prepares");
    let migration_plan = prepared
        .file_bytes()
        .get("database/migration-plan.json")
        .expect("prepared package includes migration plan")
        .clone();
    let root = tempfile::tempdir().expect("temporary package root creates");
    let directory = root
        .path()
        .canonicalize()
        .expect("temporary package root canonicalizes");
    let package_root = directory.join("package");
    let revision = prepared.package_digest().unwrap().to_owned();
    prepared
        .publish_to_directory(&package_root)
        .expect("local spatial package publishes");
    let package = load_package(
        &package_root,
        &PackageLoadContext {
            posture: registry_platform_config::Posture::Development,
        },
    )
    .expect("spatial package closure rederives into VerifiedPackage");
    PackageFixture {
        _root: root,
        directory,
        package_root,
        revision,
        prepared,
        package,
        project: project.to_vec(),
        migration_plan,
    }
}

impl PackageFixture {
    fn write_runtime_config(&self, database: &TestDatabase, idp: &MockIdp) -> PathBuf {
        self.write_runtime_config_for_actor_kind(database, idp, "service")
    }

    /// The issuer asserts one actor kind for every token it signs.
    fn write_runtime_config_for_actor_kind(
        &self,
        database: &TestDatabase,
        idp: &MockIdp,
        actor_kind: &str,
    ) -> PathBuf {
        let secrets = self.directory.join("secrets");
        fs::create_dir_all(&secrets).expect("fixture secret root creates");
        write_private(&secrets.join("database-url"), b"unused-by-test-startup");
        write_private(&secrets.join("audit-key"), &[0x71; 32]);
        write_private(&secrets.join("cursor-key"), &[0x52; 32]);
        write_private(
            &secrets.join("oidc-jwks"),
            &serde_json::to_vec(&jwks_from_private_jwk(
                &PrivateJwk::parse(testing_fixtures::ED25519_PRIVATE_JWK)
                    .expect("test IdP key parses"),
            ))
            .expect("static JWKS serializes"),
        );
        let path = self.directory.join("runtime.yaml");
        let audit_path = secrets
            .with_file_name("audit")
            .join("audit.jsonl")
            .display()
            .to_string();
        fs::write(
            &path,
            format!(
                r#"apiVersion: id.registrystack.org/formats/breg/runtime/v1
kind: BRegRuntimeConfig
listener:
  bind: 127.0.0.1:9
  tlsTermination: loopback-plaintext
identity:
  environment: production
  instanceId: {INSTANCE_ID}
  databaseId: {DATABASE_ID}
secretProviders:
  file:
    root: {}
database:
  runtimeUrlRef: secret:file/database-url
  migrationUrlRef: secret:file/migration-database-url
  pool:
    maximumConnections: 8
    waitTimeoutMilliseconds: 2000
    createTimeoutMilliseconds: 2000
    recycleTimeoutMilliseconds: 2000
  roles:
    migration: {}
    runtime: {}
package:
  root: {}
authentication:
  oidc:
    issuers:
      primary:
        issuer: {}
        audience: {AUDIENCE}
        allowedAlgorithm: EdDSA
        accessTokenType: JWT
        scopeClaim: scope
        scopeSeparator: " "
        actorKind: {actor_kind}
        allowedClients: unrestricted
        maximumTokenLifetimeSeconds: 3600
        leewayMilliseconds: 60000
        jwksSource:
          type: static
          documentRef: secret:file/oidc-jwks
        jwksCache:
          cacheTtlSeconds: 60
          negativeCacheTtlSeconds: 1
          refreshCooldownSeconds: 1
          maximumDocumentBytes: 65536
          attemptTimeoutMilliseconds: 5000
          outageToleranceSeconds: 0
  authorityClaims:
    principal: registry_principal
    purpose: purpose
audit:
  hashKeyRef: secret:file/audit-key
  path: {audit_path}
  retentionDays: 90
cursor:
  secretRef: secret:file/cursor-key
  maximumAgeSeconds: 300
operationalTimeouts:
  httpRequestMilliseconds: 5000
  shutdownGraceMilliseconds: 3000
  recordLockMilliseconds: 2000
  migrationLockMilliseconds: 2000
  migrationStatementMilliseconds: 5000
"#,
                secrets.display(),
                database.migration_role.as_str(),
                database.runtime_role.as_str(),
                self.package_root.display(),
                idp.issuer(),
            ),
        )
        .expect("strict fixture runtime configuration writes");
        set_private_permissions(&path);
        path
    }

    fn write_spatial_runtime_config(&self, database: &TestDatabase, idp: &MockIdp) -> PathBuf {
        let secrets = self.directory.join("secrets");
        fs::create_dir_all(&secrets).expect("fixture secret root creates");
        write_private(&secrets.join("database-url"), b"unused-by-test-startup");
        write_private(&secrets.join("audit-key"), &[0x71; 32]);
        write_private(&secrets.join("cursor-key"), &[0x52; 32]);
        write_private(
            &secrets.join("oidc-jwks"),
            &serde_json::to_vec(&jwks_from_private_jwk(
                &PrivateJwk::parse(testing_fixtures::ED25519_PRIVATE_JWK)
                    .expect("test IdP key parses"),
            ))
            .expect("static JWKS serializes"),
        );
        let path = self.directory.join("runtime-spatial.yaml");
        let audit_path = secrets
            .with_file_name("audit-spatial")
            .join("audit.jsonl")
            .display()
            .to_string();
        fs::write(
            &path,
            format!(
                r#"apiVersion: id.registrystack.org/formats/breg/runtime/v1
kind: BRegRuntimeConfig
listener:
  bind: 127.0.0.1:9
  tlsTermination: loopback-plaintext
identity:
  environment: local
  instanceId: {QUICKSTART_INSTANCE_ID}
  databaseId: {QUICKSTART_DATABASE_ID}
secretProviders:
  file:
    root: {}
database:
  runtimeUrlRef: secret:file/database-url
  migrationUrlRef: secret:file/migration-database-url
  pool:
    maximumConnections: 8
    waitTimeoutMilliseconds: 2000
    createTimeoutMilliseconds: 2000
    recycleTimeoutMilliseconds: 2000
  roles:
    migration: {}
    runtime: {}
package:
  root: {}
authentication:
  oidc:
    issuers:
      primary:
        issuer: {}
        audience: {AUDIENCE}
        allowedAlgorithm: EdDSA
        accessTokenType: JWT
        scopeClaim: scope
        scopeSeparator: " "
        actorKind: service
        allowedClients: unrestricted
        maximumTokenLifetimeSeconds: 3600
        leewayMilliseconds: 60000
        jwksSource:
          type: static
          documentRef: secret:file/oidc-jwks
        jwksCache:
          cacheTtlSeconds: 60
          negativeCacheTtlSeconds: 1
          refreshCooldownSeconds: 1
          maximumDocumentBytes: 65536
          attemptTimeoutMilliseconds: 5000
          outageToleranceSeconds: 0
  authorityClaims:
    principal: registry_principal
    purpose: registry_purpose
audit:
  hashKeyRef: secret:file/audit-key
  path: {audit_path}
  retentionDays: 90
cursor:
  secretRef: secret:file/cursor-key
  maximumAgeSeconds: 300
operationalTimeouts:
  httpRequestMilliseconds: 5000
  shutdownGraceMilliseconds: 1000
  recordLockMilliseconds: 2000
  migrationLockMilliseconds: 2000
  migrationStatementMilliseconds: 5000
"#,
                secrets.display(),
                database.migration_role.as_str(),
                database.runtime_role.as_str(),
                self.package_root.display(),
                idp.issuer(),
            ),
        )
        .expect("strict spatial fixture runtime configuration writes");
        set_private_permissions(&path);
        path
    }
}

fn successful_tokens(idp: &MockIdp) -> Vec<String> {
    let mut tokens = (0..5)
        .map(|_| operator_token(idp, true))
        .collect::<Vec<_>>();
    tokens.push(operator_token(idp, false));
    tokens
}

fn successful_credential_bindings(
    suite: &registry_breg::fixtures::ValidatedFixtureJourneys,
    idp: &MockIdp,
) -> SchemaTestCredentialBindings {
    credential_bindings_for_tokens(
        suite,
        [
            (
                "widget-lifecycle",
                "create-widget",
                operator_token(idp, true),
            ),
            ("widget-lifecycle", "get-widget", operator_token(idp, true)),
            (
                "widget-lifecycle",
                "list-widgets",
                operator_token(idp, true),
            ),
            (
                "widget-lifecycle",
                "patch-widget",
                operator_token(idp, true),
            ),
            (
                "widget-lifecycle",
                "batch-create-widgets",
                operator_token(idp, true),
            ),
            (
                "widget-lifecycle",
                "concealed-without-purpose",
                operator_token(idp, false),
            ),
        ],
    )
}

fn spatial_credential_bindings(
    suite: &registry_breg::fixtures::ValidatedFixtureJourneys,
    idp: &MockIdp,
) -> SchemaTestCredentialBindings {
    SchemaTestCredentialBindings::new(
        suite,
        vec![
            SchemaTestCredentialBinding::bearer(
                "service-site-source-profile-smoke",
                "create-central-service-site",
                Zeroizing::new(spatial_admin_token(idp)),
            ),
            SchemaTestCredentialBinding::bearer(
                "service-site-source-profile-smoke",
                "create-null-geometry-service-site",
                Zeroizing::new(spatial_admin_token(idp)),
            ),
            SchemaTestCredentialBinding::bearer(
                "service-site-source-profile-smoke",
                "create-edge-service-site",
                Zeroizing::new(spatial_admin_token(idp)),
            ),
            SchemaTestCredentialBinding::bearer(
                "service-site-source-profile-smoke",
                "create-intersecting-service-area",
                Zeroizing::new(spatial_admin_token(idp)),
            ),
            SchemaTestCredentialBinding::bearer(
                "service-site-source-profile-smoke",
                "create-envelope-only-service-area",
                Zeroizing::new(spatial_admin_token(idp)),
            ),
            SchemaTestCredentialBinding::bearer(
                "service-site-source-profile-smoke",
                "area-map-reader-bbox-uses-geometry-intersection",
                Zeroizing::new(spatial_public_area_map_token(idp)),
            ),
            SchemaTestCredentialBinding::bearer(
                "service-site-source-profile-smoke",
                "public-map-reader-lists-public-point-fields",
                Zeroizing::new(spatial_public_map_token(idp)),
            ),
            SchemaTestCredentialBinding::bearer(
                "service-site-source-profile-smoke",
                "public-map-reader-bbox-finds-central-site",
                Zeroizing::new(spatial_public_map_token(idp)),
            ),
            SchemaTestCredentialBinding::bearer(
                "service-site-source-profile-smoke",
                "directory-reader-lists-without-geometry",
                Zeroizing::new(spatial_public_directory_token(idp)),
            ),
            SchemaTestCredentialBinding::bearer(
                "service-site-source-profile-smoke",
                "directory-reader-bbox-is-refused",
                Zeroizing::new(spatial_public_directory_token(idp)),
            ),
            SchemaTestCredentialBinding::bearer(
                "service-site-source-profile-smoke",
                "installation-client-sees-own-central-row",
                Zeroizing::new(spatial_map_token(idp)),
            ),
            SchemaTestCredentialBinding::bearer(
                "service-site-source-profile-smoke",
                "installation-client-cannot-see-other-installation-row",
                Zeroizing::new(spatial_map_token(idp)),
            ),
            SchemaTestCredentialBinding::bearer(
                "service-site-source-profile-smoke",
                "hidden-geometry-profile-gets-directory-fields",
                Zeroizing::new(spatial_directory_token(idp)),
            ),
            SchemaTestCredentialBinding::bearer(
                "service-site-source-profile-smoke",
                "get-only-profile-gets-site",
                Zeroizing::new(spatial_site_token(idp)),
            ),
            SchemaTestCredentialBinding::bearer(
                "service-site-source-profile-smoke",
                "admin-refuses-coordinate-outside-authored-bounds",
                Zeroizing::new(spatial_admin_token(idp)),
            ),
        ],
    )
    .expect("spatial credential bindings match validated journeys")
}

fn overprivileged_credential_bindings(
    suite: &registry_breg::fixtures::ValidatedFixtureJourneys,
    idp: &MockIdp,
) -> SchemaTestCredentialBindings {
    let mut overprivileged = json!({
        "aud": AUDIENCE,
        "registry_actor_kind": "service",
        "registry_principal": "fixture-operator",
        "jurisdiction": "zone-a",
        "purpose": "case-management",
        "scope": "registry-admin"
    });
    credential_bindings_for_tokens(
        suite,
        [
            (
                "widget-lifecycle",
                "create-widget",
                idp.mint_token(overprivileged.take()),
            ),
            ("widget-lifecycle", "get-widget", operator_token(idp, true)),
            (
                "widget-lifecycle",
                "list-widgets",
                operator_token(idp, true),
            ),
            (
                "widget-lifecycle",
                "patch-widget",
                operator_token(idp, true),
            ),
            (
                "widget-lifecycle",
                "batch-create-widgets",
                operator_token(idp, true),
            ),
            (
                "widget-lifecycle",
                "concealed-without-purpose",
                operator_token(idp, false),
            ),
        ],
    )
}

fn terminal_failure_credential_bindings(
    suite: &registry_breg::fixtures::ValidatedFixtureJourneys,
    idp: &MockIdp,
) -> SchemaTestCredentialBindings {
    credential_bindings_for_tokens(
        suite,
        [
            (
                "terminal-failure",
                "create-terminal-record",
                operator_token(idp, true),
            ),
            (
                "terminal-failure",
                "duplicate-terminal-record",
                operator_token(idp, true),
            ),
        ],
    )
}

fn credential_bindings_for_tokens<const N: usize>(
    suite: &registry_breg::fixtures::ValidatedFixtureJourneys,
    tokens: [(&'static str, &'static str, String); N],
) -> SchemaTestCredentialBindings {
    SchemaTestCredentialBindings::new(
        suite,
        tokens
            .into_iter()
            .map(|(journey, step, token)| {
                SchemaTestCredentialBinding::bearer(journey, step, Zeroizing::new(token))
            })
            .collect(),
    )
    .expect("credential bindings match validated journeys")
}

fn operator_token(idp: &MockIdp, purpose: bool) -> String {
    let mut claims = json!({
        "aud": AUDIENCE,
        "registry_actor_kind": "service",
        "registry_principal": "fixture-operator",
        "jurisdiction": "zone-a",
        "scope": "fixture:write",
    });
    if purpose {
        claims["purpose"] = json!("case-management");
    }
    idp.mint_token(claims)
}

fn spatial_admin_token(idp: &MockIdp) -> String {
    idp.mint_token(json!({
        "aud": AUDIENCE,
        "registry_actor_kind": "service",
        "registry_principal": "synthetic-service-site-admin",
        "registry_purpose": "service-site-administration",
        "scope": "service-sites:seed",
    }))
}

fn spatial_map_token(idp: &MockIdp) -> String {
    idp.mint_token(json!({
        "aud": AUDIENCE,
        "registry_actor_kind": "service",
        "registry_principal": "synthetic-qgis-installation",
        "registry_purpose": "service-site-map",
        "scope": "service-sites:map:read",
        "service_zones": "central",
    }))
}

fn spatial_public_map_token(idp: &MockIdp) -> String {
    idp.mint_token(json!({
        "aud": AUDIENCE,
        "registry_actor_kind": "service",
        "registry_principal": "synthetic-public-map",
        "registry_purpose": "service-site-public-map",
        "scope": "service-sites:public:read",
    }))
}

fn spatial_public_area_map_token(idp: &MockIdp) -> String {
    idp.mint_token(json!({
        "aud": AUDIENCE,
        "registry_actor_kind": "service",
        "registry_principal": "synthetic-public-area-map",
        "registry_purpose": "service-area-public-map",
        "scope": "service-areas:public:read",
    }))
}

fn spatial_public_directory_token(idp: &MockIdp) -> String {
    idp.mint_token(json!({
        "aud": AUDIENCE,
        "registry_actor_kind": "service",
        "registry_principal": "synthetic-public-directory",
        "registry_purpose": "service-site-public-directory",
        "scope": "service-sites:public:read",
    }))
}

fn spatial_directory_token(idp: &MockIdp) -> String {
    idp.mint_token(json!({
        "aud": AUDIENCE,
        "registry_actor_kind": "service",
        "registry_principal": "synthetic-directory-reader",
        "registry_purpose": "service-site-directory",
        "scope": "service-sites:directory:read",
    }))
}

fn spatial_site_token(idp: &MockIdp) -> String {
    idp.mint_token(json!({
        "aud": AUDIENCE,
        "registry_actor_kind": "service",
        "registry_principal": "synthetic-site-reader",
        "registry_purpose": "service-site-map",
        "scope": "service-sites:site:read",
    }))
}

async fn measure_compiled_schema_fingerprint(registry: &registry_breg::CompiledRegistry) -> String {
    let database = TestDatabase::create(2).await;
    if registry.ddl().requires_btree_gist {
        database
            .admin
            .batch_execute("CREATE EXTENSION btree_gist")
            .await
            .expect("administrator provisions temporal exclusion prerequisites");
    }
    database.provision_policy_roles(registry).await;
    let (migration, migration_task) = database.connect_migration().await;
    let expected_catalog = ExpectedManagedCatalog::compiled(registry);
    install_compiled_schema(&migration, registry, &database.runtime_role)
        .await
        .expect("administrator installs candidate schema for fingerprinting");
    let fingerprint =
        managed_schema_fingerprint(&migration, &database.runtime_role, &expected_catalog)
            .await
            .expect("candidate schema fingerprint computes");
    drop(migration);
    migration_task.abort();
    database.cleanup().await;
    fingerprint
}

async fn measure_spatial_compiled_schema_fingerprint(
    registry: &registry_breg::CompiledRegistry,
) -> String {
    let database = TestDatabase::create(2).await;
    let bbox_role = provision_postgis_prerequisites(
        &database.admin,
        &database.migration_role,
        &database.runtime_role,
    )
    .await
    .expect("administrator provisions PostGIS prerequisites");
    database.provision_policy_roles(registry).await;
    let (migration, migration_task) = database.connect_migration().await;
    let expected_catalog = ExpectedManagedCatalog::compiled(registry);
    install_compiled_schema(&migration, registry, &database.runtime_role)
        .await
        .expect("administrator installs spatial candidate schema for fingerprinting");
    let fingerprint =
        managed_schema_fingerprint(&migration, &database.runtime_role, &expected_catalog)
            .await
            .expect("spatial candidate schema fingerprint computes");
    drop(migration);
    migration_task.abort();
    cleanup_bbox_role(&database, &bbox_role).await;
    database.cleanup().await;
    fingerprint
}

async fn cleanup_spatial_prerequisites(database: &TestDatabase) {
    let bbox_role = spatial_bbox_role(&database.runtime_role);
    cleanup_bbox_role(database, &bbox_role).await;
}

async fn cleanup_bbox_role(
    database: &TestDatabase,
    bbox_role: &registry_breg::postgres::SqlIdentifier,
) {
    database
        .admin
        .batch_execute(&format!(
            "DROP OWNED BY {};
             REVOKE {} FROM {};
             DROP ROLE IF EXISTS {};",
            quote_identifier(bbox_role.as_str()),
            quote_identifier(bbox_role.as_str()),
            quote_identifier(database.migration_role.as_str()),
            quote_identifier(bbox_role.as_str()),
        ))
        .await
        .expect("spatial bbox role cleanup succeeds");
}

fn quote_identifier(value: &str) -> String {
    format!("\"{}\"", value.replace('"', "\"\""))
}

fn write_private(path: &Path, bytes: &[u8]) {
    fs::write(path, bytes).expect("private fixture file writes");
    set_private_permissions(path);
}

fn set_private_permissions(path: &Path) {
    use std::os::unix::fs::PermissionsExt as _;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
        .expect("private fixture permissions set");
}

fn compiled_fixture() -> (registry_breg::CompiledRegistry, Vec<u8>) {
    let module = parse_module_yaml(MODULE_SOURCE).expect("module fixture parses");
    let project_source = String::from_utf8(PROJECT_TEMPLATE.to_vec())
        .expect("project fixture is UTF-8")
        .replace("MODULE_DIGEST", &module_digest(&module))
        .replace(
            "canonicalBaseIri: https://fixture.invalid",
            "canonicalBaseIri: https://fixture.example.test",
        )
        .into_bytes();
    let project = parse_project_yaml(&project_source).expect("project fixture parses");
    let registry = compile_project(&project, &[module], CompileProfile::Production)
        .expect("fixture project compiles in Production");
    (registry, project_source)
}

/// The fixture project with a declared `compare` constraint the `operator`
/// profile reads in full, and a `write-only-end` profile that writes both
/// compared fields but cannot read `valid-to`, so the runtime names the
/// constraint to the first profile only.
fn compiled_compare_constraint_fixture() -> (registry_breg::CompiledRegistry, Vec<u8>) {
    let module = parse_module_yaml(MODULE_SOURCE).expect("module fixture parses");
    let fields = "jurisdiction, label, note, quantity";
    let mut project_source = String::from_utf8(compiled_fixture().1)
        .expect("project fixture is UTF-8")
        .replacen(
            "      - {id: quantity, type: int64, required: true, classification: public}\n",
            "      - {id: quantity, type: int64, required: true, classification: public}\n      - {id: valid-from, type: int64, classification: public}\n      - {id: valid-to, type: int64, classification: public}\n",
            1,
        )
        .replacen(
            "      - {type: unique, fields: [label]}\n",
            "      - {type: unique, fields: [label]}\n      - {id: chronological, type: compare, left: valid-from, operator: less-than-or-equal, right: valid-to}\n",
            1,
        )
        .replacen(
            &format!("          readableFields: [{fields}]\n          writableFields: [{fields}]\n"),
            &format!("          readableFields: [{fields}, valid-from, valid-to]\n          writableFields: [{fields}, valid-from, valid-to]\n"),
            1,
        );
    let write_only_end = format!(
        "  write-only-end:\n    principalClaim: registry_principal\n    requiredScopes: [fixture:write]\n    requiredPurposes: [case-management]\n    permissions:\n      records:\n        - recordType: widget\n          operations: [create]\n          readableFields: [{fields}, valid-from]\n          writableFields: [{fields}, valid-from, valid-to]\n          rowBoundaries:\n            - {{field: jurisdiction, claim: jurisdiction, operator: equals}}\n"
    );
    assert!(
        project_source.contains("right: valid-to}")
            && project_source.contains(
                "writableFields: [jurisdiction, label, note, quantity, valid-from, valid-to]"
            ),
        "fixture declares the compare constraint and grants both compared fields"
    );
    project_source.push_str(&write_only_end);
    let project_source = project_source.into_bytes();
    let project = parse_project_yaml(&project_source).expect("constraint project fixture parses");
    let registry = compile_project(&project, &[module], CompileProfile::Production)
        .expect("constraint fixture project compiles in Production");
    (registry, project_source)
}

fn compiled_import_fixture() -> (registry_breg::CompiledRegistry, Vec<u8>, Vec<u8>) {
    let module = parse_module_yaml(MODULE_SOURCE).expect("import module fixture parses");
    let project_with_import = String::from_utf8(PROJECT_TEMPLATE.to_vec())
        .expect("project fixture is UTF-8")
        .replace(
            "canonicalBaseIri: https://fixture.invalid",
            "canonicalBaseIri: https://fixture.example.test",
        )
        .replace(
            "operations: [create, get, list, patch, batch]",
            "operations: [create, get, list, patch, import]",
        );
    assert!(
        project_with_import.contains("operations: [create, get, list, patch, import]"),
        "fixture grants Import explicitly"
    );
    let project_source = project_with_import
        .replace("MODULE_DIGEST", &module_digest(&module))
        .into_bytes();
    let project = parse_project_yaml(&project_source).expect("import project fixture parses");
    let registry = compile_project(&project, &[module], CompileProfile::Production)
        .expect("import fixture project compiles in Production");
    (registry, project_source, MODULE_SOURCE.to_vec())
}

fn compiled_spatial_fixture() -> (registry_breg::CompiledRegistry, Vec<u8>) {
    let module = parse_module_yaml(SPATIAL_MODULE_SOURCE).expect("spatial module fixture parses");
    let assets = vec![ModuleAssetSource {
        module: Some("spatial-service-sites-core".to_owned()),
        path: "sql/map-labels.sql".to_owned(),
        bytes: SPATIAL_MAP_LABELS_SQL.to_vec(),
    }];
    let project_source = SPATIAL_PROJECT_SOURCE.to_vec();
    let project = parse_project_yaml(&project_source).expect("spatial project fixture parses");
    let registry =
        compile_project_with_assets(&project, &[module], &assets, CompileProfile::Production)
            .expect("spatial fixture project compiles in Production");
    (registry, project_source)
}
