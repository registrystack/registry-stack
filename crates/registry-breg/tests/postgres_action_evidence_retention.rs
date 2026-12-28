// SPDX-License-Identifier: Apache-2.0
#![cfg(all(feature = "postgres-test", feature = "tooling"))]

#[path = "support/maintenance_cli.rs"]
mod maintenance_cli;
#[path = "support/postgres_harness.rs"]
#[allow(dead_code)]
mod postgres_harness;

use postgres_harness::TestDatabase;
use registry_breg::{
    action_evidence_maintenance::ActionEvidenceRetentionOperatorService,
    compiler::{compile_project_with_assets, CompileProfile},
    contract::{parse_project_yaml, ModuleAssetSource},
    mutation::MutationError,
    postgres::{
        initialize_compiled_registry_state_for_test, install_compiled_schema, ConnectionConfig,
        ExpectedManagedCatalog, ExpectedRegistryIdentity, RegistryLockKey,
        RegistryStateTestIdentity,
    },
    CompiledRegistry,
};
use serde_json::{json, Value};
use std::{sync::Arc, time::Duration};

const PACKAGE: &str = "farmer-landholding-evidence";
fn registry() -> CompiledRegistry {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/breg/acceptance/farmer-landholding-evidence");
    let project = parse_project_yaml(&std::fs::read(root.join("registry.yaml")).unwrap()).unwrap();
    let assets = [
        "scripts/register-landholding.rhai",
        "scripts/check-procedure.rhai",
        "evidence/farmer-contracts.json",
    ]
    .map(|path| ModuleAssetSource {
        module: None,
        path: path.into(),
        bytes: std::fs::read(root.join(path)).unwrap(),
    });
    compile_project_with_assets(&project, &[], &assets, CompileProfile::Authoring).unwrap()
}

async fn install(
    database: &TestDatabase,
    database_name: Option<&str>,
    registry: &CompiledRegistry,
    runtime_role: &registry_breg::postgres::SqlIdentifier,
    identity: &str,
) -> ExpectedRegistryIdentity {
    database.provision_policy_roles(registry).await;
    let (client, task) = match database_name {
        Some(name) => database.connect_migration_to(name).await,
        None => database.connect_migration().await,
    };
    install_compiled_schema(&client, registry, runtime_role)
        .await
        .unwrap();
    let expected = initialize_compiled_registry_state_for_test(
        &client,
        runtime_role,
        registry,
        RegistryStateTestIdentity {
            package_id: PACKAGE,
            database_id: identity,
            label: "retention-1",
        },
    )
    .await
    .unwrap();
    drop(client);
    task.abort();
    expected
}

fn service(
    database: &TestDatabase,
    registry: &CompiledRegistry,
    expected: &ExpectedRegistryIdentity,
    connection: ConnectionConfig,
) -> Arc<ActionEvidenceRetentionOperatorService> {
    Arc::new(ActionEvidenceRetentionOperatorService::new_for_test(
        expected.clone(),
        ExpectedManagedCatalog::compiled(registry),
        RegistryLockKey::derive(PACKAGE).unwrap(),
        connection,
        database.migration_role.clone(),
        database.runtime_role.clone(),
        database.audit(
            registry_platform_audit::AuditProfile::production_from_secret_bytes(
                vec![0x5e; 32].into(),
            )
            .unwrap(),
        ),
    ))
}

/// Every erasure is one request entry naming its threshold, answered under
/// its correlation: `outcomes` lists each answer's outcome and erased count.
fn assert_retention_audited(database: &TestDatabase, outcomes: &[(&str, Option<u64>)]) {
    let entries = database
        .audit_entries()
        .into_iter()
        .filter(|entry| entry["schema"] == "breg-evidence-retention-audit/v2")
        .collect::<Vec<_>>();
    assert_eq!(entries.len(), outcomes.len() * 2, "{entries:?}");
    for (pair, (outcome, erased)) in entries.chunks(2).zip(outcomes) {
        for entry in pair {
            let record = &entry["record"];
            assert!(
                record.get("packageRevision").is_none(),
                "activation UUID must not masquerade as a package digest"
            );
            assert!(uuid::Uuid::parse_str(
                record["activationId"]
                    .as_str()
                    .expect("activationId is present")
            )
            .is_ok());
        }
        assert_eq!(pair[0]["phase"], "request");
        assert_eq!(pair[1]["phase"], "response");
        assert_eq!(pair[0]["correlation"], pair[1]["correlation"]);
        assert!(pair[0]["record"]["before"].is_string());
        assert_eq!(pair[1]["record"]["before"], pair[0]["record"]["before"]);
        assert_eq!(pair[1]["record"]["outcome"], *outcome);
        assert_eq!(
            pair[1]["record"]
                .get("erased")
                .and_then(serde_json::Value::as_u64),
            *erased
        );
    }
}

async fn sentinel(database: &TestDatabase) {
    database.admin.batch_execute("INSERT INTO registry_internal.registry_idempotency
        (key_reference,binding_reference,result_kind,result_count,response_status,response_body,response_headers,
         caller_issuer, caller_subject, key_scope, idempotency_key, receipt_expires_at)
        VALUES ('retention-test','retention-binding','immediate_action',0,200,'{}','{}',
         'urn:test:issuer', 'test-subject', 'mutation', 'retention-test', transaction_timestamp() + interval '7 days');
        INSERT INTO registry_internal.registry_immediate_action_applications
        (key_reference,binding_reference,application_id,action_id,action_contract_fingerprint,package_revision,principal_reference,result_count)
        VALUES ('retention-test','retention-binding','00000000-0000-4000-8000-000000000001','check-procedure',
        'sha256:1111111111111111111111111111111111111111111111111111111111111111','retention-1','synthetic-principal',0);
        INSERT INTO registry_internal.registry_action_evidence_uses
        (application_id,ordinal,retained,created_at,expires_at) VALUES
        ('00000000-0000-4000-8000-000000000001',0,'{\"synthetic\":\"retained-sentinel\"}',
        CURRENT_TIMESTAMP-INTERVAL '2 days',CURRENT_TIMESTAMP-INTERVAL '1 day');").await.unwrap();
}
async fn count(database: &TestDatabase) -> i64 {
    database
        .admin
        .query_one(
            "SELECT count(*) FROM registry_internal.registry_action_evidence_uses",
            &[],
        )
        .await
        .unwrap()
        .get(0)
}

async fn proposal_sentinel(database: &TestDatabase) {
    database.admin.batch_execute("INSERT INTO registry_internal.registry_proposal_state
        (action_id,proposal_id,owner_reference,state,submission_version,workflow_revision)
        VALUES ('synthetic-action','00000000-0000-4000-8000-000000000002','synthetic-owner','applied',1,2);
        INSERT INTO registry_internal.registry_proposal_submissions
        (action_id,proposal_id,submission_version,input_revision,contract_fingerprint,effect_digest,snapshot)
        VALUES ('synthetic-action','00000000-0000-4000-8000-000000000002',1,1,
        'sha256:1111111111111111111111111111111111111111111111111111111111111111',
        'sha256:2222222222222222222222222222222222222222222222222222222222222222','{}');
        INSERT INTO registry_internal.registry_proposal_applications
        (action_id,proposal_id,submission_version,application_id,effect_digest,applied_by,applied_at)
        VALUES ('synthetic-action','00000000-0000-4000-8000-000000000002',1,
        '00000000-0000-4000-8000-000000000003',
        'sha256:2222222222222222222222222222222222222222222222222222222222222222',
        'synthetic-applier',CURRENT_TIMESTAMP-INTERVAL '2 days');
        INSERT INTO registry_internal.registry_proposal_evidence_uses
        (application_id,ordinal,retained,created_at,expires_at) VALUES
        ('00000000-0000-4000-8000-000000000003',0,'{\"synthetic\":\"expired\"}',
        CURRENT_TIMESTAMP-INTERVAL '2 days',CURRENT_TIMESTAMP-INTERVAL '1 day'),
        ('00000000-0000-4000-8000-000000000003',1,'{\"synthetic\":\"live\"}',
        CURRENT_TIMESTAMP,CURRENT_TIMESTAMP+INTERVAL '1 day');").await.unwrap();
}

#[tokio::test]
async fn expired_proposal_evidence_erases_only_retained_uses() {
    let database = TestDatabase::create(1).await;
    let registry = registry();
    let expected = install(
        &database,
        None,
        &registry,
        &database.runtime_role,
        "proposal-retention",
    )
    .await;
    proposal_sentinel(&database).await;
    let operator = service(
        &database,
        &registry,
        &expected,
        database.migration_config.clone(),
    );
    // The erasure's commit is refused after every statement succeeded, so
    // its outcome is read back from the database: nothing was erased.
    database
        .admin
        .batch_execute(
            "CREATE OR REPLACE FUNCTION public.test_refuse_evidence_commit()
               RETURNS trigger LANGUAGE plpgsql AS $$
             BEGIN RAISE EXCEPTION 'test refuses this erasure commit'; END $$;
             GRANT EXECUTE ON FUNCTION public.test_refuse_evidence_commit() TO PUBLIC;
             CREATE CONSTRAINT TRIGGER test_refuse_evidence_commit
               AFTER DELETE ON registry_internal.registry_proposal_evidence_uses
               DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
               EXECUTE FUNCTION public.test_refuse_evidence_commit();",
        )
        .await
        .unwrap();
    assert!(matches!(
        operator.erase_expired(cutoff()).await,
        Err(MutationError::Unavailable)
    ));
    database
        .admin
        .batch_execute(
            "DROP TRIGGER test_refuse_evidence_commit
               ON registry_internal.registry_proposal_evidence_uses;
             DROP FUNCTION public.test_refuse_evidence_commit();",
        )
        .await
        .unwrap();
    assert_eq!(operator.erase_expired(cutoff()).await.unwrap(), 1);
    let remaining = database
        .admin
        .query_one(
            "SELECT
           (SELECT count(*) FROM registry_internal.registry_proposal_evidence_uses),
           (SELECT count(*) FROM registry_internal.registry_proposal_applications),
           (SELECT retained FROM registry_internal.registry_proposal_evidence_uses),
           (SELECT effect_digest FROM registry_internal.registry_proposal_submissions),
           (SELECT effect_digest FROM registry_internal.registry_proposal_applications)",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(remaining.get::<_, i64>(0), 1);
    assert_eq!(remaining.get::<_, i64>(1), 1);
    assert_eq!(
        remaining.get::<_, serde_json::Value>(2),
        serde_json::json!({"synthetic":"live"})
    );
    let expected_digest = "sha256:2222222222222222222222222222222222222222222222222222222222222222";
    assert_eq!(remaining.get::<_, String>(3), expected_digest);
    assert_eq!(remaining.get::<_, String>(4), expected_digest);
    assert_eq!(operator.erase_expired(cutoff()).await.unwrap(), 0);
    assert_retention_audited(
        &database,
        &[("failed", None), ("erased", Some(1)), ("erased", Some(0))],
    );
    drop(operator);
    database.assert_every_audit_request_answered_once();
    database.cleanup().await;
}
/// Begin a transaction on its own connection that deletes the expired
/// sentinel without committing, as an erasure whose COMMIT is still in
/// flight. Returns the client, its connection task and its transaction id.
async fn delete_in_open_transaction(
    database: &TestDatabase,
) -> (tokio_postgres::Client, tokio::task::JoinHandle<()>, String) {
    let (client, task) = database.connect_admin().await;
    client.batch_execute("BEGIN").await.unwrap();
    let transaction_id: String = client
        .query_one("SELECT pg_current_xact_id()::text", &[])
        .await
        .unwrap()
        .get(0);
    client
        .execute(
            "DELETE FROM registry_internal.registry_action_evidence_uses
              WHERE expires_at <= $1",
            &[&cutoff()],
        )
        .await
        .unwrap();
    (client, task, transaction_id)
}

/// Threat: an erasure whose COMMIT returned an error is recorded with an
/// outcome the database does not hold. A plain read does not wait for a
/// commit still in flight, and "the rows are gone" does not prove that this
/// erasure removed them. Enforcement: the read-back waits on the rows under
/// a lock timeout, then answers from the erasure's own transaction status,
/// and answers unfinished whenever it cannot prove the outcome.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unacknowledged_erasure_is_read_back_from_its_own_transaction() {
    let database = TestDatabase::create(1).await;
    let registry = registry();
    let expected = install(
        &database,
        None,
        &registry,
        &database.runtime_role,
        "retention-read-back",
    )
    .await;
    let operator = service(
        &database,
        &registry,
        &expected,
        database.migration_config.clone(),
    );

    // A commit still in flight at read-back is waited for, and answered
    // committed once it lands.
    sentinel(&database).await;
    let (client, task, transaction_id) = delete_in_open_transaction(&database).await;
    let reader = Arc::clone(&operator);
    let read_back = {
        let transaction_id = transaction_id.clone();
        tokio::spawn(async move {
            reader
                .read_back_erasure_for_test(&transaction_id, cutoff())
                .await
        })
    };
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        !read_back.is_finished(),
        "the read-back waits for the commit"
    );
    client.batch_execute("COMMIT").await.unwrap();
    assert_eq!(read_back.await.unwrap(), "erased");
    assert_eq!(count(&database).await, 0);
    drop(client);
    task.abort();

    // One still in flight that rolls back leaves the rows, and is failed.
    database
        .admin
        .batch_execute(
            "DELETE FROM registry_internal.registry_immediate_action_applications;
             DELETE FROM registry_internal.registry_idempotency;",
        )
        .await
        .unwrap();
    sentinel(&database).await;
    let (client, task, transaction_id) = delete_in_open_transaction(&database).await;
    let reader = Arc::clone(&operator);
    let read_back = tokio::spawn(async move {
        reader
            .read_back_erasure_for_test(&transaction_id, cutoff())
            .await
    });
    tokio::time::sleep(Duration::from_millis(300)).await;
    client.batch_execute("ROLLBACK").await.unwrap();
    assert_eq!(read_back.await.unwrap(), "failed");
    assert_eq!(count(&database).await, 1);
    drop(client);
    task.abort();

    // Another writer's committed erasure is not this one's: the rows are
    // gone, but this erasure rolled back, so it is failed.
    let (client, task, ours) = delete_in_open_transaction(&database).await;
    client.batch_execute("ROLLBACK").await.unwrap();
    drop(client);
    task.abort();
    let (client, task, _) = delete_in_open_transaction(&database).await;
    client.batch_execute("COMMIT").await.unwrap();
    drop(client);
    task.abort();
    assert_eq!(count(&database).await, 0);
    assert_eq!(
        operator.read_back_erasure_for_test(&ours, cutoff()).await,
        "failed"
    );

    // A commit that outlasts the lock timeout is unfinished, never failed.
    database
        .admin
        .batch_execute(
            "DELETE FROM registry_internal.registry_immediate_action_applications;
             DELETE FROM registry_internal.registry_idempotency;",
        )
        .await
        .unwrap();
    sentinel(&database).await;
    let (client, task, transaction_id) = delete_in_open_transaction(&database).await;
    assert_eq!(
        operator
            .read_back_erasure_for_test(&transaction_id, cutoff())
            .await,
        "unfinished"
    );
    client.batch_execute("ROLLBACK").await.unwrap();
    drop(client);
    task.abort();
    assert_eq!(count(&database).await, 1);

    // A committed status without its effect, as after a failover to a
    // standby that never received the COMMIT and reused the id, is
    // unfinished: the expired rows are still there.
    let (client, task) = database.connect_admin().await;
    let committed_elsewhere: String = client
        .query_one("SELECT pg_current_xact_id()::text", &[])
        .await
        .unwrap()
        .get(0);
    drop(client);
    task.abort();
    assert_eq!(
        operator
            .read_back_erasure_for_test(&committed_elsewhere, cutoff())
            .await,
        "unfinished"
    );
    assert_eq!(count(&database).await, 1);

    drop(operator);
    database.cleanup().await;
}

fn cutoff() -> chrono::DateTime<chrono::Utc> {
    chrono::Utc::now() - chrono::Duration::seconds(1)
}

async fn retained_rows(database: &TestDatabase) -> Value {
    database
        .admin
        .query_one(
            "SELECT jsonb_build_object(
                'actions', (SELECT jsonb_agg(a ORDER BY ordinal)
                              FROM registry_internal.registry_action_evidence_uses a),
                'proposals', (SELECT jsonb_agg(p ORDER BY ordinal)
                                FROM registry_internal.registry_proposal_evidence_uses p),
                'receipts', (SELECT jsonb_object_agg(key_reference, r)
                               FROM registry_internal.registry_idempotency r))",
            &[],
        )
        .await
        .unwrap()
        .get(0)
}

async fn preview_then_apply(group: &str, audit_schema: &str, erased: u64) -> (Value, Value) {
    use maintenance_cli::{
        assert_applied_matches_preview, assert_json_fields, ConfiguredBregctl,
        MaintenanceCliFixture, MaintenanceCommand, ORDINARY_PREVIEW_NOTICE,
    };
    use std::ffi::OsStr;

    let configured = ConfiguredBregctl::from_env();
    let database = TestDatabase::create(2).await;
    let cli = MaintenanceCliFixture::new(group, configured, &database);
    let source = include_bytes!("../../../products/breg/examples/minimal/registry.yaml");
    let project = parse_project_yaml(source).unwrap();
    let compiled =
        registry_breg::compile_project(&project, &[], CompileProfile::Production).unwrap();
    let (migration, task) = database.connect_migration().await;
    database.provision_policy_roles(&compiled).await;
    let expected = cli
        .activate_package(
            &migration,
            &compiled,
            &project.package.as_ref().unwrap().source_revision,
            source,
        )
        .await;
    drop(migration);
    task.abort();

    sentinel(&database).await;
    proposal_sentinel(&database).await;
    // Both commands must include the exact cutoff. The Action's receipt and
    // the second Proposal use are still inside their retention windows.
    let boundary: chrono::DateTime<chrono::Utc> = database
        .admin
        .query_one(
            "INSERT INTO registry_internal.registry_idempotency
                (key_reference, binding_reference, result_kind, result_count, response_status,
                 response_body, response_headers, caller_issuer, caller_subject, key_scope,
                 idempotency_key, created_at, receipt_expires_at)
             SELECT 'expired-reference', 'expired-binding', 'immediate_action', 0, 200,
                    '{}', '{}', 'urn:test:issuer', 'test-subject', 'mutation',
                    'expired-key', expires_at - INTERVAL '7 days', expires_at
               FROM registry_internal.registry_proposal_evidence_uses WHERE ordinal = 0
             RETURNING receipt_expires_at",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    let cutoff = boundary.to_rfc3339();
    let before = retained_rows(&database).await;
    let absent_dir = cli.absent_path("absent-audit");
    let config = cli.write_runtime_config("preview.yaml", &expected.package_digest, &absent_dir);
    let command = MaintenanceCommand {
        subcommand: &[group, "erase-expired"],
        runtime_config: &config,
        extra_args: &[OsStr::new("--before"), OsStr::new(&cutoff)],
        forbidden: &["retained-sentinel", "test-subject", "expired-key"],
    };
    let preview = cli.run_json_ok(&command, false, group).await;
    assert_json_fields(group, &preview, &[("erased", json!(erased))]);
    assert!(
        !absent_dir.exists(),
        "{group} JSON preview created an audit directory"
    );
    assert!(
        retained_rows(&database).await == before,
        "{group} JSON preview changed rows"
    );

    let (config, mut companion) = cli
        .prepare_occupied_companion(
            "audit",
            "runtime.yaml",
            &expected.package_digest,
            "breg-test-prior-audit/v1",
            "prior-companion-entry",
        )
        .await;
    let command = MaintenanceCommand {
        runtime_config: &config,
        ..command
    };
    let text = cli
        .run_text_preview(&command, ORDINARY_PREVIEW_NOTICE, group)
        .await;
    let count = erased.to_string();
    assert!(text.split_whitespace().any(|word| word == count));
    assert!(!text.starts_with("Erased") && !text.starts_with("Dropped"));
    companion.assert_unchanged(group);
    assert!(
        retained_rows(&database).await == before,
        "{group} human preview changed rows"
    );

    companion.unlock();
    let applied = cli.run_json_ok(&command, true, group).await;
    assert_applied_matches_preview(group, &preview, &applied);
    let (_, response) = companion.read_appended_pair(&cli, group, audit_schema, command.forbidden);
    assert_json_fields(
        group,
        &response,
        &[("outcome", json!("erased")), ("erased", json!(erased))],
    );
    let after = retained_rows(&database).await;
    database.cleanup().await;
    (before, after)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires the source-built BREG_TEST_BREGCTL_BINARY supplied by the PostgreSQL runner"]
async fn evidence_retention_previews_then_applies_through_configured_bregctl() {
    let (before, after) = preview_then_apply(
        "evidence-retention",
        registry_breg::action_evidence_maintenance::EVIDENCE_RETENTION_AUDIT_SCHEMA,
        2,
    )
    .await;
    assert!(after["actions"].is_null());
    assert!(after["proposals"] == json!([before["proposals"][1]]));
    assert!(
        after["receipts"] == before["receipts"],
        "Evidence erasure changed receipts"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires the source-built BREG_TEST_BREGCTL_BINARY supplied by the PostgreSQL runner"]
async fn idempotency_retention_previews_then_applies_through_configured_bregctl() {
    let (before, after) = preview_then_apply(
        "idempotency-retention",
        registry_breg::idempotency_retention::IDEMPOTENCY_RETENTION_AUDIT_SCHEMA,
        1,
    )
    .await;
    assert!(after["actions"] == before["actions"] && after["proposals"] == before["proposals"]);
    assert!(after["receipts"]["retention-test"] == before["receipts"]["retention-test"]);
    let spent = &after["receipts"]["expired-reference"];
    assert!(spent["receipt_dropped_at"].is_string());
    for field in [
        "response_body",
        "caller_issuer",
        "caller_subject",
        "idempotency_key",
    ] {
        assert!(spent[field].is_null(), "expired receipt retained {field}");
    }
    for field in [
        "binding_reference",
        "key_scope",
        "result_kind",
        "created_at",
        "receipt_expires_at",
    ] {
        assert!(
            spent[field] == before["receipts"]["expired-reference"][field],
            "spent key changed {field}"
        );
    }
}

#[tokio::test]
async fn retention_refuses_misbound_database_with_identical_roles_and_catalog_drift() {
    let original = TestDatabase::create(1).await;
    let other = TestDatabase::create(1).await;
    let registry = registry();
    let expected = install(
        &original,
        None,
        &registry,
        &original.runtime_role,
        "intended",
    )
    .await;
    let name: String = other
        .admin
        .query_one("SELECT current_database()", &[])
        .await
        .unwrap()
        .get(0);
    other
        .admin
        .batch_execute(&format!(
            "GRANT CONNECT ON DATABASE \"{name}\" TO \"{}\", \"{}\";",
            original.migration_role.as_str(),
            original.runtime_role.as_str()
        ))
        .await
        .unwrap();
    for schema in [
        "registry_internal",
        "registry_data",
        "registry_source",
        "registry_derived",
        "registry_context",
    ] {
        other
            .admin
            .batch_execute(&format!(
                "ALTER SCHEMA {schema} OWNER TO \"{}\";",
                original.migration_role.as_str()
            ))
            .await
            .unwrap();
    }
    let other_connection = original.migration_config_for_database(&name);
    let other_expected = install(
        &original,
        Some(&name),
        &registry,
        &original.runtime_role,
        "different-registry",
    )
    .await;
    assert_eq!(
        expected.schema_fingerprint, other_expected.schema_fingerprint,
        "the wrong endpoint has the same managed catalog and exact role names"
    );
    sentinel(&other).await;
    let wrong = service(&original, &registry, &expected, other_connection.clone());
    assert!(
        wrong.erase_expired(cutoff()).await.is_err(),
        "a verified runtime identity cannot authorize deletion in another database sharing its role names"
    );
    assert_eq!(count(&other).await, 1);
    assert_retention_audited(&original, &[("failed", None)]);
    let correct = service(&original, &registry, &other_expected, other_connection);
    other
        .admin
        .batch_execute(&format!(
            "GRANT SELECT ON registry_internal.registry_action_evidence_uses TO \"{}\"",
            original.runtime_role.as_str()
        ))
        .await
        .unwrap();
    assert!(
        correct.erase_expired(cutoff()).await.is_err(),
        "catalog ACL drift must refuse deletion"
    );
    assert_eq!(count(&other).await, 1);
    other
        .admin
        .batch_execute(&format!(
            "REVOKE SELECT ON registry_internal.registry_action_evidence_uses FROM \"{}\"",
            original.runtime_role.as_str()
        ))
        .await
        .unwrap();
    assert_eq!(correct.erase_expired(cutoff()).await.unwrap(), 1);
    assert_eq!(count(&other).await, 0);
    drop((wrong, correct));
    // Both services record through `original`'s audit capture, so every
    // erasure against the other database is answered there.
    assert_retention_audited(
        &original,
        &[("failed", None), ("failed", None), ("erased", Some(1))],
    );
    assert!(
        other.audit_entries().is_empty(),
        "no service records through the other database's audit capture"
    );
    other.cleanup().await;
    original.assert_every_audit_request_answered_once();
    original.cleanup().await;
}

/// A migration lock another session holds past the lock timeout is reported
/// as held, never as unavailable storage, and erases nothing; the same
/// erasure succeeds once the lock releases.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn retention_reports_a_held_migration_lock_and_erases_nothing() {
    let database = TestDatabase::create(2).await;
    let registry = registry();
    let expected = install(
        &database,
        None,
        &registry,
        &database.runtime_role,
        "intended",
    )
    .await;
    sentinel(&database).await;
    let operator = service(
        &database,
        &registry,
        &expected,
        database.migration_config.clone(),
    );
    let lock_key = RegistryLockKey::derive(PACKAGE).unwrap();
    let (holder, holder_task) = database.connect_admin().await;
    holder
        .execute("SELECT pg_catalog.pg_advisory_lock($1)", &[&lock_key.get()])
        .await
        .expect("a second session takes the migration lock");

    assert!(
        matches!(
            operator.erase_expired(cutoff()).await,
            Err(MutationError::MigrationLockHeld)
        ),
        "an erasure that cannot take the held lock reports it as held"
    );
    assert_eq!(
        count(&database).await,
        1,
        "the refused erasure erased nothing"
    );

    holder
        .execute(
            "SELECT pg_catalog.pg_advisory_unlock($1)",
            &[&lock_key.get()],
        )
        .await
        .expect("the second session releases the migration lock");
    assert_eq!(operator.erase_expired(cutoff()).await.unwrap(), 1);
    assert_retention_audited(&database, &[("failed", None), ("erased", Some(1))]);
    drop(operator);
    holder_task.abort();
    database.assert_every_audit_request_answered_once();
    database.cleanup().await;
}

async fn wait_for_lock(database: &TestDatabase) {
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            database
                .admin
                .execute("SELECT pg_stat_clear_snapshot()", &[])
                .await
                .unwrap();
            let count: i64 = database
                .admin
                .query_one(
                    "SELECT count(*) FROM pg_stat_activity
                WHERE datname=current_database() AND usename=$1 AND wait_event_type='Lock'",
                    &[&database.migration_role.as_str()],
                )
                .await
                .unwrap()
                .get(0);
            if count > 0 {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("erasure reaches the expected database lock wait");
}

#[tokio::test]
async fn retention_serializes_activation_and_holds_identity_lock_through_deletion() {
    let database = TestDatabase::create(1).await;
    let registry = registry();
    let expected = install(
        &database,
        None,
        &registry,
        &database.runtime_role,
        "intended",
    )
    .await;
    sentinel(&database).await;
    let operator = service(
        &database,
        &registry,
        &expected,
        database.migration_config.clone(),
    );
    let key = RegistryLockKey::derive(PACKAGE).unwrap().get();
    let successor_activation = registry_breg::postgres::test_activation_id("retention-2");
    let successor_digest = registry_breg::postgres::test_package_digest("retention-2");
    let restore = format!(
        "UPDATE registry_internal.registry_state SET active_activation_id='{}',maintenance_status='ready',maintenance_target_package_digest=NULL WHERE singleton",
        registry_breg::postgres::test_activation_id("retention-1")
    );
    for change in [
        format!(
            "UPDATE registry_internal.registry_state SET active_activation_id='{successor_activation}' WHERE singleton"
        ),
        format!(
            "UPDATE registry_internal.registry_state SET maintenance_status='failed', maintenance_target_package_digest='{successor_digest}' WHERE singleton"
        ),
    ] {
        database.admin.batch_execute("BEGIN").await.unwrap();
        database
            .admin
            .execute("SELECT pg_advisory_xact_lock($1)", &[&key])
            .await
            .unwrap();
        let task_operator = operator.clone();
        let erase = tokio::spawn(async move { task_operator.erase_expired(cutoff()).await });
        wait_for_lock(&database).await;
        database.admin.batch_execute(&change).await.unwrap();
        database.admin.batch_execute("COMMIT").await.unwrap();
        assert!(
            erase.await.unwrap().is_err(),
            "authority must be checked after the activation lock wait"
        );
        assert_eq!(count(&database).await, 1);
        database.admin.batch_execute(&restore).await.unwrap();
    }
    // Block the DELETE itself, then prove an activation cannot acquire the
    // registry lock while the verified erasure transaction is still running.
    database
        .admin
        .batch_execute(
            "BEGIN; SELECT 1 FROM registry_internal.registry_action_evidence_uses FOR UPDATE",
        )
        .await
        .unwrap();
    let task_operator = operator.clone();
    let erase = tokio::spawn(async move { task_operator.erase_expired(cutoff()).await });
    wait_for_lock(&database).await;
    let acquired: bool = database
        .admin
        .query_one("SELECT pg_try_advisory_xact_lock($1)", &[&key])
        .await
        .unwrap()
        .get(0);
    assert!(
        !acquired,
        "activation remains serialized until protected deletion commits"
    );
    database.admin.batch_execute("COMMIT").await.unwrap();
    assert_eq!(erase.await.unwrap().unwrap(), 1);
    assert_eq!(count(&database).await, 0);
    drop(operator);
    database.assert_every_audit_request_answered_once();
    database.cleanup().await;
}

#[tokio::test]
async fn runtime_evidence_expiry_erases_only_due_material_without_read_or_delete_authority() {
    let database = TestDatabase::create(1).await;
    let registry = registry();
    install(
        &database,
        None,
        &registry,
        &database.runtime_role,
        "runtime-retention",
    )
    .await;
    proposal_sentinel(&database).await;
    sentinel(&database).await;
    let pool = database.runtime_config.build_pool().unwrap();
    let client = pool.get_for_test().await.unwrap();
    for table in [
        "registry_action_evidence_uses",
        "registry_proposal_evidence_uses",
    ] {
        assert!(client
            .query(
                &format!("SELECT retained FROM registry_internal.{table}"),
                &[]
            )
            .await
            .is_err());
        assert!(client
            .execute(&format!("DELETE FROM registry_internal.{table}"), &[])
            .await
            .is_err());
    }
    let erased: i64 = client
        .query_one(
            "SELECT registry_internal.expire_action_evidence_uses()",
            &[],
        )
        .await
        .expect("runtime can invoke bounded expiry")
        .get(0);
    assert_eq!(erased, 2);
    assert_eq!(count(&database).await, 0);
    let row = database.admin.query_one("SELECT count(*), min(retained::text) FROM registry_internal.registry_proposal_evidence_uses", &[]).await.unwrap();
    assert_eq!(row.get::<_, i64>(0), 1);
    assert!(row.get::<_, String>(1).contains("live"));
    drop(client);
    drop(pool);
    database.cleanup().await;
}

#[tokio::test]
async fn supervised_runtime_evidence_expiry_is_audited_and_stops_with_server() {
    let database = TestDatabase::create(1).await;
    let registry = registry();
    let expected = install(
        &database,
        None,
        &registry,
        &database.runtime_role,
        "runtime-worker",
    )
    .await;
    sentinel(&database).await;
    let pool = database.runtime_config.build_pool().unwrap();
    let port = registry_platform_testing::ReservedPort::new();
    let bind = port.address();
    let prepare = || {
        let worker =
            registry_breg::action_evidence_retention::EvidenceRetentionWorker::new_for_test(
                pool.clone(),
                expected.clone(),
                RegistryLockKey::derive(PACKAGE).unwrap(),
                database.audit(
                    registry_platform_audit::AuditProfile::production_from_secret_bytes(
                        vec![0x5e; 32].into(),
                    )
                    .unwrap(),
                ),
            );
        registry_breg::startup::PreparedServer::from_parts_for_test(
            bind,
            axum::Router::new(),
            Duration::from_secs(2),
        )
        .with_evidence_retention_for_test(worker)
    };
    // Without sending, the server stays up, erases nothing and stops cleanly.
    registry_breg::startup::serve_until_shutdown(prepare().without_sending(), async {
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(tokio::net::TcpStream::connect(bind).await.is_ok());
        Ok(())
    })
    .await
    .unwrap();
    assert_eq!(count(&database).await, 1);
    assert!(database.audit_entries().is_empty());
    registry_breg::startup::serve_until_shutdown(prepare(), async {
        tokio::time::timeout(Duration::from_secs(30), async {
            loop {
                if database
                    .audit_entries()
                    .iter()
                    .any(|entry| entry["record"]["outcome"] == "erased")
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("supervised startup runs an immediate sweep");
        Ok(())
    })
    .await
    .unwrap();
    assert_eq!(count(&database).await, 0);
    let entries = database.audit_entries();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[1]["record"]["erased"], 1);
    assert!(!serde_json::to_string(&entries)
        .unwrap()
        .contains("retained-sentinel"));
    database.assert_every_audit_request_answered_once();
    assert!(tokio::net::TcpStream::connect(bind).await.is_err());
    drop(pool);
    database.cleanup().await;
}

#[tokio::test]
async fn runtime_evidence_expiry_audit_refusal_preserves_material() {
    let database = TestDatabase::create(1).await;
    let registry = registry();
    let expected = install(
        &database,
        None,
        &registry,
        &database.runtime_role,
        "runtime-audit-refusal",
    )
    .await;
    sentinel(&database).await;
    database.audit_capture().fail_after(0);
    let pool = database.runtime_config.build_pool().unwrap();
    let audit = database.audit(
        registry_platform_audit::AuditProfile::production_from_secret_bytes(vec![0x5e; 32].into())
            .unwrap(),
    );
    let writer = audit.writer().clone();
    let worker = registry_breg::action_evidence_retention::EvidenceRetentionWorker::new_for_test(
        pool.clone(),
        expected,
        RegistryLockKey::derive(PACKAGE).unwrap(),
        audit,
    );
    let (tx, rx) = tokio::sync::watch::channel(false);
    let task = tokio::spawn(worker.run(rx));
    tokio::time::timeout(Duration::from_secs(30), async {
        while writer.ready().await {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the sweep reaches the refusing audit destination");
    tx.send_replace(true);
    tokio::time::timeout(Duration::from_secs(30), task)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(count(&database).await, 1);
    assert!(database.audit_entries().is_empty());
    drop(pool);
    database.cleanup().await;
}

#[tokio::test]
async fn runtime_evidence_tick_drains_an_asymmetric_backlog_before_the_next_minute() {
    for table in [
        "registry_action_evidence_uses",
        "registry_proposal_evidence_uses",
    ] {
        let database = TestDatabase::create(1).await;
        let registry = registry();
        let expected = install(
            &database,
            None,
            &registry,
            &database.runtime_role,
            "canary-backlog",
        )
        .await;
        sentinel(&database).await;
        proposal_sentinel(&database).await;
        database
            .admin
            .batch_execute(
                "INSERT INTO registry_internal.registry_action_evidence_uses
             (application_id,ordinal,retained,created_at,expires_at) VALUES
             ('00000000-0000-4000-8000-000000000001',1,'{\"canary\":\"live\"}',
              CURRENT_TIMESTAMP,CURRENT_TIMESTAMP+INTERVAL '1 day')",
            )
            .await
            .unwrap();
        // One table has three batches; the other has only one due row. A sum
        // below 2,000 therefore does not establish that both tables drained.
        let parents = if table == "registry_action_evidence_uses" {
            "INSERT INTO registry_internal.registry_idempotency
             SELECT (jsonb_populate_record(NULL::registry_internal.registry_idempotency,
                 to_jsonb(seed) || jsonb_build_object(
                     'key_reference', 'canary-backlog-' || n,
                     'idempotency_key', 'canary-backlog-' || n))).*
             FROM registry_internal.registry_idempotency seed
             CROSS JOIN generate_series(1,2500) n WHERE key_reference='retention-test';
             INSERT INTO registry_internal.registry_immediate_action_applications
             SELECT (jsonb_populate_record(NULL::registry_internal.registry_immediate_action_applications,
                 to_jsonb(seed) || jsonb_build_object(
                     'key_reference', 'canary-backlog-' || n,
                     'application_id', md5('canary-backlog-application-' || n)))).*
             FROM registry_internal.registry_immediate_action_applications seed
             CROSS JOIN generate_series(1,2500) n WHERE key_reference='retention-test';"
        } else {
            "INSERT INTO registry_internal.registry_proposal_state
             SELECT (jsonb_populate_record(NULL::registry_internal.registry_proposal_state,
                 to_jsonb(seed) || jsonb_build_object(
                     'proposal_id', md5('canary-backlog-proposal-' || n)))).*
             FROM registry_internal.registry_proposal_state seed
             CROSS JOIN generate_series(1,2500) n
             WHERE proposal_id='00000000-0000-4000-8000-000000000002';
             INSERT INTO registry_internal.registry_proposal_submissions
             SELECT (jsonb_populate_record(NULL::registry_internal.registry_proposal_submissions,
                 to_jsonb(seed) || jsonb_build_object(
                     'proposal_id', md5('canary-backlog-proposal-' || n)))).*
             FROM registry_internal.registry_proposal_submissions seed
             CROSS JOIN generate_series(1,2500) n
             WHERE proposal_id='00000000-0000-4000-8000-000000000002';
             INSERT INTO registry_internal.registry_proposal_applications
             SELECT (jsonb_populate_record(NULL::registry_internal.registry_proposal_applications,
                 to_jsonb(seed) || jsonb_build_object(
                     'proposal_id', md5('canary-backlog-proposal-' || n),
                     'application_id', md5('canary-backlog-application-' || n)))).*
             FROM registry_internal.registry_proposal_applications seed
             CROSS JOIN generate_series(1,2500) n
             WHERE application_id='00000000-0000-4000-8000-000000000003';"
        };
        database.admin.batch_execute(parents).await.unwrap();
        // Each application retains at most two uses. Seed distinct valid
        // application parents rather than exceeding the ordinal constraint.
        database
            .admin
            .batch_execute(&format!(
                "INSERT INTO registry_internal.{table}
             (application_id,ordinal,retained,created_at,expires_at)
             SELECT md5('canary-backlog-application-' || n)::uuid, 0,
                    '{{\"canary\":\"backlog\"}}'::jsonb,
                    CURRENT_TIMESTAMP-INTERVAL '2 days',CURRENT_TIMESTAMP-INTERVAL '1 day'
             FROM generate_series(1,2500) n",
            ))
            .await
            .unwrap();
        let pool = database.runtime_config.build_pool().unwrap();
        let worker =
            registry_breg::action_evidence_retention::EvidenceRetentionWorker::new_for_test(
                pool.clone(),
                expected,
                RegistryLockKey::derive(PACKAGE).unwrap(),
                database.audit(
                    registry_platform_audit::AuditProfile::production_from_secret_bytes(
                        vec![0x5e; 32].into(),
                    )
                    .unwrap(),
                ),
            );
        let (erased, bound_reached) = worker.drain_tick_for_test(1).await;
        assert_eq!(
            erased, 1_001,
            "one bounded batch takes rows from both tables"
        );
        assert!(bound_reached, "the tick returns at its explicit cap");
        // The remaining 1,501 due rows still require multiple worker batches.
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let task = tokio::spawn(worker.run(shutdown_rx));
        let drained = tokio::time::timeout(Duration::from_secs(30), async {
            loop {
                let remaining: i64 = database
                    .admin
                    .query_one(
                        "SELECT
                     (SELECT count(*) FROM registry_internal.registry_action_evidence_uses
                      WHERE expires_at <= transaction_timestamp()) +
                     (SELECT count(*) FROM registry_internal.registry_proposal_evidence_uses
                      WHERE expires_at <= transaction_timestamp())",
                        &[],
                    )
                    .await
                    .unwrap()
                    .get(0);
                if remaining == 0 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
        shutdown_tx.send_replace(true);
        tokio::time::timeout(Duration::from_secs(30), task)
            .await
            .unwrap()
            .unwrap();
        let live: i64 = database
            .admin
            .query_one(
                "SELECT
             (SELECT count(*) FROM registry_internal.registry_action_evidence_uses
              WHERE expires_at > transaction_timestamp()) +
             (SELECT count(*) FROM registry_internal.registry_proposal_evidence_uses
              WHERE expires_at > transaction_timestamp())",
                &[],
            )
            .await
            .unwrap()
            .get(0);
        database.assert_every_audit_request_answered_once();
        assert!(!serde_json::to_string(&database.audit_entries())
            .unwrap()
            .contains("backlog"));
        drop(pool);
        database.cleanup().await;
        assert_eq!(live, 2, "both unexpired assertions remain");
        assert!(
            drained.is_ok(),
            "{table} must drain before the next minute tick"
        );
    }
}

#[tokio::test]
async fn runtime_evidence_shutdown_cancels_a_blocked_batch_without_late_erasure() {
    let database = TestDatabase::create(1).await;
    let registry = registry();
    let expected = install(
        &database,
        None,
        &registry,
        &database.runtime_role,
        "canary-cancel-expiry",
    )
    .await;
    sentinel(&database).await;
    let (blocker, blocker_task) = database.connect_migration().await;
    blocker.batch_execute(
        "BEGIN; LOCK TABLE registry_internal.registry_action_evidence_uses IN ACCESS EXCLUSIVE MODE",
    ).await.unwrap();
    let pool = database.runtime_config.build_pool().unwrap();
    let worker = registry_breg::action_evidence_retention::EvidenceRetentionWorker::new_for_test(
        pool.clone(),
        expected,
        RegistryLockKey::derive(PACKAGE).unwrap(),
        database.audit(
            registry_platform_audit::AuditProfile::production_from_secret_bytes(
                vec![0x5e; 32].into(),
            )
            .unwrap(),
        ),
    );
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let task = tokio::spawn(worker.run(shutdown_rx));
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            let blocked: bool = database
                .admin
                .query_one(
                    "SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_stat_activity
                 WHERE usename=$1 AND wait_event_type='Lock'
                   AND query LIKE '%expire_action_evidence_uses%')",
                    &[&database.runtime_role.as_str()],
                )
                .await
                .unwrap()
                .get(0);
            if blocked {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the expiry statement reaches the held table lock");
    assert_eq!(database.audit_entries().len(), 1);
    shutdown_tx.send_replace(true);
    tokio::time::timeout(Duration::from_secs(30), task)
        .await
        .unwrap()
        .unwrap();
    blocker.batch_execute("ROLLBACK").await.unwrap();
    // A pool of one makes this wait for cancellation cleanup of the same
    // runtime connection before checking that no late erasure committed.
    let client = tokio::time::timeout(Duration::from_secs(30), pool.get_for_test())
        .await
        .unwrap()
        .unwrap();
    client.query_one("SELECT 1", &[]).await.unwrap();
    assert_eq!(count(&database).await, 1);
    tokio::time::timeout(Duration::from_secs(30), async {
        while database.audit_entries().len() < 2 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("cancellation answers the audit attempt");
    database.assert_every_audit_request_answered_once();
    assert!(!serde_json::to_string(&database.audit_entries())
        .unwrap()
        .contains("retained-sentinel"));
    drop(client);
    drop(pool);
    drop(blocker);
    blocker_task.abort();
    database.cleanup().await;
}

async fn proposal_count(database: &TestDatabase) -> i64 {
    database
        .admin
        .query_one(
            "SELECT count(*) FROM registry_internal.registry_proposal_evidence_uses",
            &[],
        )
        .await
        .unwrap()
        .get(0)
}

#[tokio::test]
async fn preview_counts_match_apply_across_both_tables_and_leave_all_state_untouched() {
    let database = TestDatabase::create(1).await;
    let registry = registry();
    let expected = install(
        &database,
        None,
        &registry,
        &database.runtime_role,
        "preview-counts",
    )
    .await;
    sentinel(&database).await;
    proposal_sentinel(&database).await;
    // Add an unexpired immediate-action use and separate the two expired rows
    // across distinct cutoffs so both threshold filtering and DB-clock clamp
    // are exercised across both tables.
    database
        .admin
        .batch_execute(
            "UPDATE registry_internal.registry_action_evidence_uses
                SET created_at = CURRENT_TIMESTAMP - INTERVAL '4 days',
                    expires_at = CURRENT_TIMESTAMP - INTERVAL '3 days'
              WHERE application_id = '00000000-0000-4000-8000-000000000001' AND ordinal = 0;
             INSERT INTO registry_internal.registry_action_evidence_uses
               (application_id, ordinal, retained, created_at, expires_at)
             VALUES
               ('00000000-0000-4000-8000-000000000001', 1, '{\"synthetic\":\"live-action\"}',
                CURRENT_TIMESTAMP, CURRENT_TIMESTAMP + INTERVAL '1 day');",
        )
        .await
        .unwrap();
    let operator = service(
        &database,
        &registry,
        &expected,
        database.migration_config.clone(),
    );

    let future = chrono::Utc::now() + chrono::Duration::hours(1);
    assert!(matches!(
        operator.preview_expired(future).await,
        Err(MutationError::InvalidRequest)
    ));
    assert!(
        database.audit_entries().is_empty(),
        "refused preview emits no audit entry"
    );

    let earlier_cutoff = chrono::Utc::now() - chrono::Duration::days(2);
    assert_eq!(operator.preview_expired(earlier_cutoff).await.unwrap(), 1);

    let now_cutoff = cutoff();
    let previewed = operator.preview_expired(now_cutoff).await.unwrap();
    assert_eq!(previewed, 2);
    assert_eq!(
        count(&database).await,
        2,
        "preview leaves action uses intact"
    );
    assert_eq!(
        proposal_count(&database).await,
        2,
        "preview leaves proposal uses intact"
    );
    let maintenance_status: String = database
        .admin
        .query_one(
            "SELECT maintenance_status FROM registry_internal.registry_state WHERE singleton",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(maintenance_status, "ready");
    assert!(
        database.audit_entries().is_empty(),
        "preview emits no apply audit records"
    );

    let erased = operator.erase_expired(now_cutoff).await.unwrap();
    assert_eq!(erased, previewed, "apply erases the exact previewed count");
    assert_eq!(count(&database).await, 1);
    assert_eq!(proposal_count(&database).await, 1);
    assert_eq!(operator.preview_expired(now_cutoff).await.unwrap(), 0);
    assert_retention_audited(&database, &[("erased", Some(2))]);
    drop(operator);
    database.assert_every_audit_request_answered_once();
    database.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn preview_does_not_wait_on_held_migration_lock_while_apply_still_reports_held() {
    let database = TestDatabase::create(2).await;
    let registry = registry();
    let expected = install(
        &database,
        None,
        &registry,
        &database.runtime_role,
        "preview-no-lock",
    )
    .await;
    sentinel(&database).await;
    proposal_sentinel(&database).await;
    let operator = service(
        &database,
        &registry,
        &expected,
        database.migration_config.clone(),
    );
    let lock_key = RegistryLockKey::derive(PACKAGE).unwrap();
    let (holder, holder_task) = database.connect_admin().await;
    holder
        .execute("SELECT pg_catalog.pg_advisory_lock($1)", &[&lock_key.get()])
        .await
        .expect("a second session takes the migration lock");

    let previewed =
        tokio::time::timeout(Duration::from_secs(30), operator.preview_expired(cutoff()))
            .await
            .expect("preview does not wait on the held migration lock")
            .expect("preview succeeds while the migration lock is held");
    assert_eq!(previewed, 2);
    assert_eq!(count(&database).await, 1);
    assert_eq!(proposal_count(&database).await, 2);
    assert!(
        database.audit_entries().is_empty(),
        "preview under a held migration lock emits no audit records"
    );

    assert!(
        matches!(
            operator.erase_expired(cutoff()).await,
            Err(MutationError::MigrationLockHeld)
        ),
        "apply still reports the held migration lock"
    );
    assert_eq!(count(&database).await, 1);
    assert_eq!(proposal_count(&database).await, 2);

    holder
        .execute(
            "SELECT pg_catalog.pg_advisory_unlock($1)",
            &[&lock_key.get()],
        )
        .await
        .expect("the second session releases the migration lock");
    assert_eq!(operator.erase_expired(cutoff()).await.unwrap(), previewed);
    assert_retention_audited(&database, &[("failed", None), ("erased", Some(2))]);
    drop(operator);
    holder_task.abort();
    database.assert_every_audit_request_answered_once();
    database.cleanup().await;
}

#[tokio::test]
async fn preview_enforces_identity_role_catalog_and_readiness_protections() {
    let original = TestDatabase::create(1).await;
    let other = TestDatabase::create(1).await;
    let registry = registry();
    let expected = install(
        &original,
        None,
        &registry,
        &original.runtime_role,
        "preview-intended",
    )
    .await;
    let name: String = other
        .admin
        .query_one("SELECT current_database()", &[])
        .await
        .unwrap()
        .get(0);
    other
        .admin
        .batch_execute(&format!(
            "GRANT CONNECT ON DATABASE \"{name}\" TO \"{}\", \"{}\";",
            original.migration_role.as_str(),
            original.runtime_role.as_str()
        ))
        .await
        .unwrap();
    for schema in [
        "registry_internal",
        "registry_data",
        "registry_source",
        "registry_derived",
        "registry_context",
    ] {
        other
            .admin
            .batch_execute(&format!(
                "ALTER SCHEMA {schema} OWNER TO \"{}\";",
                original.migration_role.as_str()
            ))
            .await
            .unwrap();
    }
    let other_connection = original.migration_config_for_database(&name);
    let other_expected = install(
        &original,
        Some(&name),
        &registry,
        &original.runtime_role,
        "preview-other",
    )
    .await;
    sentinel(&other).await;

    // Misbound database sharing identical role names and schema fingerprint.
    let wrong_db = service(&original, &registry, &expected, other_connection.clone());
    assert!(matches!(
        wrong_db.preview_expired(cutoff()).await,
        Err(MutationError::Unavailable)
    ));

    // Wrong database role (runtime role instead of migration role).
    let wrong_role = service(
        &original,
        &registry,
        &expected,
        original.runtime_config.clone(),
    );
    assert!(matches!(
        wrong_role.preview_expired(cutoff()).await,
        Err(MutationError::Unavailable)
    ));

    let correct = service(&original, &registry, &other_expected, other_connection);

    // Catalog ACL drift.
    other
        .admin
        .batch_execute(&format!(
            "GRANT SELECT ON registry_internal.registry_action_evidence_uses TO \"{}\"",
            original.runtime_role.as_str()
        ))
        .await
        .unwrap();
    assert!(matches!(
        correct.preview_expired(cutoff()).await,
        Err(MutationError::Unavailable)
    ));
    other
        .admin
        .batch_execute(&format!(
            "REVOKE SELECT ON registry_internal.registry_action_evidence_uses FROM \"{}\"",
            original.runtime_role.as_str()
        ))
        .await
        .unwrap();

    // Non-ready maintenance state and drifted active activation.
    let successor_activation = registry_breg::postgres::test_activation_id("retention-2");
    let successor_digest = registry_breg::postgres::test_package_digest("retention-2");
    let restore = format!(
        "UPDATE registry_internal.registry_state
            SET active_activation_id = '{}',
                maintenance_status = 'ready',
                maintenance_target_package_digest = NULL
          WHERE singleton",
        other_expected.activation_id
    );
    for drift in [
        format!(
            "UPDATE registry_internal.registry_state
                SET maintenance_status = 'failed',
                    maintenance_target_package_digest = '{successor_digest}'
              WHERE singleton"
        ),
        format!(
            "UPDATE registry_internal.registry_state
                SET active_activation_id = '{successor_activation}'
              WHERE singleton"
        ),
    ] {
        other.admin.batch_execute(&drift).await.unwrap();
        assert!(matches!(
            correct.preview_expired(cutoff()).await,
            Err(MutationError::Unavailable)
        ));
        other.admin.batch_execute(&restore).await.unwrap();
    }

    assert_eq!(correct.preview_expired(cutoff()).await.unwrap(), 1);
    assert_eq!(count(&other).await, 1, "preview never deletes rows");
    assert!(
        original.audit_entries().is_empty(),
        "preview never writes audit entries"
    );
    assert!(other.audit_entries().is_empty());
    drop((wrong_db, wrong_role, correct));
    other.cleanup().await;
    original.cleanup().await;
}

fn role_database_url(role: &str, password: &str, database: &str) -> String {
    let base = std::env::var("BREG_TEST_DATABASE_URL").expect("BREG_TEST_DATABASE_URL is set");
    let mut url = url::Url::parse(&base).expect("BREG_TEST_DATABASE_URL parses");
    url.set_username(role).expect("role username sets");
    url.set_password(Some(password))
        .expect("role password sets");
    url.set_path(database);
    url.into()
}

fn write_private_file(path: &std::path::Path, bytes: &[u8]) {
    std::fs::write(path, bytes).expect("fixture file writes");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .expect("fixture file permissions set");
    }
}

fn trusted_tempdir() -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("tempdir creates");
    let probe = dir
        .path()
        .canonicalize()
        .expect("tempdir canonicalizes")
        .join("probe.yaml");
    write_private_file(&probe, b"probe");
    let trusted = registry_platform_config::require_trusted_runtime_path(
        &probe,
        registry_platform_config::Posture::Production,
    )
    .is_ok();
    let _ = std::fs::remove_file(&probe);
    if trusted {
        return dir;
    }
    drop(dir);
    let fallback = std::path::Path::new("/tmp")
        .canonicalize()
        .expect("/tmp canonicalizes");
    tempfile::tempdir_in(&fallback).expect("fallback tempdir creates")
}

#[tokio::test]
async fn preview_from_runtime_config_enforces_package_pin_and_never_creates_companion_journal() {
    use registry_breg::action_evidence_maintenance;
    use registry_breg::package::{
        prepare_package_with_project_assets, PackageBuildRequest, PackageMigrationPlanInput,
        PackageSourceFile,
    };
    use registry_platform_config::{DeclaredPosture, Posture, PostureSource};

    let database = TestDatabase::create(2).await;
    let registry = registry();
    let expected = install(
        &database,
        None,
        &registry,
        &database.runtime_role,
        "preview-runtime-config",
    )
    .await;
    sentinel(&database).await;
    proposal_sentinel(&database).await;

    let fixture_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/breg/acceptance/farmer-landholding-evidence");
    let project_assets = [
        "scripts/register-landholding.rhai",
        "scripts/check-procedure.rhai",
        "evidence/farmer-contracts.json",
    ]
    .into_iter()
    .map(|path| PackageSourceFile {
        path: path.to_owned(),
        bytes: std::fs::read(fixture_root.join(path)).unwrap(),
    })
    .collect();
    let prepared = prepare_package_with_project_assets(
        PackageBuildRequest {
            from_package_digest: None,
            compiler_source_revision: "farmer-landholding-evidence-acceptance-0.1.0".to_owned(),
            schema_fingerprint: expected.schema_fingerprint.clone(),
            project: PackageSourceFile {
                path: "source/registry.yaml".to_owned(),
                bytes: std::fs::read(fixture_root.join("registry.yaml")).unwrap(),
            },
            modules: Vec::new(),
            fixture_journeys: PackageSourceFile {
                path: "tests/journeys.yaml".to_owned(),
                bytes: std::fs::read(fixture_root.join("tests/journeys.yaml")).unwrap(),
            },
            migration_plan: PackageMigrationPlanInput::InitialCompiledDdl,
        },
        project_assets,
    )
    .expect("acceptance package prepares");

    let scratch = trusted_tempdir();
    let scratch_root = scratch
        .path()
        .canonicalize()
        .expect("tempdir canonicalizes");
    let package_root = scratch_root.join("package");
    prepared
        .publish_to_directory(&package_root)
        .expect("package publishes");
    let package_digest = prepared.package_digest().expect("package digest computes");
    database
        .admin
        .execute(
            "UPDATE registry_internal.registry_state
                SET active_package_digest = $1
              WHERE singleton",
            &[&package_digest],
        )
        .await
        .unwrap();

    let suffix = database
        .migration_role
        .as_str()
        .strip_prefix("breg_migration_")
        .expect("test migration role carries harness suffix");
    let password = format!("rs{suffix}password");
    let database_name: String = database
        .admin
        .query_one("SELECT current_database()", &[])
        .await
        .unwrap()
        .get(0);
    let secrets_dir = scratch_root.join("secrets");
    std::fs::create_dir(&secrets_dir).expect("secrets dir creates");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&secrets_dir, std::fs::Permissions::from_mode(0o700))
            .expect("secrets dir permissions set");
    }
    write_private_file(
        &secrets_dir.join("database-url"),
        role_database_url(database.runtime_role.as_str(), &password, &database_name).as_bytes(),
    );
    write_private_file(
        &secrets_dir.join("migration-database-url"),
        role_database_url(database.migration_role.as_str(), &password, &database_name).as_bytes(),
    );
    write_private_file(&secrets_dir.join("audit-key"), &[0x5e; 32]);
    write_private_file(&secrets_dir.join("cursor-key"), &[0x43; 32]);
    let private_jwk = registry_platform_crypto::PrivateJwk::parse(
        registry_platform_testing::fixtures::ED25519_PRIVATE_JWK,
    )
    .expect("test signing key parses");
    write_private_file(
        &secrets_dir.join("oidc-jwks"),
        &serde_json::to_vec(&registry_platform_testing::jwks_from_private_jwk(
            &private_jwk,
        ))
        .expect("static JWKS serializes"),
    );

    let write_runtime_yaml =
        |name: &str, expected_digest: Option<&str>, audit_path: &std::path::Path| {
            let pin_line = expected_digest
                .map(|digest| format!("  expectedDigest: {digest}\n"))
                .unwrap_or_default();
            let config_path = scratch_root.join(name);
            let yaml = format!(
                r#"apiVersion: id.registrystack.org/formats/breg/runtime/v1
kind: BRegRuntimeConfig
listener:
  bind: 127.0.0.1:9
  tlsTermination: loopback-plaintext
identity:
  environment: production
  instanceId: preview-test
  databaseId: preview-runtime-config
secretProviders:
  file:
    root: {secret_root}
database:
  runtimeUrlRef: secret:file/database-url
  migrationUrlRef: secret:file/migration-database-url
  transport: loopback-plaintext
  pool:
    maximumConnections: 2
    waitTimeoutMilliseconds: 2000
    createTimeoutMilliseconds: 2000
    recycleTimeoutMilliseconds: 2000
  roles:
    migration: {migration_role}
    runtime: {runtime_role}
package:
  root: {package_root}
{pin_line}authentication:
  oidc:
    issuers:
      primary:
        issuer: https://auth.example.test
        audience: urn:breg:test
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
    principal: principal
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
                secret_root = secrets_dir.display(),
                migration_role = database.migration_role.as_str(),
                runtime_role = database.runtime_role.as_str(),
                package_root = package_root.display(),
                audit_path = audit_path.display(),
            );
            write_private_file(&config_path, yaml.as_bytes());
            config_path
        };

    let production = DeclaredPosture {
        posture: Posture::Production,
        source: PostureSource::Flag,
    };
    let development = DeclaredPosture {
        posture: Posture::Development,
        source: PostureSource::Flag,
    };
    let before = cutoff().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);

    // Point audit.path into a directory that does not exist: preview must
    // neither create it nor require opening a companion journal.
    let absent_audit_dir = scratch_root.join("absent-audit-dir");
    let absent_audit_file = absent_audit_dir.join("audit.jsonl");

    let wrong_pin = format!("sha256:{}", "0".repeat(64));
    let wrong_pin_config =
        write_runtime_yaml("wrong-pin.yaml", Some(&wrong_pin), &absent_audit_file);
    registry_breg::runtime_config::load_runtime_config(&wrong_pin_config, production)
        .expect("fixture runtime config loads");
    let wrong_pin_outcome =
        action_evidence_maintenance::preview_expired(&wrong_pin_config, &before, production).await;
    assert!(
        matches!(wrong_pin_outcome, Err(MutationError::PackagePinMismatch(_))),
        "expected PackagePinMismatch, got {wrong_pin_outcome:?}"
    );
    assert!(!absent_audit_dir.exists());

    let valid_absent_audit_config = write_runtime_yaml(
        "valid-absent-audit.yaml",
        Some(&package_digest),
        &absent_audit_file,
    );
    assert!(matches!(
        action_evidence_maintenance::preview_expired(
            &valid_absent_audit_config,
            &before,
            development
        )
        .await,
        Err(MutationError::PostureMismatch { .. })
    ));
    assert_eq!(
        action_evidence_maintenance::preview_expired(
            &valid_absent_audit_config,
            &before,
            production
        )
        .await
        .unwrap(),
        2
    );
    assert!(
        !absent_audit_dir.exists(),
        "preview must not open or create the companion audit journal"
    );
    assert_eq!(count(&database).await, 1);
    assert_eq!(proposal_count(&database).await, 2);

    // With a writable audit directory, preview still creates no companion
    // journal, while apply erases the exact same count and creates it.
    let writable_audit_dir = scratch_root.join("writable-audit");
    std::fs::create_dir(&writable_audit_dir).expect("writable audit dir creates");
    let writable_audit_file = writable_audit_dir.join("audit.jsonl");
    let companion_journal = writable_audit_dir.join("audit.bregctl.jsonl");
    let writable_config = write_runtime_yaml(
        "valid-writable-audit.yaml",
        Some(&package_digest),
        &writable_audit_file,
    );
    assert_eq!(
        action_evidence_maintenance::preview_expired(&writable_config, &before, production)
            .await
            .unwrap(),
        2
    );
    assert!(
        !companion_journal.exists(),
        "preview must not create audit.bregctl.jsonl even when the directory is writable"
    );
    assert_eq!(
        action_evidence_maintenance::erase_expired(&writable_config, &before, production)
            .await
            .unwrap(),
        2
    );
    assert!(
        companion_journal.exists(),
        "apply continues to open and record in the companion audit journal"
    );
    assert_eq!(
        action_evidence_maintenance::preview_expired(&writable_config, &before, production)
            .await
            .unwrap(),
        0
    );

    database.cleanup().await;
}
