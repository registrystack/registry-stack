// SPDX-License-Identifier: Apache-2.0

#![cfg(feature = "postgres-test")]

#[path = "postgres_webhook_delivery/destination_loops.rs"]
mod destination_loops;
#[path = "support/postgres_harness.rs"]
#[allow(dead_code)]
mod postgres_harness;

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::io::{Read, Seek};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use postgres_harness::TestDatabase;
use rcgen::{generate_simple_self_signed, CertifiedKey};
use registry_breg::audit::HOOK_AUDIT_SCHEMA;
use registry_breg::compiler::{compile_project, compile_project_with_assets, CompileProfile};
use registry_breg::contract::{parse_project_json, ModuleAssetSource};
use registry_breg::event_destination::ActivatedEventDestinationRegistry;
use registry_breg::hooks::{
    HookDeliveryError, HookDeliveryFailureReason, HookDeliveryService, HookDeliveryStatusKind,
    HookWorkOutcome, HookWorker,
};
use registry_breg::model::CompiledRegistry;
use registry_breg::mutation::{MutationBody, MutationPlan, MutationRequest, MutationTransaction};
use registry_breg::package::{
    prepare_package, PackageBuildRequest, PackageMigrationPlanInput, PackageSourceFile,
    FIXTURE_JOURNEYS_PATH,
};
use registry_breg::postgres::{
    initialize_compiled_registry_state_with_posture_for_test, install_compiled_schema,
    managed_schema_fingerprint, ClaimContext, ExpectedManagedCatalog, ExpectedRegistryIdentity,
    RegistryLockKey, RegistryStateTestIdentity, RowBoundaryContext,
};
use registry_breg::runtime_config::parse_runtime_config;
use registry_platform_audit::AuditProfile;
use registry_platform_canonical_json::canonicalize_json;
use registry_platform_crypto::delivery_signature::{
    verify, DeliveryKey, DeliveryKeys, SignedContent, DELIVERY_TOLERANCE,
};
use registry_platform_hooks::MAX_OUTPUT_BYTES;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{oneshot, Mutex, Notify};
use tokio_rustls::rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio_rustls::rustls::ServerConfig;
use tokio_rustls::TlsAcceptor;
use uuid::Uuid;

const PACKAGE_REVISION: &str =
    "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const SUCCESSOR_PACKAGE_REVISION: &str =
    "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
const SUCCESSOR_SCHEMA_FINGERPRINT: &str =
    "sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";
const EVENT_SOURCE: &str =
    "urn:registrystack:registry:webhook-delivery-registry:instance:webhook-delivery-instance";
const DESTINATION_ID: &str = "case-operations";
const DELIVERY_PATH: &str = "/registry-events";
const HMAC_KEY: &[u8] = b"webhook-delivery-signing-key-0123456789abcdef";
const POSTURE_AUDIT_KEY: [u8; 32] = [0x6b; 32];
const RECORD_VALUE_CANARY: &str = "restricted-record-value-canary";
const KEY_REF_CANARY: &str = "webhook-signing-key-canary";
const CA_REF_CANARY: &str = "webhook-ca-bundle-canary";

/// The local hook handlers the running package holds. A package whose hooks
/// are all `url` yields an empty registry, and every delivery it claims takes
/// the destination path.
fn hook_handlers(
    compiled: &CompiledRegistry,
    package_revision: &str,
) -> Arc<registry_platform_hooks::executor::LocalHookHandlers> {
    let handlers = registry_breg::hooks::local_hook_handlers(compiled, package_revision);
    Arc::new(handlers)
}

#[tokio::test]
async fn production_hook_refuses_a_development_response_and_replays_exactly() {
    exercise_production_hook_replay(None).await;
}

#[tokio::test]
#[ignore = "requires the source-built BREG_TEST_BREGCTL_BINARY supplied by the PostgreSQL runner"]
async fn production_hook_replays_through_configured_bregctl() {
    let binary = PathBuf::from(
        std::env::var_os("BREG_TEST_BREGCTL_BINARY")
            .expect("the source-built bregctl path is required"),
    );
    assert!(binary.is_absolute() && binary.is_file());
    let database_url = std::env::var("BREG_TEST_DATABASE_URL")
        .expect("a disposable loopback PostgreSQL URL is required");
    let database_url = url::Url::parse(&database_url).expect("the test database URL is valid");
    assert!(
        matches!(
            database_url.host_str(),
            Some("localhost" | "127.0.0.1" | "[::1]")
        ) && matches!(database_url.scheme(), "postgres" | "postgresql")
            && database_url.query().is_none(),
        "the operator fixture requires a loopback PostgreSQL URL without connection overrides"
    );
    exercise_production_hook_replay(Some((&binary, database_url))).await;
}

async fn exercise_production_hook_replay(operator: Option<(&Path, url::Url)>) {
    use registry_platform_config::Posture::Production;

    let configured_operator = operator.is_some();
    let receiver = HttpsReceiver::start().await;
    let fixture = DestinationFixture::new(&receiver);
    let database = TestDatabase::create(12).await;
    let (migration, migration_task) = database.connect_migration().await;
    let compiled = compiled_registry();
    database.provision_policy_roles(&compiled).await;
    install_compiled_schema(&migration, &compiled, &database.runtime_role)
        .await
        .expect("migration installs delivery state with the compiled schema");
    let package_digest = if configured_operator {
        let fingerprint = managed_schema_fingerprint(
            &migration,
            &database.runtime_role,
            &ExpectedManagedCatalog::compiled(&compiled),
        )
        .await
        .expect("the operator fixture schema fingerprint is available");
        fixture.publish_operator_package(fingerprint)
    } else {
        PACKAGE_REVISION.to_owned()
    };
    let identity = initialize_compiled_registry_state_with_posture_for_test(
        &migration,
        &database.runtime_role,
        &compiled,
        RegistryStateTestIdentity {
            label: &package_digest,
            ..registry_state_test_identity()
        },
        Production,
    )
    .await
    .expect("migration initializes active package identity with empty history");
    migration_task.abort();

    let destinations = Arc::new(
        fixture
            .runtime_config_with_hooks("", Production)
            .activate_event_destinations_with_review_authorities(&compiled, None)
            .expect("serving activation accepts the synthetic destination"),
    );
    let pool = database
        .runtime_config
        .build_pool()
        .expect("bounded runtime pool builds");
    let audit_profile =
        AuditProfile::production_from_secret_bytes(POSTURE_AUDIT_KEY.to_vec().into())
            .expect("test owns a keyed audit profile");
    let lock_key = RegistryLockKey::derive("webhook-delivery-registry")
        .expect("test lock identity is bounded")
        .for_posture(Production);
    let coordinator = MutationTransaction::new_with_event_destinations(
        lock_key,
        Duration::from_secs(2),
        identity.clone(),
        "webhook-delivery-instance",
        database.audit(audit_profile.clone()),
        Some(Arc::clone(&destinations)),
    );
    let service = HookDeliveryService::new(
        pool.clone(),
        Arc::clone(&destinations),
        hook_handlers(&compiled, &identity.activation_id),
        Arc::new(compiled.clone()),
        identity.clone(),
        "webhook-delivery-instance",
        lock_key,
        Duration::from_secs(2),
        database.audit(audit_profile.clone()),
    );
    let plan = MutationPlan::from_compiled(&compiled, "records.case.create")
        .expect("create plan retains the exact compiler delivery");
    let claims = mutation_claims(&compiled);
    let mut mutation_client = pool
        .get_for_test()
        .await
        .expect("runtime mutation connection is available");
    let event = create_event(
        &database,
        &coordinator,
        &mut mutation_client,
        &plan,
        &claims,
        "receiver-posture",
        "posture",
    )
    .await;
    assert_eq!(event.package_digest, package_digest);
    assert_eq!(event.delivery_activation_id, identity.activation_id);
    receiver.enqueue(ResponsePlan::Development(204)).await;
    receiver.enqueue(ResponsePlan::Development(400)).await;
    assert_eq!(
        service.deliver_once().await,
        Ok(HookWorkOutcome::RetryScheduled)
    );
    assert_eq!(service.deliver_once().await, Ok(HookWorkOutcome::Idle));
    assert_eq!(
        failure_reasons(&service, &event).await,
        (
            None,
            Some(HookDeliveryFailureReason::DestinationPolicyRefused)
        ),
        "a waiting delivery says why its last attempt failed"
    );
    wait_until_retry_is_due(&database, &event).await;
    assert_eq!(
        service.deliver_once().await,
        Ok(HookWorkOutcome::DeadLettered)
    );
    assert_eq!(
        delivery_state(&database, &event).await,
        (1, "dead-lettered".to_owned(), 2)
    );
    let status = service
        .list(100)
        .await
        .unwrap()
        .into_iter()
        .find(|row| row.event_id == event.event_id)
        .unwrap();
    assert_eq!(
        status.dead_letter_reason,
        Some(HookDeliveryFailureReason::DestinationPolicyRefused)
    );
    assert_eq!(status.last_failure_reason, None);
    for attempt in [1, 2] {
        assert_exact_audit_outcome(
            &database,
            &audit_profile,
            &event,
            1,
            attempt,
            "terminal",
            "destination-policy-refused",
        )
        .await;
    }

    let final_attempt = if let Some((binary, database_url)) = operator {
        fixture
            .replay_with_bregctl(binary, database_url, &database, &event, &receiver)
            .await;
        assert_eq!(receiver.count().await, 2, "the operator queues the resend");
        assert_eq!(
            delivery_state(&database, &event).await,
            (2, "pending".to_owned(), 0),
            "the new generation is durable after the operator exits"
        );
        assert!(outbox_payload_available(&database, &event).await);

        receiver.enqueue(ResponsePlan::Development(204)).await;
        assert_eq!(
            service.deliver_once().await,
            Ok(HookWorkOutcome::RetryScheduled)
        );
        assert_eq!(
            delivery_state(&database, &event).await,
            (2, "pending".to_owned(), 1)
        );
        assert_exact_audit_outcome(
            &database,
            &audit_profile,
            &event,
            2,
            1,
            "terminal",
            "destination-policy-refused",
        )
        .await;
        wait_until_retry_is_due(&database, &event).await;
        2
    } else {
        assert_eq!(
            service
                .replay(event.event_id, &event.compiled_delivery_id, 1)
                .await,
            Ok(2)
        );
        assert_eq!(
            service
                .replay(event.event_id, &event.compiled_delivery_id, 1)
                .await,
            Err(HookDeliveryError::Unavailable)
        );
        1
    };
    receiver.enqueue(ResponsePlan::Status(204)).await;
    assert_eq!(service.deliver_once().await, Ok(HookWorkOutcome::Delivered));
    assert_eq!(
        delivery_state(&database, &event).await,
        (2, "delivered".to_owned(), final_attempt)
    );
    assert!(!outbox_payload_available(&database, &event).await);
    assert_exact_audit_outcome(
        &database,
        &audit_profile,
        &event,
        2,
        i64::from(final_attempt),
        "terminal",
        "delivered",
    )
    .await;
    let request_count = 2 + usize::try_from(final_attempt).unwrap();
    assert_eq!(receiver.count().await, request_count);
    for index in 0..request_count {
        assert_exact_request(&receiver.request(index).await, &event).await;
    }
    assert_webhook_audits_are_closed_and_value_free(&database).await;
    if configured_operator {
        assert_eq!(
            receiver.accepted_count(),
            request_count,
            "only worker deliveries opened receiver connections"
        );
    }
    receiver.stop().await;
    drop(mutation_client);
    database.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn real_postgres_webhook_delivery_retry_dead_letter_replay_is_package_bound_audited_and_confined(
) {
    let _ = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::WARN)
        .with_test_writer()
        .try_init();
    let receiver = HttpsReceiver::start().await;
    let database = TestDatabase::create(12).await;
    let (migration, migration_task) = database.connect_migration().await;
    let compiled = compiled_registry();
    database.provision_policy_roles(&compiled).await;
    install_compiled_schema(&migration, &compiled, &database.runtime_role)
        .await
        .expect("migration installs delivery state with the compiled schema");
    let identity = initialize_compiled_registry_state_with_posture_for_test(
        &migration,
        &database.runtime_role,
        &compiled,
        registry_state_test_identity(),
        registry_platform_config::Posture::Development,
    )
    .await
    .expect("migration initializes active package identity with empty history");
    migration_task.abort();

    let fixture = DestinationFixture::new(&receiver);
    let destinations = Arc::new(fixture.activate(&compiled));
    let compiled_delivery = compiled.event_deliveries().deliveries[0].clone();
    let destination_binding_digest = destinations
        .lookup(DESTINATION_ID)
        .expect("the exact compiled destination is activated")
        .binding_digest()
        .to_owned();
    let pool = database
        .runtime_config
        .build_pool()
        .expect("bounded runtime pool builds");
    let audit_profile = AuditProfile::production_from_secret_bytes(vec![0x6b; 32].into())
        .expect("test owns a keyed audit profile");
    let lock_key = RegistryLockKey::derive("webhook-delivery-registry")
        .expect("test lock identity is bounded")
        .for_posture(registry_platform_config::Posture::Development);
    let coordinator = MutationTransaction::new_with_event_destinations(
        lock_key,
        Duration::from_secs(2),
        identity.clone(),
        "webhook-delivery-instance",
        database.audit(audit_profile.clone()),
        Some(Arc::clone(&destinations)),
    );
    let service = HookDeliveryService::new(
        pool.clone(),
        Arc::clone(&destinations),
        hook_handlers(&compiled, &identity.activation_id),
        Arc::new(compiled.clone()),
        identity.clone(),
        "webhook-delivery-instance",
        lock_key,
        Duration::from_secs(2),
        database.audit(audit_profile.clone()),
    );
    let plan = MutationPlan::from_compiled(&compiled, "records.case.create")
        .expect("create plan retains the exact compiler delivery");
    let claims = mutation_claims(&compiled);
    let mut mutation_client = pool
        .get_for_test()
        .await
        .expect("runtime mutation connection is available");
    assert_eq!(service.list(0).await, Err(HookDeliveryError::Unavailable));
    assert_eq!(service.list(101).await, Err(HookDeliveryError::Unavailable));

    let first = create_event(
        &database,
        &coordinator,
        &mut mutation_client,
        &plan,
        &claims,
        "delivery-first",
        "first",
    )
    .await;
    assert_seed_is_exact(
        &database,
        &first,
        &compiled_delivery,
        &destination_binding_digest,
        &identity,
    )
    .await;

    database
        .admin
        .execute(
            "UPDATE registry_internal.registry_state SET posture = 'production' WHERE singleton",
            &[],
        )
        .await
        .unwrap();
    let guard_refused = matches!(
        registry_breg::postgres::begin_record_transaction(
            &mut mutation_client,
            lock_key,
            Duration::from_secs(2),
            &identity,
            &claims,
        )
        .await,
        Err(registry_breg::postgres::PostgresKernelError::RegistryUnavailable),
    );
    let delivery = service.deliver_once().await;
    assert_eq!(
        (guard_refused, delivery, receiver.count().await),
        (true, Err(HookDeliveryError::Unavailable), 0)
    );
    database
        .admin
        .execute(
            "UPDATE registry_internal.registry_state SET posture = 'development' WHERE singleton",
            &[],
        )
        .await
        .unwrap();

    receiver.enqueue(ResponsePlan::Status(500)).await;
    receiver.enqueue(ResponsePlan::Development(204)).await;
    let (worker_a, worker_b) = tokio::join!(service.deliver_once(), service.deliver_once());
    let outcomes = [
        worker_a.expect("first worker returns a closed outcome"),
        worker_b.expect("second worker returns a closed outcome"),
    ];
    assert!(outcomes.contains(&HookWorkOutcome::RetryScheduled));
    assert!(outcomes.contains(&HookWorkOutcome::Idle));
    receiver.wait_for_count(1).await;
    let first_attempt = receiver.request(0).await;
    assert_exact_request(&first_attempt, &first).await;
    assert_exact_audit_outcome(
        &database,
        &audit_profile,
        &first,
        1,
        1,
        "attempt",
        "attempt-started",
    )
    .await;
    let retry_delay = delivery_retry_delay(&database, &first).await;
    assert_eq!(
        retry_delay,
        Duration::from_millis(1_000),
        "retry waits the exact compiler-produced delay after the failed attempt is finalized"
    );

    wait_until_retry_is_due(&database, &first).await;
    assert_eq!(service.deliver_once().await, Ok(HookWorkOutcome::Delivered));
    receiver.wait_for_count(2).await;
    let second_attempt = receiver.request(1).await;
    assert_exact_request(&second_attempt, &first).await;
    assert_eq!(
        header(&first_attempt, "webhook-id"),
        header(&second_attempt, "webhook-id"),
        "webhook id is stable across attempts"
    );
    assert_eq!(
        delivery_state(&database, &first).await,
        (1, "delivered".to_owned(), 2)
    );
    assert_exact_audit_outcome(
        &database,
        &audit_profile,
        &first,
        1,
        1,
        "terminal",
        "http-non-success",
    )
    .await;
    assert!(!outbox_payload_available(&database, &first).await);
    assert_eq!(
        service
            .replay(first.event_id, &first.compiled_delivery_id, 1)
            .await,
        Err(HookDeliveryError::Unavailable),
        "delivered work is never replayable"
    );

    let pending_expired = create_event(
        &database,
        &coordinator,
        &mut mutation_client,
        &plan,
        &claims,
        "delivery-payload-retention-expired",
        "expired-before-egress",
    )
    .await;
    let expired_sibling_id = "case.created.expired-sibling";
    add_sibling_delivery(&database, &pending_expired, expired_sibling_id).await;
    database
        .admin
        .execute(
            "UPDATE registry_internal.registry_outbox
                SET payload_expires_at = transaction_timestamp() - interval '1 second'
              WHERE event_id = $1",
            &[&pending_expired.event_id],
        )
        .await
        .expect("administrator expires one retained pending payload");
    let egress_before_expiry = receiver.count().await;
    assert_eq!(service.deliver_once().await, Ok(HookWorkOutcome::Idle));
    assert_eq!(receiver.count().await, egress_before_expiry);
    assert_eq!(service.deliver_once().await, Ok(HookWorkOutcome::Idle));
    assert_eq!(
        delivery_state(&database, &pending_expired).await,
        (1, "expired".to_owned(), 0)
    );
    assert!(!outbox_payload_available(&database, &pending_expired).await);
    assert_eq!(service.deliver_once().await, Ok(HookWorkOutcome::Idle));
    let expired_sibling = CapturedEvent {
        event_id: pending_expired.event_id,
        compiled_delivery_id: expired_sibling_id.to_owned(),
        ..pending_expired.clone()
    };
    assert_eq!(
        delivery_state(&database, &expired_sibling).await,
        (1, "expired".to_owned(), 0),
        "each sibling must expire after shared payload erasure"
    );
    assert_exact_audit_outcome(
        &database,
        &audit_profile,
        &expired_sibling,
        1,
        0,
        "terminal",
        "payload-expired",
    )
    .await;

    assert_exact_audit_outcome(
        &database,
        &audit_profile,
        &pending_expired,
        1,
        0,
        "terminal",
        "payload-expired",
    )
    .await;

    // A dead-lettered sibling whose shared payload was already erased still
    // owes its own expiry: it keeps its dead-letter state, gains expired_at,
    // and writes exactly one payload-expired entry, and nothing is sent.
    let erased_before_expiry = create_event(
        &database,
        &coordinator,
        &mut mutation_client,
        &plan,
        &claims,
        "delivery-payload-retention-dead-lettered",
        "dead-lettered-after-erasure",
    )
    .await;
    let dead_lettered_sibling = CapturedEvent {
        event_id: erased_before_expiry.event_id,
        compiled_delivery_id: "case.created.dead-lettered-sibling".to_owned(),
        ..erased_before_expiry.clone()
    };
    add_sibling_delivery(
        &database,
        &erased_before_expiry,
        &dead_lettered_sibling.compiled_delivery_id,
    )
    .await;
    database
        .admin
        .execute(
            "UPDATE registry_internal.registry_webhook_delivery_state
                SET state = 'dead-lettered', attempt = 1, next_attempt_at = NULL,
                    dead_lettered_at = transaction_timestamp(),
                    dead_letter_reason = 'http-non-success',
                    updated_at = transaction_timestamp()
              WHERE event_id = $1 AND compiled_delivery_id = $2",
            &[
                &dead_lettered_sibling.event_id,
                &dead_lettered_sibling.compiled_delivery_id,
            ],
        )
        .await
        .expect("administrator dead-letters the sibling");
    database
        .admin
        .execute(
            "UPDATE registry_internal.registry_outbox
                SET payload = NULL,
                    payload_expires_at = transaction_timestamp() - interval '1 second'
              WHERE event_id = $1",
            &[&erased_before_expiry.event_id],
        )
        .await
        .expect("administrator erases and expires the shared payload");
    let egress_before_erased_expiry = receiver.count().await;
    for _ in 0..2 {
        assert_eq!(service.deliver_once().await, Ok(HookWorkOutcome::Idle));
    }
    assert_eq!(receiver.count().await, egress_before_erased_expiry);
    let sibling_expiry: (String, bool) = database
        .admin
        .query_one(
            "SELECT state, expired_at IS NOT NULL
               FROM registry_internal.registry_webhook_delivery_state
              WHERE event_id = $1 AND compiled_delivery_id = $2",
            &[
                &dead_lettered_sibling.event_id,
                &dead_lettered_sibling.compiled_delivery_id,
            ],
        )
        .await
        .map(|row| (row.get(0), row.get(1)))
        .expect("administrator can inspect the sibling expiry");
    assert_eq!(
        sibling_expiry,
        ("dead-lettered".to_owned(), true),
        "a dead-lettered sibling over an erased payload still expires"
    );
    assert_exact_audit_outcome(
        &database,
        &audit_profile,
        &dead_lettered_sibling,
        1,
        1,
        "terminal",
        "payload-expired",
    )
    .await;
    assert_eq!(
        delivery_state(&database, &erased_before_expiry).await,
        (1, "expired".to_owned(), 0)
    );
    assert_eq!(service.deliver_once().await, Ok(HookWorkOutcome::Idle));
    assert_exact_audit_outcome(
        &database,
        &audit_profile,
        &dead_lettered_sibling,
        1,
        1,
        "terminal",
        "payload-expired",
    )
    .await;
    assert_eq!(
        service
            .replay(
                pending_expired.event_id,
                &pending_expired.compiled_delivery_id,
                1,
            )
            .await,
        Err(HookDeliveryError::Unavailable)
    );
    let statuses = service
        .list(100)
        .await
        .expect("bounded operator list loads");
    let expired_status = statuses
        .iter()
        .find(|status| status.event_id == pending_expired.event_id)
        .expect("expired work remains visible without values");
    assert_eq!(expired_status.state, HookDeliveryStatusKind::Expired);
    assert!(!expired_status.payload_available);
    assert_exact_audit_outcome(
        &database,
        &audit_profile,
        &first,
        1,
        2,
        "terminal",
        "delivered",
    )
    .await;
    receiver
        .enqueue(ResponsePlan::Delay(Duration::from_millis(2_500), 204))
        .await;
    receiver
        .enqueue(ResponsePlan::Delay(Duration::from_millis(2_500), 204))
        .await;
    let timeout_event = create_event(
        &database,
        &coordinator,
        &mut mutation_client,
        &plan,
        &claims,
        "delivery-timeout",
        "timeout",
    )
    .await;
    assert_eq!(
        service.deliver_once().await,
        Ok(HookWorkOutcome::RetryScheduled)
    );
    wait_until_retry_is_due(&database, &timeout_event).await;
    assert_eq!(
        service.deliver_once().await,
        Ok(HookWorkOutcome::DeadLettered)
    );
    receiver.wait_for_count(4).await;
    let timeout_first = receiver.request(2).await;
    let timeout_second = receiver.request(3).await;
    assert_eq!(
        header(&timeout_first, "webhook-id"),
        header(&timeout_second, "webhook-id")
    );
    assert_eq!(
        delivery_state(&database, &timeout_event).await,
        (1, "dead-lettered".to_owned(), 2)
    );
    assert_exact_audit_outcome(
        &database,
        &audit_profile,
        &timeout_event,
        1,
        1,
        "terminal",
        "destination-timeout",
    )
    .await;
    assert_exact_audit_outcome(
        &database,
        &audit_profile,
        &timeout_event,
        1,
        2,
        "terminal",
        "destination-timeout",
    )
    .await;

    // The operator stops waiting while the reset's commit is in flight:
    // the replay still runs to its response, so its accepted request is
    // answered once the reset commits.
    slow_delivery_state_commit(&database, "pending").await;
    tokio::select! {
        answer = service.replay(
            timeout_event.event_id,
            &timeout_event.compiled_delivery_id,
            1,
        ) => panic!("the caller leaves before the reset commits: {answer:?}"),
        () = delivery_state_commit_in_flight(&database) => {}
    }
    allow_delivery_state_commit(&database).await;
    let mut answered = Vec::new();
    for _ in 0..300 {
        answered = audit_outcomes(&database, &audit_profile, &timeout_event, 2, 0, "replay").await;
        if answered.len() == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(
        answered,
        ["replay-requested", "replay-committed"],
        "a replay whose caller left is still answered"
    );
    assert_eq!(delivery_state(&database, &timeout_event).await.0, 2);
    assert_eq!(
        service
            .replay(
                timeout_event.event_id,
                &timeout_event.compiled_delivery_id,
                1,
            )
            .await,
        Err(HookDeliveryError::Unavailable),
        "a stale generation and a nonterminal generation share one refusal"
    );
    receiver.enqueue(ResponsePlan::Status(204)).await;
    assert_eq!(service.deliver_once().await, Ok(HookWorkOutcome::Delivered));
    receiver.wait_for_count(5).await;
    let replay_request = receiver.request(4).await;
    assert_eq!(
        header(&timeout_first, "webhook-id"),
        header(&replay_request, "webhook-id"),
        "operator replay preserves the event id"
    );
    // The replay is a request before its reset and a response once the
    // reset commits, under one correlation.
    assert_eq!(
        audit_outcomes(&database, &audit_profile, &timeout_event, 2, 0, "replay").await,
        ["replay-requested", "replay-committed"],
        "an operator replay is answered once its reset commits"
    );
    assert_exact_audit_outcome(
        &database,
        &audit_profile,
        &timeout_event,
        2,
        1,
        "terminal",
        "delivered",
    )
    .await;
    database
        .admin
        .execute(
            "UPDATE registry_internal.registry_webhook_deliveries
             SET operator_replay = false
             WHERE event_id = $1 AND compiled_delivery_id = $2",
            &[&timeout_event.event_id, &timeout_event.compiled_delivery_id],
        )
        .await
        .expect("administrator installs a compiled-forbidden replay canary");
    assert_eq!(
        service
            .replay(
                timeout_event.event_id,
                &timeout_event.compiled_delivery_id,
                2,
            )
            .await,
        Err(HookDeliveryError::Unavailable)
    );

    receiver.enqueue(ResponsePlan::Status(204)).await;
    let recovered = create_event(
        &database,
        &coordinator,
        &mut mutation_client,
        &plan,
        &claims,
        "delivery-recovery",
        "recovered",
    )
    .await;
    let stale_token = Uuid::new_v4();
    database
        .admin
        .execute(
            "UPDATE registry_internal.registry_webhook_delivery_state
             SET state = 'leased', attempt = 1, next_attempt_at = NULL,
                 attempt_started_at = transaction_timestamp() - interval '10 seconds',
                 lease_expires_at = transaction_timestamp() - interval '5 seconds',
                 lease_token = $3, updated_at = transaction_timestamp()
             WHERE event_id = $1 AND compiled_delivery_id = $2",
            &[
                &recovered.event_id,
                &recovered.compiled_delivery_id,
                &stale_token,
            ],
        )
        .await
        .expect("administrator simulates one expired post-audit lease");
    assert_eq!(service.deliver_once().await, Ok(HookWorkOutcome::Idle));
    assert_eq!(
        delivery_retry_delay(&database, &recovered).await,
        Duration::from_millis(1_000),
        "interrupted work receives the same full post-finalization backoff"
    );
    wait_until_retry_is_due(&database, &recovered).await;
    assert_eq!(
        service.deliver_once().await,
        Ok(HookWorkOutcome::Delivered),
        "recovery consumes the interrupted attempt before claiming the next bounded attempt"
    );
    receiver.wait_for_count(6).await;
    assert_eq!(
        delivery_state(&database, &recovered).await,
        (1, "delivered".to_owned(), 2)
    );
    let stale_changed = database
        .admin
        .execute(
            "UPDATE registry_internal.registry_webhook_delivery_state
             SET state = 'pending', next_attempt_at = transaction_timestamp(),
                 attempt_started_at = NULL, lease_expires_at = NULL, lease_token = NULL,
                 delivered_at = NULL, updated_at = transaction_timestamp()
             WHERE event_id = $1 AND compiled_delivery_id = $2
               AND generation = 1 AND attempt = 1 AND state = 'leased'
               AND lease_token = $3",
            &[
                &recovered.event_id,
                &recovered.compiled_delivery_id,
                &stale_token,
            ],
        )
        .await
        .expect("stale-worker CAS probe executes");
    assert_eq!(
        stale_changed, 0,
        "an expired worker token has no transition authority"
    );
    assert_exact_audit_outcome(
        &database,
        &audit_profile,
        &recovered,
        1,
        1,
        "terminal",
        "worker-interrupted",
    )
    .await;
    assert_exact_audit_outcome(
        &database,
        &audit_profile,
        &recovered,
        1,
        2,
        "terminal",
        "delivered",
    )
    .await;

    receiver.enqueue(ResponsePlan::Break).await;
    receiver.enqueue(ResponsePlan::Break).await;
    let transport_event = create_event(
        &database,
        &coordinator,
        &mut mutation_client,
        &plan,
        &claims,
        "delivery-transport-unavailable",
        "transport",
    )
    .await;
    assert_eq!(
        service.deliver_once().await,
        Ok(HookWorkOutcome::RetryScheduled)
    );
    wait_until_retry_is_due(&database, &transport_event).await;
    assert_eq!(
        service.deliver_once().await,
        Ok(HookWorkOutcome::DeadLettered)
    );
    receiver.wait_for_count(8).await;
    assert_exact_audit_outcome(
        &database,
        &audit_profile,
        &transport_event,
        1,
        1,
        "terminal",
        "destination-transport-unavailable",
    )
    .await;
    assert_exact_audit_outcome(
        &database,
        &audit_profile,
        &transport_event,
        1,
        2,
        "terminal",
        "destination-transport-unavailable",
    )
    .await;

    database
        .admin
        .execute(
            "UPDATE registry_internal.registry_outbox
                SET payload_expires_at = transaction_timestamp() - interval '1 second'
              WHERE event_id = $1",
            &[&transport_event.event_id],
        )
        .await
        .expect("administrator expires one retained dead letter");
    assert_eq!(service.deliver_once().await, Ok(HookWorkOutcome::Idle));
    assert_eq!(
        delivery_state(&database, &transport_event).await,
        (1, "dead-lettered".to_owned(), 2),
        "retention erasure preserves the terminal failure state"
    );
    assert!(!outbox_payload_available(&database, &transport_event).await);
    let statuses = service
        .list(100)
        .await
        .expect("bounded operator list loads");
    let dead_letter_status = statuses
        .iter()
        .find(|status| status.event_id == transport_event.event_id)
        .expect("dead letter remains visible without values");
    assert_eq!(
        dead_letter_status.state,
        HookDeliveryStatusKind::DeadLettered
    );
    assert!(!dead_letter_status.payload_available);
    assert_eq!(
        service
            .replay(
                transport_event.event_id,
                &transport_event.compiled_delivery_id,
                1,
            )
            .await,
        Err(HookDeliveryError::Unavailable),
        "an erased dead letter cannot be replayed"
    );

    let egress_before_refusals = receiver.count().await;
    let binding_refused = create_event(
        &database,
        &coordinator,
        &mut mutation_client,
        &plan,
        &claims,
        "delivery-binding-refused",
        "binding",
    )
    .await;
    database
        .admin
        .execute(
            "UPDATE registry_internal.registry_webhook_deliveries
             SET destination_binding_digest = $3
             WHERE event_id = $1 AND compiled_delivery_id = $2",
            &[
                &binding_refused.event_id,
                &binding_refused.compiled_delivery_id,
                &"sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
            ],
        )
        .await
        .expect("administrator installs a binding mismatch canary");
    assert_eq!(service.deliver_once().await, Ok(HookWorkOutcome::Idle));
    assert_eq!(receiver.count().await, egress_before_refusals);
    assert_eq!(
        delivery_state(&database, &binding_refused).await,
        (1, "pending".to_owned(), 0),
        "a delivery captured for another recipient is blocked and keeps its attempts"
    );
    // v0.60.0 spent the attempts of such a delivery and dead-lettered it.
    database
        .admin
        .execute(
            "UPDATE registry_internal.registry_webhook_delivery_state
                SET state = 'dead-lettered', attempt = 2, next_attempt_at = NULL,
                    dead_lettered_at = transaction_timestamp(),
                    dead_letter_reason = 'destination-binding-refused'
              WHERE event_id = $1 AND compiled_delivery_id = $2",
            &[
                &binding_refused.event_id,
                &binding_refused.compiled_delivery_id,
            ],
        )
        .await
        .expect("administrator retains the dead letter an earlier release left");

    let newer_binding_refused = create_event(
        &database,
        &coordinator,
        &mut mutation_client,
        &plan,
        &claims,
        "delivery-newer-binding-refused",
        "newer-binding",
    )
    .await;
    database
        .admin
        .execute(
            "UPDATE registry_internal.registry_webhook_deliveries
             SET destination_binding_digest = $3
             WHERE event_id = $1 AND compiled_delivery_id = $2",
            &[
                &newer_binding_refused.event_id,
                &newer_binding_refused.compiled_delivery_id,
                &"sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
            ],
        )
        .await
        .expect("administrator installs a newer binding mismatch canary");
    assert_eq!(service.deliver_once().await, Ok(HookWorkOutcome::Idle));
    assert_eq!(
        delivery_state(&database, &newer_binding_refused).await,
        (1, "pending".to_owned(), 0)
    );
    assert_eq!(receiver.count().await, egress_before_refusals);
    assert_eq!(
        blocked_by_destination(&service).await,
        [(DESTINATION_ID.to_owned(), 1, 1)],
        "startup reports a retained delivery and a replayable dead letter without a recipient"
    );
    let dead_letter = service
        .list(100)
        .await
        .expect("operator listing includes the dead letter")
        .into_iter()
        .find(|status| status.event_id == binding_refused.event_id)
        .expect("the superseded dead letter remains visible");
    assert_eq!(
        dead_letter.dead_letter_reason,
        Some(HookDeliveryFailureReason::DestinationBindingRefused)
    );
    assert_eq!(dead_letter.blocked_reason, None);
    assert!(!dead_letter.binding_active);
    let statuses = service
        .list(1)
        .await
        .expect("operator listing remains available under the corrected binding");
    let binding_status = statuses
        .first()
        .expect("the newest superseded delivery remains visible");
    assert_eq!(binding_status.event_id, newer_binding_refused.event_id);
    assert_eq!(
        binding_status.blocked_reason,
        Some(HookDeliveryFailureReason::DestinationBindingRefused)
    );
    assert_eq!(binding_status.dead_letter_reason, None);
    assert!(!binding_status.binding_active);
    assert!(binding_status.discard_eligible);
    assert_eq!(
        service
            .replay(
                binding_refused.event_id,
                &binding_refused.compiled_delivery_id,
                1,
            )
            .await,
        Err(HookDeliveryError::Unavailable),
        "replay fails closed when the current destination does not match the captured binding"
    );
    assert_eq!(
        service
            .discard(
                newer_binding_refused.event_id,
                &newer_binding_refused.compiled_delivery_id,
                1,
            )
            .await,
        Ok(2),
        "explicit discard closes the newest retained work without replaying it"
    );
    assert_eq!(receiver.count().await, egress_before_refusals);
    assert_eq!(
        audit_outcomes(
            &database,
            &audit_profile,
            &newer_binding_refused,
            2,
            0,
            "discard",
        )
        .await
        .as_slice(),
        ["discard-requested", "discard-committed"],
    );
    let statuses = service
        .list(1)
        .await
        .expect("bounded listing advances past discarded work");
    let remaining = statuses
        .first()
        .expect("the older retained delivery becomes visible");
    assert_eq!(remaining.event_id, binding_refused.event_id);
    assert!(remaining.payload_available);
    assert!(remaining.discard_eligible);
    assert_eq!(
        service
            .discard(
                binding_refused.event_id,
                &binding_refused.compiled_delivery_id,
                1,
            )
            .await,
        Ok(2),
        "the operator can drain a retained backlog through a bounded list"
    );
    assert_eq!(
        audit_outcomes(&database, &audit_profile, &binding_refused, 2, 2, "discard",)
            .await
            .as_slice(),
        ["discard-requested", "discard-committed"],
    );
    let restarted_service = HookDeliveryService::new(
        pool.clone(),
        Arc::clone(&destinations),
        hook_handlers(&compiled, &identity.activation_id),
        Arc::new(compiled.clone()),
        identity.clone(),
        "webhook-delivery-instance",
        lock_key,
        Duration::from_secs(2),
        database.audit(audit_profile.clone()),
    );
    assert!(
        blocked_by_destination(&restarted_service).await.is_empty(),
        "explicitly discarded retained work is no longer blocked"
    );
    let statuses = restarted_service
        .list(100)
        .await
        .expect("discarded work remains visible as expired metadata");
    let discarded = statuses
        .iter()
        .find(|status| status.event_id == binding_refused.event_id)
        .expect("discarded delivery remains visible");
    assert_eq!(discarded.generation, 2);
    assert_eq!(discarded.state, HookDeliveryStatusKind::Expired);
    assert!(!discarded.payload_available);
    assert!(!discarded.discard_eligible);
    assert_eq!(discarded.dead_letter_reason, None);
    assert_eq!(
        delivery_state(&database, &newer_binding_refused).await,
        (2, "expired".to_owned(), 0),
    );

    let payload_refused = create_event(
        &database,
        &coordinator,
        &mut mutation_client,
        &plan,
        &claims,
        "delivery-payload-refused",
        "payload",
    )
    .await;
    database
        .admin
        .execute(
            "UPDATE registry_internal.registry_outbox
             SET payload = $2
             WHERE event_id = $1",
            &[
                &payload_refused.event_id,
                &br#"{"label":"tampered"}"#.as_slice(),
            ],
        )
        .await
        .expect("administrator installs a payload tamper canary");
    assert_eq!(
        service.deliver_once().await,
        Ok(HookWorkOutcome::RetryScheduled)
    );
    assert_eq!(receiver.count().await, egress_before_refusals);
    assert_exact_audit_outcome(
        &database,
        &audit_profile,
        &payload_refused,
        1,
        1,
        "terminal",
        "payload-refused",
    )
    .await;
    wait_until_retry_is_due(&database, &payload_refused).await;
    assert_eq!(
        service.deliver_once().await,
        Ok(HookWorkOutcome::DeadLettered)
    );
    assert_eq!(receiver.count().await, egress_before_refusals);
    assert_exact_audit_outcome(
        &database,
        &audit_profile,
        &payload_refused,
        1,
        2,
        "terminal",
        "payload-refused",
    )
    .await;

    let audit_refused = create_event(
        &database,
        &coordinator,
        &mut mutation_client,
        &plan,
        &claims,
        "delivery-audit-refused",
        "audit",
    )
    .await;
    // A destination that refuses the attempt entry: the lease rolls back with
    // it and nothing leaves the process.
    database.audit_capture().fail_after(0);
    assert_eq!(
        service.deliver_once().await,
        Err(HookDeliveryError::Unavailable)
    );
    assert_eq!(receiver.count().await, egress_before_refusals);
    assert_eq!(
        delivery_state(&database, &audit_refused).await,
        (1, "pending".to_owned(), 0)
    );
    // The refused writer stays failed; a worker opened over the recovered
    // destination delivers the same work.
    database.audit_capture().restore();
    let service = HookDeliveryService::new(
        pool.clone(),
        Arc::clone(&destinations),
        hook_handlers(&compiled, &identity.activation_id),
        Arc::new(compiled.clone()),
        identity.clone(),
        "webhook-delivery-instance",
        lock_key,
        Duration::from_secs(2),
        database.audit(audit_profile.clone()),
    );
    receiver.enqueue(ResponsePlan::Status(204)).await;
    assert_eq!(service.deliver_once().await, Ok(HookWorkOutcome::Delivered));
    receiver.wait_for_count(egress_before_refusals + 1).await;
    assert_eq!(
        delivery_state(&database, &audit_refused).await,
        (1, "delivered".to_owned(), 1)
    );
    assert_exact_audit_outcome(
        &database,
        &audit_profile,
        &audit_refused,
        1,
        1,
        "terminal",
        "delivered",
    )
    .await;
    // A disposition whose commit fails is never recorded as done: the
    // journal keeps only the attempt, and expiry recovery answers it.
    let commit_egress_before = receiver.count().await;
    receiver.enqueue(ResponsePlan::Status(204)).await;
    let commit_refused = create_event(
        &database,
        &coordinator,
        &mut mutation_client,
        &plan,
        &claims,
        "delivery-terminal-commit-refused",
        "terminal-commit",
    )
    .await;
    refuse_delivery_state_commit(&database, "delivered").await;
    assert_eq!(
        service.deliver_once().await,
        Err(HookDeliveryError::Unavailable)
    );
    allow_delivery_state_commit(&database).await;
    receiver.wait_for_count(commit_egress_before + 1).await;
    assert_eq!(
        delivery_state(&database, &commit_refused).await,
        (1, "leased".to_owned(), 1),
        "the rolled-back disposition leaves the lease for expiry recovery"
    );
    assert_no_audit_outcome(&database, &audit_profile, &commit_refused, 1, 1, "terminal").await;
    expire_lease(&database, &commit_refused).await;
    service
        .deliver_once()
        .await
        .expect("expiry recovery answers the interrupted attempt");
    assert_exact_audit_outcome(
        &database,
        &audit_profile,
        &commit_refused,
        1,
        1,
        "terminal",
        "worker-interrupted",
    )
    .await;
    assert_eq!(
        failure_reasons(&service, &commit_refused).await,
        (None, Some(HookDeliveryFailureReason::WorkerInterrupted))
    );
    assert_eq!(
        service
            .discard(
                commit_refused.event_id,
                &commit_refused.compiled_delivery_id,
                1,
            )
            .await,
        Ok(2),
        "the recovered pending attempt is explicitly closed before later queue scenarios"
    );

    // A lease whose commit fails after its attempt was recorded sends
    // nothing, and its attempt is answered as interrupted.
    let lease_egress_before = receiver.count().await;
    let lease_refused = create_event(
        &database,
        &coordinator,
        &mut mutation_client,
        &plan,
        &claims,
        "delivery-lease-commit-refused",
        "lease-commit",
    )
    .await;
    refuse_delivery_state_commit(&database, "leased").await;
    assert_eq!(
        service.deliver_once().await,
        Err(HookDeliveryError::Unavailable)
    );
    allow_delivery_state_commit(&database).await;
    assert_eq!(receiver.count().await, lease_egress_before, "no egress");
    assert_eq!(
        delivery_state(&database, &lease_refused).await,
        (1, "pending".to_owned(), 0)
    );
    assert_exact_audit_outcome(
        &database,
        &audit_profile,
        &lease_refused,
        1,
        1,
        "attempt",
        "attempt-started",
    )
    .await;
    assert_exact_audit_outcome(
        &database,
        &audit_profile,
        &lease_refused,
        1,
        1,
        "terminal",
        "worker-interrupted",
    )
    .await;
    receiver.enqueue(ResponsePlan::Status(204)).await;
    assert_eq!(
        service.deliver_once().await,
        Ok(HookWorkOutcome::Delivered),
        "the refused lease is claimed again once the commit succeeds"
    );

    let terminal_egress_before = receiver.count().await;
    let terminal_response_release = Arc::new(Notify::new());

    receiver
        .enqueue(ResponsePlan::Gate(
            Arc::clone(&terminal_response_release),
            204,
        ))
        .await;
    let terminal_audit_refused = create_event(
        &database,
        &coordinator,
        &mut mutation_client,
        &plan,
        &claims,
        "delivery-terminal-audit-refused",
        "terminal-audit",
    )
    .await;
    let service_for_terminal_fault = service.clone();
    let attempt = tokio::spawn(async move { service_for_terminal_fault.deliver_once().await });
    receiver.wait_for_count(terminal_egress_before + 1).await;
    database.audit_capture().fail_after(0);
    terminal_response_release.notify_one();
    assert_eq!(
        attempt.await.expect("terminal audit fault task joins"),
        Err(HookDeliveryError::Unavailable)
    );
    database.audit_capture().restore();
    let service = HookDeliveryService::new(
        pool.clone(),
        Arc::clone(&destinations),
        hook_handlers(&compiled, &identity.activation_id),
        Arc::new(compiled.clone()),
        identity.clone(),
        "webhook-delivery-instance",
        lock_key,
        Duration::from_secs(2),
        database.audit(audit_profile.clone()),
    );
    // The terminal is recorded only after its disposition commits, so the
    // refused entry leaves the committed disposition without it: the writer
    // then refuses every later entry until the destination is repaired.
    assert_eq!(
        delivery_state(&database, &terminal_audit_refused).await,
        (1, "delivered".to_owned(), 1),
        "the terminal entry follows the committed disposition"
    );
    assert_no_audit_outcome(
        &database,
        &audit_profile,
        &terminal_audit_refused,
        1,
        1,
        "terminal",
    )
    .await;

    // Sibling deliveries share one envelope. Their terminal transactions
    // serialize on the outbox row so the last terminal sibling erases the
    // payload without making either committed delivery fail.
    receiver.enqueue(ResponsePlan::Status(204)).await;
    receiver.enqueue(ResponsePlan::Status(204)).await;
    let concurrent_siblings = create_event(
        &database,
        &coordinator,
        &mut mutation_client,
        &plan,
        &claims,
        "delivery-concurrent-siblings",
        "concurrent-siblings",
    )
    .await;
    let concurrent_sibling_id = "case.created.concurrent-sibling-webhook";
    add_sibling_delivery(&database, &concurrent_siblings, concurrent_sibling_id).await;
    let (first_sibling, second_sibling) =
        tokio::join!(service.deliver_once(), service.deliver_once());
    assert_eq!(first_sibling, Ok(HookWorkOutcome::Delivered));
    assert_eq!(second_sibling, Ok(HookWorkOutcome::Delivered));
    assert!(!outbox_payload_available(&database, &concurrent_siblings).await);
    let terminal_sibling_states = database
        .admin
        .query(
            "SELECT state
               FROM registry_internal.registry_webhook_delivery_state
              WHERE event_id = $1
              ORDER BY compiled_delivery_id",
            &[&concurrent_siblings.event_id],
        )
        .await
        .expect("administrator reads both terminal siblings")
        .into_iter()
        .map(|row| row.get::<_, String>(0))
        .collect::<Vec<_>>();
    assert_eq!(terminal_sibling_states, ["delivered", "delivered"]);

    // Discard continues in an owned task after an operator client stops
    // waiting, so an accepted request is always answered after the database
    // commit resolves.
    let cancelled_discard = create_event(
        &database,
        &coordinator,
        &mut mutation_client,
        &plan,
        &claims,
        "delivery-discard-cancelled-client",
        "discard-cancelled-client",
    )
    .await;
    slow_delivery_state_commit(&database, "expired").await;
    tokio::select! {
        answer = service.discard(
            cancelled_discard.event_id,
            &cancelled_discard.compiled_delivery_id,
            1,
        ) => panic!("the operator client leaves while the discard commit is in flight: {answer:?}"),
        () = delivery_state_commit_in_flight(&database) => {}
    }
    allow_delivery_state_commit(&database).await;
    let mut discard_answered = Vec::new();
    for _ in 0..300 {
        discard_answered = audit_outcomes(
            &database,
            &audit_profile,
            &cancelled_discard,
            2,
            0,
            "discard",
        )
        .await;
        if discard_answered.len() == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(
        discard_answered,
        ["discard-requested", "discard-committed"],
        "a discard whose caller left still answers its accepted request"
    );
    assert_eq!(
        delivery_state(&database, &cancelled_discard).await,
        (2, "expired".to_owned(), 0)
    );
    assert!(!outbox_payload_available(&database, &cancelled_discard).await);

    // One event may feed more than one compiled delivery. Discarding one
    // delivery must leave the shared envelope available to every sibling
    // that can still send or replay it.
    let sibling_event = create_event(
        &database,
        &coordinator,
        &mut mutation_client,
        &plan,
        &claims,
        "delivery-discard-sibling",
        "sibling",
    )
    .await;
    let sibling_delivery_id = "case.created.sibling-webhook";
    add_sibling_delivery(&database, &sibling_event, sibling_delivery_id).await;
    assert_eq!(
        service
            .discard(
                sibling_event.event_id,
                &sibling_event.compiled_delivery_id,
                1,
            )
            .await,
        Ok(2)
    );
    assert!(
        outbox_payload_available(&database, &sibling_event).await,
        "discard preserves payload bytes while a sibling delivery still needs them"
    );
    let statuses = service.list(100).await.expect("sibling states list");
    let discarded = statuses
        .iter()
        .find(|status| {
            status.event_id == sibling_event.event_id
                && status.compiled_delivery_id == sibling_event.compiled_delivery_id
        })
        .expect("discarded member remains visible");
    let sibling = statuses
        .iter()
        .find(|status| {
            status.event_id == sibling_event.event_id
                && status.compiled_delivery_id == sibling_delivery_id
        })
        .expect("retained sibling remains visible");
    assert!(!discarded.payload_available);
    assert!(sibling.payload_available);

    database
        .admin
        .execute(
            "UPDATE registry_internal.registry_webhook_delivery_state
                SET state = 'leased', attempt = 1, next_attempt_at = NULL,
                    attempt_started_at = transaction_timestamp(),
                    lease_expires_at = transaction_timestamp() + interval '10 minutes',
                    lease_token = gen_random_uuid()
              WHERE event_id = $1 AND compiled_delivery_id = $2",
            &[&sibling_event.event_id, &sibling_delivery_id],
        )
        .await
        .expect("administrator installs an active lease canary");
    let active_lease = service
        .list(100)
        .await
        .expect("active lease lists")
        .into_iter()
        .find(|status| {
            status.event_id == sibling_event.event_id
                && status.compiled_delivery_id == sibling_delivery_id
        })
        .expect("active sibling lease remains visible");
    assert_eq!(active_lease.state, HookDeliveryStatusKind::Leased);
    assert!(!active_lease.discard_eligible);
    assert_eq!(
        service
            .discard(sibling_event.event_id, sibling_delivery_id, 1)
            .await,
        Err(HookDeliveryError::Unavailable),
        "discard never races a live delivery lease"
    );
    database
        .admin
        .execute(
            "UPDATE registry_internal.registry_webhook_delivery_state
                SET attempt_started_at = transaction_timestamp() - interval '2 minutes',
                    lease_expires_at = transaction_timestamp() - interval '1 minute'
              WHERE event_id = $1 AND compiled_delivery_id = $2",
            &[&sibling_event.event_id, &sibling_delivery_id],
        )
        .await
        .expect("administrator expires the lease canary");
    let expired_lease = service
        .list(100)
        .await
        .expect("expired lease lists")
        .into_iter()
        .find(|status| {
            status.event_id == sibling_event.event_id
                && status.compiled_delivery_id == sibling_delivery_id
        })
        .expect("expired sibling lease remains visible");
    assert_eq!(expired_lease.state, HookDeliveryStatusKind::Leased);
    assert!(expired_lease.discard_eligible);
    assert_eq!(
        service
            .discard(sibling_event.event_id, sibling_delivery_id, 1)
            .await,
        Ok(2),
        "an expired lease is explicitly recoverable once proposal receipt recovery is clear"
    );
    assert!(!outbox_payload_available(&database, &sibling_event).await);

    // A runtime may start against an already activated database before the
    // successor migration adds the optional reason column. Listing and
    // delivery continue with the reason omitted until that migration runs.
    database
        .admin
        .batch_execute(
            "ALTER TABLE registry_internal.registry_webhook_delivery_state
                 DROP COLUMN dead_letter_reason",
        )
        .await
        .expect("administrator presents the prior active storage shape");
    let legacy_storage_service = HookDeliveryService::new(
        pool.clone(),
        Arc::clone(&destinations),
        hook_handlers(&compiled, &identity.activation_id),
        Arc::new(compiled.clone()),
        identity.clone(),
        "webhook-delivery-instance",
        lock_key,
        Duration::from_secs(2),
        database.audit(audit_profile.clone()),
    );
    legacy_storage_service
        .list(100)
        .await
        .expect("operator list supports the prior active storage shape");
    receiver.enqueue(ResponsePlan::Status(500)).await;
    receiver.enqueue(ResponsePlan::Status(500)).await;
    let legacy_dead_letter = create_event(
        &database,
        &coordinator,
        &mut mutation_client,
        &plan,
        &claims,
        "delivery-prior-storage",
        "prior-storage",
    )
    .await;
    assert_eq!(
        legacy_storage_service.deliver_once().await,
        Ok(HookWorkOutcome::RetryScheduled)
    );
    wait_until_retry_is_due(&database, &legacy_dead_letter).await;
    assert_eq!(
        legacy_storage_service.deliver_once().await,
        Ok(HookWorkOutcome::DeadLettered)
    );
    let statuses = legacy_storage_service
        .list(100)
        .await
        .expect("dead letters on the prior active storage shape remain listable");
    let legacy_status = statuses
        .iter()
        .find(|status| status.event_id == legacy_dead_letter.event_id)
        .expect("prior-shape dead letter remains visible");
    assert_eq!(legacy_status.dead_letter_reason, None);

    assert_webhook_audits_are_closed_and_value_free(&database).await;

    drop(mutation_client);
    drop(service);
    drop(pool);
    receiver.stop().await;
    database.cleanup().await;
}

/// Make the commit of any delivery transition into `state` fail, after
/// every statement in its transaction succeeded.
async fn refuse_delivery_state_commit(database: &TestDatabase, state: &str) {
    database
        .admin
        .batch_execute(&format!(
            "CREATE OR REPLACE FUNCTION public.test_refuse_delivery_commit()
               RETURNS trigger LANGUAGE plpgsql AS $$
             BEGIN
               IF NEW.state = '{state}' THEN
                 RAISE EXCEPTION 'test refuses this delivery commit';
               END IF;
               RETURN NEW;
             END $$;
             GRANT EXECUTE ON FUNCTION public.test_refuse_delivery_commit() TO PUBLIC;
             CREATE CONSTRAINT TRIGGER test_refuse_delivery_commit
               AFTER UPDATE ON registry_internal.registry_webhook_delivery_state
               DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
               EXECUTE FUNCTION public.test_refuse_delivery_commit();"
        ))
        .await
        .expect("administrator installs the commit refusal");
}

/// Hold the commit of any delivery transition into `state` for a second,
/// after every statement in its transaction succeeded.
async fn slow_delivery_state_commit(database: &TestDatabase, state: &str) {
    database
        .admin
        .batch_execute(&format!(
            "CREATE OR REPLACE FUNCTION public.test_refuse_delivery_commit()
               RETURNS trigger LANGUAGE plpgsql AS $$
             BEGIN
               IF NEW.state = '{state}' THEN
                 PERFORM pg_sleep(2);
               END IF;
               RETURN NEW;
             END $$;
             GRANT EXECUTE ON FUNCTION public.test_refuse_delivery_commit() TO PUBLIC;
             CREATE CONSTRAINT TRIGGER test_refuse_delivery_commit
               AFTER UPDATE ON registry_internal.registry_webhook_delivery_state
               DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
               EXECUTE FUNCTION public.test_refuse_delivery_commit();"
        ))
        .await
        .expect("administrator installs the commit delay");
}

/// Wait until a commit is inside the delay [`slow_delivery_state_commit`]
/// installed.
async fn delivery_state_commit_in_flight(database: &TestDatabase) {
    while !database
        .admin
        .query_one(
            "SELECT EXISTS (SELECT 1 FROM pg_stat_activity
               WHERE datname = current_database() AND wait_event = 'PgSleep')",
            &[],
        )
        .await
        .expect("administrator reads the waiting commit")
        .get::<_, bool>(0)
    {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

async fn allow_delivery_state_commit(database: &TestDatabase) {
    database
        .admin
        .batch_execute(
            "DROP TRIGGER test_refuse_delivery_commit
               ON registry_internal.registry_webhook_delivery_state;
             DROP FUNCTION public.test_refuse_delivery_commit();",
        )
        .await
        .expect("administrator removes the commit refusal");
}

/// The dead-letter reason and the last failure reason the operator list
/// shows for `event`.
async fn failure_reasons(
    service: &HookDeliveryService,
    event: &CapturedEvent,
) -> (
    Option<HookDeliveryFailureReason>,
    Option<HookDeliveryFailureReason>,
) {
    let status = service
        .list(100)
        .await
        .unwrap()
        .into_iter()
        .find(|row| row.event_id == event.event_id)
        .unwrap();
    (status.dead_letter_reason, status.last_failure_reason)
}

async fn expire_lease(database: &TestDatabase, event: &CapturedEvent) {
    database
        .admin
        .execute(
            // Move the whole lease into the past, keeping its captured length.
            "UPDATE registry_internal.registry_webhook_delivery_state
                SET attempt_started_at = attempt_started_at
                        - (lease_expires_at - attempt_started_at) - interval '1 second',
                    lease_expires_at = attempt_started_at - interval '1 second'
              WHERE event_id = $1 AND state = 'leased'",
            &[&event.event_id],
        )
        .await
        .expect("administrator expires the lease");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn real_postgres_webhook_delivery_finishes_prior_package_work_after_compatible_upgrade() {
    let receiver = HttpsReceiver::start().await;
    let database = TestDatabase::create(6).await;
    let (migration, migration_task) = database.connect_migration().await;
    let compiled = compiled_registry();
    database.provision_policy_roles(&compiled).await;
    install_compiled_schema(&migration, &compiled, &database.runtime_role)
        .await
        .expect("migration installs hook delivery state");
    let original_identity = initialize_compiled_registry_state_with_posture_for_test(
        &migration,
        &database.runtime_role,
        &compiled,
        registry_state_test_identity(),
        registry_platform_config::Posture::Development,
    )
    .await
    .expect("migration initializes active package identity with empty history");
    migration_task.abort();

    let fixture = DestinationFixture::new(&receiver);
    let destinations = Arc::new(fixture.activate(&compiled));
    let pool = database
        .runtime_config
        .build_pool()
        .expect("bounded runtime pool builds");
    let audit_profile = AuditProfile::production_from_secret_bytes(vec![0x7c; 32].into())
        .expect("test owns a keyed audit profile");
    let lock_key = RegistryLockKey::derive("webhook-delivery-registry")
        .expect("test lock identity is bounded")
        .for_posture(registry_platform_config::Posture::Development);
    let coordinator = MutationTransaction::new_with_event_destinations(
        lock_key,
        Duration::from_secs(2),
        original_identity.clone(),
        "webhook-delivery-instance",
        database.audit(audit_profile.clone()),
        Some(Arc::clone(&destinations)),
    );
    let plan = MutationPlan::from_compiled(&compiled, "records.case.create")
        .expect("create plan retains the exact compiler delivery");
    let claims = mutation_claims(&compiled);
    let mut mutation_client = pool
        .get_for_test()
        .await
        .expect("runtime mutation connection is available");
    let captured = create_event(
        &database,
        &coordinator,
        &mut mutation_client,
        &plan,
        &claims,
        "delivery-before-compatible-upgrade",
        "captured-before-upgrade",
    )
    .await;
    assert_eq!(
        captured.delivery_activation_id,
        original_identity.activation_id
    );
    assert_eq!(
        captured.data_schema,
        compiled.event_deliveries().deliveries[0].data_schema
    );

    let successor_identity = ExpectedRegistryIdentity {
        package_digest: SUCCESSOR_PACKAGE_REVISION.to_owned(),
        activation_id: registry_breg::postgres::test_activation_id(SUCCESSOR_PACKAGE_REVISION),
        schema_fingerprint: SUCCESSOR_SCHEMA_FINGERPRINT.to_owned(),
        ..original_identity
    };
    let changed = database
        .admin
        .execute(
            "UPDATE registry_internal.registry_state
                SET active_package_digest = $1, schema_fingerprint = $2,
                    active_activation_id = $3::text::uuid
              WHERE singleton",
            &[
                &successor_identity.package_digest,
                &successor_identity.schema_fingerprint,
                &successor_identity.activation_id,
            ],
        )
        .await
        .expect("compatible successor identity activates");
    assert_eq!(changed, 1);

    let service = HookDeliveryService::new(
        pool.clone(),
        Arc::clone(&destinations),
        hook_handlers(&compiled, &successor_identity.activation_id),
        Arc::new(compiled.clone()),
        successor_identity,
        "webhook-delivery-instance",
        lock_key,
        Duration::from_secs(2),
        database.audit(audit_profile.clone()),
    );
    assert!(
        blocked_by_destination(&service).await.is_empty(),
        "unchanged destination remains compatible with retained work"
    );
    receiver.enqueue(ResponsePlan::Status(204)).await;
    assert_eq!(
        service.deliver_once().await,
        Ok(HookWorkOutcome::Delivered),
        "the successor worker delivers immutable work captured by the prior package"
    );
    receiver.wait_for_count(1).await;
    assert_exact_request(&receiver.request(0).await, &captured).await;
    assert_exact_audit_outcome(
        &database,
        &audit_profile,
        &captured,
        1,
        1,
        "terminal",
        "delivered",
    )
    .await;
    let payload_available: bool = database
        .admin
        .query_one(
            "SELECT payload IS NOT NULL
               FROM registry_internal.registry_outbox
              WHERE event_id = $1",
            &[&captured.event_id],
        )
        .await
        .expect("administrator can inspect post-delivery retention state")
        .get(0);
    assert!(
        !payload_available,
        "successful delivery atomically erases values"
    );

    drop(mutation_client);
    drop(service);
    drop(pool);
    receiver.stop().await;
    database.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn real_postgres_adding_a_previous_key_keeps_retained_delivery_deliverable() {
    let receiver = HttpsReceiver::start().await;
    let database = TestDatabase::create(6).await;
    let (migration, migration_task) = database.connect_migration().await;
    let compiled = compiled_registry();
    database.provision_policy_roles(&compiled).await;
    install_compiled_schema(&migration, &compiled, &database.runtime_role)
        .await
        .unwrap();
    let identity = initialize_compiled_registry_state_with_posture_for_test(
        &migration,
        &database.runtime_role,
        &compiled,
        registry_state_test_identity(),
        registry_platform_config::Posture::Development,
    )
    .await
    .unwrap();
    migration_task.abort();

    let fixture = DestinationFixture::new(&receiver);
    let original = Arc::new(fixture.activate(&compiled));
    let pool = database.runtime_config.build_pool().unwrap();
    let audit_profile = AuditProfile::production_from_secret_bytes(vec![0x7c; 32].into()).unwrap();
    let lock_key = RegistryLockKey::derive("webhook-delivery-registry")
        .unwrap()
        .for_posture(registry_platform_config::Posture::Development);
    let coordinator = MutationTransaction::new_with_event_destinations(
        lock_key,
        Duration::from_secs(2),
        identity.clone(),
        "webhook-delivery-instance",
        database.audit(audit_profile.clone()),
        Some(original.clone()),
    );
    let plan = MutationPlan::from_compiled(&compiled, "records.case.create").unwrap();
    let mut connection = pool.get_for_test().await.unwrap();
    let captured = create_event(
        &database,
        &coordinator,
        &mut connection,
        &plan,
        &mutation_claims(&compiled),
        "delivery-before-rotation",
        "captured-before-rotation",
    )
    .await;
    drop(connection);
    drop(coordinator);

    let new_key = [7; 32];
    write_secret(&fixture.secret_root.join(KEY_REF_CANARY), &new_key);
    write_secret(&fixture.secret_root.join("previous-key"), HMAC_KEY);
    let rotated = Arc::new(fixture.activate_with_previous(
        &compiled,
        "      previousHmacSha256KeyRef: secret:file/previous-key\n",
    ));
    assert_eq!(original.binding_digest(), rotated.binding_digest());
    let service = HookDeliveryService::new(
        pool.clone(),
        rotated,
        hook_handlers(&compiled, &identity.activation_id),
        Arc::new(compiled),
        identity,
        "webhook-delivery-instance",
        lock_key,
        Duration::from_secs(2),
        database.audit(audit_profile),
    );
    assert!(blocked_by_destination(&service).await.is_empty());
    receiver.enqueue(ResponsePlan::Status(204)).await;
    assert_eq!(service.deliver_once().await, Ok(HookWorkOutcome::Delivered));
    receiver.wait_for_count(1).await;
    let request = receiver.request(0).await;
    assert_eq!(request.body, captured.payload);
    assert_eq!(
        header(&request, "webhook-id"),
        captured.event_id.to_string()
    );
    let signatures: Vec<_> = header(&request, "webhook-signature").split(' ').collect();
    assert_eq!(signatures.len(), 2);
    verify_request(&request, &new_key);
    verify_request(&request, HMAC_KEY);
    for (key, expected) in [(&new_key[..], signatures[0]), (HMAC_KEY, signatures[1])] {
        let keys = DeliveryKeys::new(DeliveryKey::new(key).unwrap(), None).unwrap();
        let timestamp = header(&request, "webhook-timestamp").parse().unwrap();
        assert_eq!(
            registry_platform_crypto::delivery_signature::sign(
                &keys,
                header(&request, "webhook-id"),
                timestamp,
                &request.body,
            )
            .unwrap(),
            expected
        );
    }
    drop(service);
    drop(pool);
    receiver.stop().await;
    database.cleanup().await;
}

/// A destination without an attempt limit is retried for 88 hours: a receiver
/// that comes back on the last attempt still gets the exact event, signed
/// afresh, and an operator can send it again after that.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn real_postgres_a_destination_without_a_limit_is_retried_a_hundred_times() {
    let receiver = HttpsReceiver::start().await;
    let database = TestDatabase::create(6).await;
    let (migration, migration_task) = database.connect_migration().await;
    let compiled = compiled_registry();
    database.provision_policy_roles(&compiled).await;
    install_compiled_schema(&migration, &compiled, &database.runtime_role)
        .await
        .unwrap();
    let identity = initialize_compiled_registry_state_with_posture_for_test(
        &migration,
        &database.runtime_role,
        &compiled,
        registry_state_test_identity(),
        registry_platform_config::Posture::Development,
    )
    .await
    .unwrap();
    migration_task.abort();

    let fixture = DestinationFixture::new(&receiver);
    let stated = fixture.runtime_config_with_hooks_yaml("");
    let unlimited = stated.replace("        maximumAttempts: 2\n", "");
    assert_ne!(stated, unlimited);
    let destinations = Arc::new(
        parse_runtime_config(
            &unlimited,
            registry_platform_config::DeclaredPosture {
                posture: registry_platform_config::Posture::Development,
                source: registry_platform_config::PostureSource::Flag,
            },
        )
        .unwrap()
        .activate_event_destinations(&compiled)
        .unwrap(),
    );
    let pool = database.runtime_config.build_pool().unwrap();
    let audit_profile = AuditProfile::production_from_secret_bytes(vec![0x7e; 32].into()).unwrap();
    let lock_key = RegistryLockKey::derive("webhook-delivery-registry")
        .unwrap()
        .for_posture(registry_platform_config::Posture::Development);
    let coordinator = MutationTransaction::new_with_event_destinations(
        lock_key,
        Duration::from_secs(2),
        identity.clone(),
        "webhook-delivery-instance",
        database.audit(audit_profile.clone()),
        Some(Arc::clone(&destinations)),
    );
    let plan = MutationPlan::from_compiled(&compiled, "records.case.create").unwrap();
    let claims = mutation_claims(&compiled);
    let mut connection = pool.get_for_test().await.unwrap();
    let event = create_event(
        &database,
        &coordinator,
        &mut connection,
        &plan,
        &claims,
        "receiver-away-for-a-weekend",
        "weekend",
    )
    .await;
    let service = HookDeliveryService::new(
        pool.clone(),
        destinations,
        hook_handlers(&compiled, &identity.activation_id),
        Arc::new(compiled),
        identity,
        "webhook-delivery-instance",
        lock_key,
        Duration::from_secs(2),
        database.audit(audit_profile),
    );

    // The waits themselves are 88 hours, so the test moves the stored row to
    // the attempt before the one it observes.
    for (request, (attempts_made, wait_seconds)) in
        [(0, 1), (5, 32), (11, 2_048), (12, 3_600), (98, 3_600)]
            .into_iter()
            .enumerate()
    {
        make_retry_due(&database, &event, attempts_made).await;
        receiver.enqueue(ResponsePlan::Status(503)).await;
        assert_eq!(
            service.deliver_once().await,
            Ok(HookWorkOutcome::RetryScheduled)
        );
        assert_eq!(
            delivery_state(&database, &event).await,
            (1, "pending".to_owned(), attempts_made + 1)
        );
        assert_eq!(
            delivery_retry_delay(&database, &event).await.as_secs(),
            wait_seconds
        );
        assert_exact_request(&receiver.request(request).await, &event).await;
    }

    // The signature covers a timestamp in whole seconds.
    tokio::time::sleep(Duration::from_millis(1_100)).await;
    make_retry_due(&database, &event, 99).await;
    receiver.enqueue(ResponsePlan::Status(503)).await;
    assert_eq!(
        service.deliver_once().await,
        Ok(HookWorkOutcome::DeadLettered)
    );
    assert_eq!(
        delivery_state(&database, &event).await,
        (1, "dead-lettered".to_owned(), 100)
    );
    let (first, last) = (receiver.request(0).await, receiver.request(5).await);
    assert_exact_request(&last, &event).await;
    for signed in ["webhook-timestamp", "webhook-signature"] {
        assert_ne!(header(&first, signed), header(&last, signed));
    }

    assert_eq!(
        service
            .replay(event.event_id, &event.compiled_delivery_id, 1)
            .await,
        Ok(2)
    );
    receiver.enqueue(ResponsePlan::Status(204)).await;
    assert_eq!(service.deliver_once().await, Ok(HookWorkOutcome::Delivered));
    assert_exact_request(&receiver.request(6).await, &event).await;

    // An event that outlives its body still says why it never arrived.
    let outlived = create_event(
        &database,
        &coordinator,
        &mut connection,
        &plan,
        &claims,
        "receiver-away-for-longer",
        "longer",
    )
    .await;
    receiver.enqueue(ResponsePlan::Status(503)).await;
    assert_eq!(
        service.deliver_once().await,
        Ok(HookWorkOutcome::RetryScheduled)
    );
    database
        .admin
        .execute(
            "UPDATE registry_internal.registry_outbox
                SET payload_expires_at = transaction_timestamp() - interval '1 second'
              WHERE event_id = $1",
            &[&outlived.event_id],
        )
        .await
        .unwrap();
    assert_eq!(service.deliver_once().await, Ok(HookWorkOutcome::Idle));
    assert_eq!(
        delivery_state(&database, &outlived).await,
        (1, "expired".to_owned(), 1)
    );
    assert_eq!(
        failure_reasons(&service, &outlived).await,
        (None, Some(HookDeliveryFailureReason::HttpNonSuccess))
    );

    drop(connection);
    drop(service);
    drop(pool);
    receiver.stop().await;
    database.cleanup().await;
}

/// The retained `url` work startup reports as blocked: destination,
/// unfinished deliveries and replayable dead letters.
async fn blocked_by_destination(service: &HookDeliveryService) -> Vec<(String, u64, u64)> {
    service
        .verify_retained_bindings()
        .await
        .expect("a delivery without its destination never refuses startup")
        .into_iter()
        .map(|blocked| {
            assert_eq!(
                blocked.reason,
                HookDeliveryFailureReason::DestinationBindingRefused
            );
            (
                blocked
                    .logical_destination_id
                    .expect("a url delivery names its destination"),
                blocked.unfinished,
                blocked.dead_lettered,
            )
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn real_postgres_a_changed_recipient_never_receives_a_delivery_captured_for_the_old_one() {
    let receiver = HttpsReceiver::start().await;
    let other_receiver = HttpsReceiver::start().await;
    let database = TestDatabase::create(6).await;
    let (migration, migration_task) = database.connect_migration().await;
    let compiled = compiled_registry();
    database.provision_policy_roles(&compiled).await;
    install_compiled_schema(&migration, &compiled, &database.runtime_role)
        .await
        .unwrap();
    let identity = initialize_compiled_registry_state_with_posture_for_test(
        &migration,
        &database.runtime_role,
        &compiled,
        registry_state_test_identity(),
        registry_platform_config::Posture::Development,
    )
    .await
    .unwrap();
    migration_task.abort();

    let fixture = DestinationFixture::new(&receiver);
    let original = Arc::new(fixture.activate(&compiled));
    // The same file with another origin: same name, path, key and budget.
    let other_fixture = DestinationFixture::new(&other_receiver);
    let changed_url = Arc::new(other_fixture.activate(&compiled));
    let changed_budget = Arc::new(fixture.activate_yaml(
        &compiled,
        &fixture.runtime_config_with_hooks_yaml("").replace(
            "attemptTimeoutMilliseconds: 2000\n        maximumAttempts: 2\n",
            "attemptTimeoutMilliseconds: 1500\n        maximumAttempts: 1\n",
        ),
    ));
    assert_ne!(original.binding_digest(), changed_url.binding_digest());
    assert_ne!(original.binding_digest(), changed_budget.binding_digest());

    let pool = database.runtime_config.build_pool().unwrap();
    let audit_profile = AuditProfile::production_from_secret_bytes(vec![0x7c; 32].into()).unwrap();
    let lock_key = RegistryLockKey::derive("webhook-delivery-registry")
        .unwrap()
        .for_posture(registry_platform_config::Posture::Development);
    let coordinator = MutationTransaction::new_with_event_destinations(
        lock_key,
        Duration::from_secs(2),
        identity.clone(),
        "webhook-delivery-instance",
        database.audit(audit_profile.clone()),
        Some(original),
    );
    let plan = MutationPlan::from_compiled(&compiled, "records.case.create").unwrap();
    let mut connection = pool.get_for_test().await.unwrap();
    let captured = create_event(
        &database,
        &coordinator,
        &mut connection,
        &plan,
        &mutation_claims(&compiled),
        "delivery-before-recipient-change",
        "captured-before-recipient-change",
    )
    .await;
    drop(connection);
    drop(coordinator);

    let compiled = Arc::new(compiled);
    let service_with = |destinations: Arc<ActivatedEventDestinationRegistry>| {
        HookDeliveryService::new(
            pool.clone(),
            destinations,
            hook_handlers(&compiled, &identity.activation_id),
            Arc::clone(&compiled),
            identity.clone(),
            "webhook-delivery-instance",
            lock_key,
            Duration::from_secs(2),
            database.audit(audit_profile.clone()),
        )
    };

    let changed = service_with(changed_url);
    assert_eq!(
        blocked_by_destination(&changed).await,
        [(DESTINATION_ID.to_owned(), 1, 0)],
        "the changed deployment starts and names the destination"
    );
    for _ in 0..2 {
        assert_eq!(changed.deliver_once().await, Ok(HookWorkOutcome::Idle));
    }
    assert_eq!(
        other_receiver.accepted_count(),
        0,
        "the new address never receives a payload captured for the old one"
    );
    assert_eq!(receiver.accepted_count(), 0);
    assert_eq!(
        delivery_state(&database, &captured).await,
        (1, "pending".to_owned(), 0),
        "the held delivery spends no attempt"
    );
    let status = changed.list(1).await.unwrap().remove(0);
    assert_eq!(status.event_id, captured.event_id);
    assert_eq!(
        status.blocked_reason,
        Some(HookDeliveryFailureReason::DestinationBindingRefused)
    );
    drop(changed);

    // The old address comes back with another timeout and attempt count: the
    // recipient is the same, so the delivery resumes under its own budget.
    let restored = service_with(changed_budget);
    assert!(blocked_by_destination(&restored).await.is_empty());
    receiver.enqueue(ResponsePlan::Status(204)).await;
    assert_eq!(
        restored.deliver_once().await,
        Ok(HookWorkOutcome::Delivered)
    );
    receiver.wait_for_count(1).await;
    assert_exact_request(&receiver.request(0).await, &captured).await;
    assert_eq!(other_receiver.accepted_count(), 0);

    drop(restored);
    drop(pool);
    receiver.stop().await;
    other_receiver.stop().await;
    database.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn real_postgres_webhook_worker_records_its_last_success_on_an_idle_iteration() {
    let receiver = HttpsReceiver::start().await;
    let database = TestDatabase::create(4).await;
    let (migration, migration_task) = database.connect_migration().await;
    let compiled = compiled_registry();
    database.provision_policy_roles(&compiled).await;
    install_compiled_schema(&migration, &compiled, &database.runtime_role)
        .await
        .expect("migration installs hook delivery state");
    let identity = initialize_compiled_registry_state_with_posture_for_test(
        &migration,
        &database.runtime_role,
        &compiled,
        registry_state_test_identity(),
        registry_platform_config::Posture::Development,
    )
    .await
    .expect("migration initializes active package identity with empty history");
    migration_task.abort();

    let fixture = DestinationFixture::new(&receiver);
    let destinations = Arc::new(fixture.activate(&compiled));
    let pool = database
        .runtime_config
        .build_pool()
        .expect("bounded runtime pool builds");
    let audit_profile = AuditProfile::production_from_secret_bytes(vec![0x7d; 32].into())
        .expect("test owns a keyed audit profile");
    let service = HookDeliveryService::new(
        pool.clone(),
        destinations,
        hook_handlers(&compiled, &identity.activation_id),
        Arc::new(compiled.clone()),
        identity,
        "webhook-delivery-instance",
        RegistryLockKey::derive("webhook-delivery-registry")
            .expect("test lock identity is bounded")
            .for_posture(registry_platform_config::Posture::Development),
        Duration::from_secs(2),
        database.audit(audit_profile),
    );
    let last_success = service.last_success();
    assert!(last_success.age().is_none(), "no iteration has run yet");

    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let worker = tokio::spawn(HookWorker::new(service).run(shutdown_rx));
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    while last_success.age().is_none() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "an idle delivery iteration was never recorded as a success"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    shutdown_tx.send(true).expect("signal worker shutdown");
    worker.await.expect("worker joins");

    drop(pool);
    database.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn real_postgres_webhook_delivery_reap_refuses_an_out_of_bounds_captured_attempt_timeout() {
    let receiver = HttpsReceiver::start().await;
    let database = TestDatabase::create(6).await;
    let (migration, migration_task) = database.connect_migration().await;
    let compiled = compiled_registry();
    database.provision_policy_roles(&compiled).await;
    install_compiled_schema(&migration, &compiled, &database.runtime_role)
        .await
        .expect("migration installs hook delivery state");
    let identity = initialize_compiled_registry_state_with_posture_for_test(
        &migration,
        &database.runtime_role,
        &compiled,
        registry_state_test_identity(),
        registry_platform_config::Posture::Development,
    )
    .await
    .expect("migration initializes active package identity with empty history");
    migration_task.abort();

    let fixture = DestinationFixture::new(&receiver);
    let destinations = Arc::new(fixture.activate(&compiled));
    let pool = database
        .runtime_config
        .build_pool()
        .expect("bounded runtime pool builds");
    let audit_profile = AuditProfile::production_from_secret_bytes(vec![0x7c; 32].into())
        .expect("test owns a keyed audit profile");
    let lock_key = RegistryLockKey::derive("webhook-delivery-registry")
        .expect("test lock identity is bounded")
        .for_posture(registry_platform_config::Posture::Development);
    let coordinator = MutationTransaction::new_with_event_destinations(
        lock_key,
        Duration::from_secs(2),
        identity.clone(),
        "webhook-delivery-instance",
        database.audit(audit_profile.clone()),
        Some(Arc::clone(&destinations)),
    );
    let plan = MutationPlan::from_compiled(&compiled, "records.case.create")
        .expect("create plan retains the exact compiler delivery");
    let claims = mutation_claims(&compiled);
    let mut mutation_client = pool
        .get_for_test()
        .await
        .expect("runtime mutation connection is available");
    let policy_corrupted = create_event(
        &database,
        &coordinator,
        &mut mutation_client,
        &plan,
        &claims,
        "delivery-policy-corrupted",
        "policy-corrupted",
    )
    .await;

    let service = HookDeliveryService::new(
        pool.clone(),
        Arc::clone(&destinations),
        hook_handlers(&compiled, &identity.activation_id),
        Arc::new(compiled.clone()),
        identity,
        "webhook-delivery-instance",
        lock_key,
        Duration::from_secs(2),
        database.audit(audit_profile.clone()),
    );

    // deployed_attempt_timeout_ms is bound by a database check constraint
    // (BETWEEN 100 AND attempt_timeout_ms, itself capped at 10000), so an out-of-bounds value
    // can only be installed by lifting that constraint first, the same way a corrupted row could
    // otherwise only arise from a bug outside this crate's own write path.
    let deployed_attempt_timeout_bound = database
        .admin
        .query_one(
            "SELECT conname, pg_get_constraintdef(oid)
             FROM pg_constraint
             WHERE conrelid = 'registry_internal.registry_webhook_deliveries'::regclass
               AND contype = 'c'
               AND pg_get_constraintdef(oid) LIKE '%deployed_attempt_timeout_ms%'",
            &[],
        )
        .await
        .expect("the deployed attempt timeout bound constraint is found");
    let deployed_attempt_timeout_bound_name: String = deployed_attempt_timeout_bound.get(0);
    let deployed_attempt_timeout_bound_definition: String = deployed_attempt_timeout_bound.get(1);
    database
        .admin
        .execute(
            &format!(
                "ALTER TABLE registry_internal.registry_webhook_deliveries \
                 DROP CONSTRAINT {deployed_attempt_timeout_bound_name}"
            ),
            &[],
        )
        .await
        .expect("the deployed attempt timeout bound constraint is lifted to install a canary");
    database
        .admin
        .execute(
            "UPDATE registry_internal.registry_webhook_deliveries
             SET deployed_attempt_timeout_ms = 20000
             WHERE event_id = $1 AND compiled_delivery_id = $2",
            &[
                &policy_corrupted.event_id,
                &policy_corrupted.compiled_delivery_id,
            ],
        )
        .await
        .expect("administrator installs an out-of-bounds attempt timeout canary");
    assert_eq!(
        service.deliver_once().await,
        Err(HookDeliveryError::Unavailable),
        "claim refuses a pending row whose captured attempt timeout is out of bounds"
    );
    assert_eq!(
        delivery_state(&database, &policy_corrupted).await,
        (1, "pending".to_owned(), 0),
        "a refused claim leaves the pending row untouched"
    );
    let stale_policy_token = Uuid::new_v4();
    database
        .admin
        .execute(
            "UPDATE registry_internal.registry_webhook_delivery_state
             SET state = 'leased', attempt = 2, next_attempt_at = NULL,
                 attempt_started_at = transaction_timestamp() - interval '10 seconds',
                 lease_expires_at = transaction_timestamp() - interval '5 seconds',
                 lease_token = $3, updated_at = transaction_timestamp()
             WHERE event_id = $1 AND compiled_delivery_id = $2",
            &[
                &policy_corrupted.event_id,
                &policy_corrupted.compiled_delivery_id,
                &stale_policy_token,
            ],
        )
        .await
        .expect("administrator simulates one expired lease over the same corrupted policy");
    assert_eq!(
        service.deliver_once().await,
        Err(HookDeliveryError::Unavailable),
        "the lease reaper refuses the same captured attempt timeout corruption claim refuses"
    );
    assert_eq!(
        delivery_state(&database, &policy_corrupted).await,
        (1, "leased".to_owned(), 2),
        "a refused reap leaves the expired lease in place instead of rescheduling or dead-lettering it"
    );
    database
        .admin
        .execute(
            "UPDATE registry_internal.registry_webhook_deliveries
             SET deployed_attempt_timeout_ms = 2000
             WHERE event_id = $1 AND compiled_delivery_id = $2",
            &[
                &policy_corrupted.event_id,
                &policy_corrupted.compiled_delivery_id,
            ],
        )
        .await
        .expect("administrator withdraws the attempt timeout canary");
    database
        .admin
        .execute(
            &format!(
                "ALTER TABLE registry_internal.registry_webhook_deliveries \
                 ADD CONSTRAINT {deployed_attempt_timeout_bound_name} \
                 {deployed_attempt_timeout_bound_definition} NOT VALID"
            ),
            &[],
        )
        .await
        .expect("the deployed attempt timeout bound constraint is restored");
    assert_eq!(
        service.deliver_once().await,
        Ok(HookWorkOutcome::Idle),
        "the exhausted attempt reaps normally once its captured policy is valid again"
    );
    assert_eq!(
        delivery_state(&database, &policy_corrupted).await,
        (1, "dead-lettered".to_owned(), 2),
        "the exhausted attempt reaps normally once its captured policy is valid again"
    );

    drop(mutation_client);
    drop(service);
    drop(pool);
    receiver.stop().await;
    database.cleanup().await;
}

/// The reviewed program the local hook runs. It reads the envelope it is
/// handed and answers with a refusal, which is the answer shape that carries
/// handler-chosen content and so proves the recorded message is the program's
/// own and not a constant.
const LOCAL_HOOK_SCRIPT: &[u8] = br#"fn handle(ctx) {
    if ctx["data"]["values"]["label"] != "local-handler" { return (); }
    #{"answer": "refusal", "code": "case-observed", "summary": "the hook read the change"}
}"#;

/// The canonical message bytes the script above answers with. The worker
/// records the digest of these bytes, so the test states them rather than
/// deriving them from the same code path under test.
const LOCAL_HOOK_ANSWER: &[u8] =
    br#"{"answer":"refusal","code":"case-observed","summary":"the hook read the change"}"#;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn real_postgres_local_hook_delivery_runs_in_process_and_records_its_answer() {
    let receiver = HttpsReceiver::start().await;
    let database = TestDatabase::create(6).await;
    let (migration, migration_task) = database.connect_migration().await;
    let compiled = local_hook_compiled_registry();
    database.provision_policy_roles(&compiled).await;
    install_compiled_schema(&migration, &compiled, &database.runtime_role)
        .await
        .expect("migration installs delivery state with the compiled schema");
    let identity = initialize_compiled_registry_state_with_posture_for_test(
        &migration,
        &database.runtime_role,
        &compiled,
        registry_state_test_identity(),
        registry_platform_config::Posture::Development,
    )
    .await
    .expect("migration initializes active package identity with empty history");
    migration_task.abort();

    let fixture = DestinationFixture::new(&receiver);
    let destinations = Arc::new(fixture.activate_without_destinations(&compiled));
    let compiled_delivery = compiled.event_deliveries().deliveries[0].clone();
    let handler_digest = compiled_delivery
        .handler_digest()
        .expect("a local hook binds to its reviewed program")
        .to_owned();
    let pool = database
        .runtime_config
        .build_pool()
        .expect("bounded runtime pool builds");
    let audit_profile = AuditProfile::production_from_secret_bytes(vec![0x5a; 32].into())
        .expect("test owns a keyed audit profile");
    let lock_key = RegistryLockKey::derive("webhook-delivery-registry")
        .expect("test lock identity is bounded")
        .for_posture(registry_platform_config::Posture::Development);
    let coordinator = MutationTransaction::new_with_event_destinations(
        lock_key,
        Duration::from_secs(2),
        identity.clone(),
        "webhook-delivery-instance",
        database.audit(audit_profile.clone()),
        Some(Arc::clone(&destinations)),
    );
    let service = HookDeliveryService::new(
        pool.clone(),
        Arc::clone(&destinations),
        hook_handlers(&compiled, &identity.activation_id),
        Arc::new(compiled.clone()),
        identity.clone(),
        "webhook-delivery-instance",
        lock_key,
        Duration::from_secs(2),
        database.audit(audit_profile.clone()),
    );
    let plan = MutationPlan::from_compiled(&compiled, "records.case.create")
        .expect("create plan retains the exact compiler delivery");
    let claims = mutation_claims(&compiled);
    let mut mutation_client = pool
        .get_for_test()
        .await
        .expect("runtime mutation connection is available");
    let event = create_event(
        &database,
        &coordinator,
        &mut mutation_client,
        &plan,
        &claims,
        "local-handler-delivery",
        "local-handler",
    )
    .await;

    let capture = database
        .admin
        .query_one(
            "SELECT handler_kind, logical_destination_id, destination_binding_digest,
                    deployed_attempt_timeout_ms, deployed_maximum_attempts
             FROM registry_internal.registry_webhook_deliveries
             WHERE event_id = $1 AND compiled_delivery_id = $2",
            &[&event.event_id, &event.compiled_delivery_id],
        )
        .await
        .expect("the capture writes one local delivery row");
    assert_eq!(capture.get::<_, String>(0), "rhai");
    assert_eq!(
        capture.get::<_, Option<String>>(1),
        None,
        "a local handler row carries no destination"
    );
    assert_eq!(
        capture.get::<_, String>(2),
        handler_digest,
        "the identity digest column holds the reviewed program digest"
    );
    assert_eq!(capture.get::<_, i64>(3), 5_000);
    assert_eq!(capture.get::<_, i16>(4), 5);

    assert_eq!(
        service.deliver_once().await,
        Ok(HookWorkOutcome::Delivered),
        "the post-commit worker runs the local program and accepts its answer"
    );
    assert_eq!(
        delivery_state(&database, &event).await,
        (1, "delivered".to_owned(), 1)
    );
    let answer = database
        .admin
        .query_one(
            "SELECT handler_message, handler_message_digest
             FROM registry_internal.registry_webhook_delivery_state
             WHERE event_id = $1 AND compiled_delivery_id = $2",
            &[&event.event_id, &event.compiled_delivery_id],
        )
        .await
        .expect("the delivered row carries its recorded answer");
    assert_eq!(
        answer.get::<_, Option<Vec<u8>>>(0),
        None,
        "the raw answer is erased at settlement"
    );
    assert_eq!(
        answer.get::<_, Option<Vec<u8>>>(1),
        Some(Sha256::digest(LOCAL_HOOK_ANSWER).to_vec()),
        "the recorded digest covers the canonical answer the program returned"
    );
    assert_exact_audit_outcome(
        &database,
        &audit_profile,
        &event,
        1,
        1,
        "terminal",
        "delivered",
    )
    .await;
    assert_eq!(
        receiver.count().await,
        0,
        "a local handler sends nothing over the network"
    );
    assert_webhook_audits_are_closed_and_value_free(&database).await;

    drop(mutation_client);
    drop(service);
    drop(pool);
    receiver.stop().await;
    database.cleanup().await;
}

/// The canonical message bytes a remote handler answers with. The worker
/// records the digest of these bytes, so the test states them rather than
/// deriving them from the same code path under test.
const URL_ANSWER: &[u8] =
    br#"{"answer":"refusal","code":"case-observed","summary":"the hook read the change"}"#;

/// The `none` answer whose digest the worker records for a bodyless 2xx.
const URL_NONE_ANSWER: &[u8] = br#"{"answer":"none"}"#;

/// The answer path of the `url` kind: a 2xx body is the handler message, an
/// empty body is the `none` answer, and a body over the handler output
/// ceiling is a resource refusal that retries rather than a delivery.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn real_postgres_url_hook_delivery_records_its_answer_and_refuses_one_over_the_ceiling() {
    let receiver = HttpsReceiver::start().await;
    let database = TestDatabase::create(6).await;
    let (migration, migration_task) = database.connect_migration().await;
    let compiled = compiled_registry();
    database.provision_policy_roles(&compiled).await;
    install_compiled_schema(&migration, &compiled, &database.runtime_role)
        .await
        .expect("migration installs delivery state with the compiled schema");
    let identity = initialize_compiled_registry_state_with_posture_for_test(
        &migration,
        &database.runtime_role,
        &compiled,
        registry_state_test_identity(),
        registry_platform_config::Posture::Development,
    )
    .await
    .expect("migration initializes active package identity with empty history");
    migration_task.abort();

    let fixture = DestinationFixture::new(&receiver);
    let destinations = Arc::new(fixture.activate(&compiled));
    let pool = database
        .runtime_config
        .build_pool()
        .expect("bounded runtime pool builds");
    let audit_profile = AuditProfile::production_from_secret_bytes(vec![0x5b; 32].into())
        .expect("test owns a keyed audit profile");
    let lock_key = RegistryLockKey::derive("webhook-delivery-registry")
        .expect("test lock identity is bounded")
        .for_posture(registry_platform_config::Posture::Development);
    let coordinator = MutationTransaction::new_with_event_destinations(
        lock_key,
        Duration::from_secs(2),
        identity.clone(),
        "webhook-delivery-instance",
        database.audit(audit_profile.clone()),
        Some(Arc::clone(&destinations)),
    );
    let service = HookDeliveryService::new(
        pool.clone(),
        Arc::clone(&destinations),
        hook_handlers(&compiled, &identity.activation_id),
        Arc::new(compiled.clone()),
        identity.clone(),
        "webhook-delivery-instance",
        lock_key,
        Duration::from_secs(2),
        database.audit(audit_profile.clone()),
    );
    let plan = MutationPlan::from_compiled(&compiled, "records.case.create")
        .expect("create plan retains the exact compiler delivery");
    let claims = mutation_claims(&compiled);
    let mut mutation_client = pool
        .get_for_test()
        .await
        .expect("runtime mutation connection is available");

    // A remote handler that answers with a message body.
    receiver
        .enqueue(ResponsePlan::Answer {
            body: URL_ANSWER.to_vec(),
        })
        .await;
    let answered = create_event(
        &database,
        &coordinator,
        &mut mutation_client,
        &plan,
        &claims,
        "url-answer-delivery",
        "url-answered",
    )
    .await;
    assert_eq!(
        service.deliver_once().await,
        Ok(HookWorkOutcome::Delivered),
        "the worker delivers a 2xx answer and accepts its message"
    );
    assert_eq!(
        delivery_state(&database, &answered).await,
        (1, "delivered".to_owned(), 1)
    );
    let recorded = recorded_answer(&database, &answered).await;
    assert_eq!(
        recorded.message, None,
        "the raw answer is erased at settlement"
    );
    assert_eq!(
        recorded.digest,
        Some(Sha256::digest(URL_ANSWER).to_vec()),
        "the recorded digest covers the canonical answer the remote handler returned"
    );

    // A remote handler that observes and proposes nothing: a 2xx with no body.
    receiver.enqueue(ResponsePlan::Status(204)).await;
    let silent = create_event(
        &database,
        &coordinator,
        &mut mutation_client,
        &plan,
        &claims,
        "url-none-delivery",
        "url-silent",
    )
    .await;
    assert_eq!(
        service.deliver_once().await,
        Ok(HookWorkOutcome::Delivered),
        "the worker delivers a bodyless 2xx as the none answer"
    );
    assert_eq!(
        delivery_state(&database, &silent).await,
        (1, "delivered".to_owned(), 1)
    );
    let recorded = recorded_answer(&database, &silent).await;
    assert_eq!(
        recorded.message, None,
        "the none answer's bytes are not retained either"
    );
    assert_eq!(
        recorded.digest,
        Some(Sha256::digest(URL_NONE_ANSWER).to_vec()),
        "an empty body is recorded as the canonical none answer's digest"
    );

    // The answer ceiling, at the byte: a body one byte over it is a resource
    // refusal, not a delivery, so the row retries on its captured schedule.
    receiver
        .enqueue(ResponsePlan::Answer {
            body: vec![b'x'; MAX_OUTPUT_BYTES + 1],
        })
        .await;
    let oversized = create_event(
        &database,
        &coordinator,
        &mut mutation_client,
        &plan,
        &claims,
        "url-oversized-delivery",
        "url-oversized",
    )
    .await;
    assert_eq!(
        service.deliver_once().await,
        Ok(HookWorkOutcome::RetryScheduled),
        "a 2xx body over the ceiling is refused and retried"
    );
    assert_eq!(
        delivery_state(&database, &oversized).await,
        (1, "pending".to_owned(), 1)
    );
    let recorded = recorded_answer(&database, &oversized).await;
    assert_eq!(
        (None, None),
        (recorded.message.as_deref(), recorded.digest),
        "a refused answer records no message"
    );
    assert_exact_audit_outcome(
        &database,
        &audit_profile,
        &oversized,
        1,
        1,
        "terminal",
        "handler-resource",
    )
    .await;
    assert_eq!(receiver.count().await, 3, "exactly one request per event");
    assert_webhook_audits_are_closed_and_value_free(&database).await;

    drop(mutation_client);
    drop(service);
    drop(pool);
    receiver.stop().await;
    database.cleanup().await;
}

/// The recorded answer columns of one delivery row.
struct RecordedAnswer {
    message: Option<Vec<u8>>,
    digest: Option<Vec<u8>>,
}

async fn recorded_answer(database: &TestDatabase, event: &CapturedEvent) -> RecordedAnswer {
    let row = database
        .admin
        .query_one(
            "SELECT handler_message, handler_message_digest
             FROM registry_internal.registry_webhook_delivery_state
             WHERE event_id = $1 AND compiled_delivery_id = $2",
            &[&event.event_id, &event.compiled_delivery_id],
        )
        .await
        .expect("the delivery state row is readable");
    RecordedAnswer {
        message: row.get(0),
        digest: row.get(1),
    }
}

#[derive(Clone)]
struct CapturedEvent {
    event_id: Uuid,
    compiled_delivery_id: String,
    payload: Vec<u8>,
    data_schema: String,
    delivery_activation_id: String,
    package_digest: String,
    created_at: SystemTime,
}

async fn save_record(
    coordinator: &MutationTransaction,
    client: &mut deadpool_postgres::Client,
    plan: &MutationPlan,
    claims: &ClaimContext,
    idempotency_key: &str,
    label: &str,
) {
    coordinator
        .execute(
            client,
            MutationRequest {
                plan,
                idempotency_key,
                claims,
                record_id: None,
                expected_etag: None,
                body: MutationBody::Create(Map::from_iter([
                    ("jurisdiction".to_owned(), json!("zone-a")),
                    ("label".to_owned(), json!(label)),
                    ("restrictedNote".to_owned(), json!(RECORD_VALUE_CANARY)),
                ])),
                response_fields: BTreeSet::from([
                    "jurisdiction".to_owned(),
                    "label".to_owned(),
                    "restricted_note".to_owned(),
                ]),
                representation: registry_breg::record_profile::RecordRepresentation::Json,
                correlation: registry_breg::correlation::RequestCorrelation::breg_created(),
            },
        )
        .await
        .expect("record mutation atomically captures one hook delivery");
}

async fn create_event(
    database: &TestDatabase,
    coordinator: &MutationTransaction,
    client: &mut deadpool_postgres::Client,
    plan: &MutationPlan,
    claims: &ClaimContext,
    idempotency_key: &str,
    label: &str,
) -> CapturedEvent {
    save_record(coordinator, client, plan, claims, idempotency_key, label).await;
    let row = database
        .admin
        .query_one(
            "SELECT outbox.event_id, delivery.compiled_delivery_id, outbox.payload,
                    delivery.data_schema, delivery.package_revision, outbox.created_at,
                    registry.active_package_digest
             FROM registry_internal.registry_outbox AS outbox
             JOIN registry_internal.registry_webhook_deliveries AS delivery
               ON delivery.event_id = outbox.event_id
             CROSS JOIN registry_internal.registry_state AS registry
             WHERE registry.singleton
             ORDER BY outbox.outbox_id DESC
             LIMIT 1",
            &[],
        )
        .await
        .expect("administrator can inspect the newest capture identity");
    let captured = CapturedEvent {
        event_id: row.get(0),
        compiled_delivery_id: row.get(1),
        payload: row.get(2),
        data_schema: row.get(3),
        delivery_activation_id: row.get(4),
        created_at: row.get(5),
        package_digest: row.get(6),
    };
    let envelope: Value =
        serde_json::from_slice(&captured.payload).expect("captured event body is strict JSON");
    let record_id = envelope
        .pointer("/data/recordId")
        .and_then(Value::as_str)
        .expect("captured event contains a raw record id");
    Uuid::parse_str(record_id).expect("captured record id is a UUID");
    let record_reference = envelope
        .pointer("/subject/recordReference")
        .and_then(Value::as_str)
        .expect("captured envelope names the record reference");
    let (algorithm, digest) = record_reference
        .split_once(':')
        .expect("the record reference names its hash algorithm");
    assert_eq!(algorithm, "hmac-sha256");
    assert_eq!(digest.len(), 64);
    assert!(
        digest
            .chars()
            .all(|character| character.is_ascii_hexdigit() && !character.is_ascii_uppercase()),
        "the subject carries the hashed record reference"
    );
    assert!(
        !record_reference.contains(record_id),
        "the subject never restates the raw record id"
    );
    assert_eq!(
        envelope,
        json!({
            "id": captured.event_id.to_string(),
            "type": "case-created",
            "source": EVENT_SOURCE,
            "time": OffsetDateTime::from(captured.created_at)
                .format(&Rfc3339)
                .expect("captured event time formats"),
            "subject": {"recordReference": record_reference, "recordRevision": 1},
            "dataschema": captured.data_schema,
            "causation": {"root": captured.event_id.to_string(), "hop": 0},
            "data": {
                "recordType": "case",
                "recordId": record_id,
                "revision": 1,
                "trigger": "created",
                "packageRevision": captured.package_digest,
                "values": {
                    "label": label,
                    "restricted_note": RECORD_VALUE_CANARY,
                },
            },
        }),
        "event body is one shared hook envelope over the declared projection"
    );
    assert_eq!(
        captured.payload,
        canonicalize_json(&envelope).expect("captured body canonicalizes"),
        "durable and transmitted body bytes are canonical"
    );
    captured
}

async fn assert_seed_is_exact(
    database: &TestDatabase,
    event: &CapturedEvent,
    compiled: &registry_breg::model::CompiledEventDelivery,
    binding_digest: &str,
    identity: &ExpectedRegistryIdentity,
) {
    let row = database
        .admin
        .query_one(
            "SELECT delivery.destination_binding_digest, delivery.package_revision,
                    delivery.schema_fingerprint, delivery.payload_digest,
                    delivery.deployed_attempt_timeout_ms,
                    delivery.deployed_maximum_attempts,
                    delivery.retry_delays_ms, state.generation, state.state, state.attempt
             FROM registry_internal.registry_webhook_deliveries AS delivery
             JOIN registry_internal.registry_webhook_delivery_state AS state
               ON state.event_id = delivery.event_id
              AND state.compiled_delivery_id = delivery.compiled_delivery_id
             WHERE delivery.event_id = $1 AND delivery.compiled_delivery_id = $2",
            &[&event.event_id, &event.compiled_delivery_id],
        )
        .await
        .expect("one immutable capture and one mutable state seed join exactly");
    assert_eq!(row.get::<_, String>(0), binding_digest);
    assert_eq!(row.get::<_, String>(1), identity.activation_id);
    assert_eq!(row.get::<_, String>(2), identity.schema_fingerprint);
    assert_eq!(
        row.get::<_, Vec<u8>>(3),
        Sha256::digest(&event.payload).to_vec()
    );
    assert_eq!(row.get::<_, i64>(4), 2_000);
    assert_eq!(row.get::<_, i16>(5), 2);
    assert_eq!(
        row.get::<_, Vec<i64>>(6),
        compiled
            .retry_delays_ms
            .iter()
            .copied()
            .map(i64::from)
            .collect::<Vec<_>>()
    );
    assert_eq!(row.get::<_, i64>(7), 1);
    assert_eq!(row.get::<_, String>(8), "pending");
    assert_eq!(row.get::<_, i16>(9), 0);
}

async fn delivery_state(database: &TestDatabase, event: &CapturedEvent) -> (i64, String, i16) {
    let row = database
        .admin
        .query_one(
            "SELECT generation, state, attempt
             FROM registry_internal.registry_webhook_delivery_state
             WHERE event_id = $1 AND compiled_delivery_id = $2",
            &[&event.event_id, &event.compiled_delivery_id],
        )
        .await
        .expect("administrator can inspect the bounded delivery state");
    (row.get(0), row.get(1), row.get(2))
}

async fn outbox_payload_available(database: &TestDatabase, event: &CapturedEvent) -> bool {
    database
        .admin
        .query_one(
            "SELECT payload IS NOT NULL
               FROM registry_internal.registry_outbox
              WHERE event_id = $1",
            &[&event.event_id],
        )
        .await
        .expect("administrator can inspect retained payload availability")
        .get(0)
}

async fn add_sibling_delivery(
    database: &TestDatabase,
    event: &CapturedEvent,
    sibling_delivery_id: &str,
) {
    database
        .admin
        .execute(
            "INSERT INTO registry_internal.registry_webhook_deliveries
                 (event_id, compiled_delivery_id, handler_kind, logical_destination_id,
                  destination_binding_digest, package_revision, schema_fingerprint,
                  data_schema, classification_ceiling, authentication_profile, delivery_mode,
                  attempt_timeout_ms, initial_backoff_ms, maximum_backoff_ms,
                  exponential_backoff_multiplier, maximum_attempts, retry_delays_ms,
                  maximum_payload_bytes, payload_digest, deployed_attempt_timeout_ms,
                  deployed_maximum_attempts, dead_letter, operator_replay)
             SELECT event_id, $3, handler_kind, logical_destination_id,
                    destination_binding_digest, package_revision, schema_fingerprint,
                    data_schema, classification_ceiling, authentication_profile, delivery_mode,
                    attempt_timeout_ms, initial_backoff_ms, maximum_backoff_ms,
                    exponential_backoff_multiplier, maximum_attempts, retry_delays_ms,
                    maximum_payload_bytes, payload_digest, deployed_attempt_timeout_ms,
                    deployed_maximum_attempts, dead_letter, operator_replay
               FROM registry_internal.registry_webhook_deliveries
              WHERE event_id = $1 AND compiled_delivery_id = $2",
            &[
                &event.event_id,
                &event.compiled_delivery_id,
                &sibling_delivery_id,
            ],
        )
        .await
        .expect("administrator adds a second delivery over the shared envelope");
    database
        .admin
        .execute(
            "INSERT INTO registry_internal.registry_webhook_delivery_state
                 (event_id, compiled_delivery_id, generation, state, attempt, next_attempt_at)
             VALUES ($1, $2, 1, 'pending', 0, transaction_timestamp())",
            &[&event.event_id, &sibling_delivery_id],
        )
        .await
        .expect("administrator adds the sibling pending state");
}

async fn delivery_retry_delay(database: &TestDatabase, event: &CapturedEvent) -> Duration {
    let row = database
        .admin
        .query_one(
            "SELECT next_attempt_at, updated_at
             FROM registry_internal.registry_webhook_delivery_state
             WHERE event_id = $1 AND compiled_delivery_id = $2",
            &[&event.event_id, &event.compiled_delivery_id],
        )
        .await
        .expect("administrator can inspect the exact retry schedule");
    let next_attempt_at = row.get::<_, SystemTime>(0);
    let updated_at = row.get::<_, SystemTime>(1);
    next_attempt_at
        .duration_since(updated_at)
        .expect("retry is scheduled after finalization")
}

/// Moves a waiting delivery to its next attempt after `attempts_made`.
async fn make_retry_due(database: &TestDatabase, event: &CapturedEvent, attempts_made: i16) {
    let moved = database
        .admin
        .execute(
            "UPDATE registry_internal.registry_webhook_delivery_state
                SET attempt = $3, next_attempt_at = transaction_timestamp()
              WHERE event_id = $1 AND compiled_delivery_id = $2 AND state = 'pending'",
            &[&event.event_id, &event.compiled_delivery_id, &attempts_made],
        )
        .await
        .expect("administrator can move the exact retry schedule");
    assert_eq!(moved, 1);
}

/// Waits until the scheduled retry is claimable on the database clock.
///
/// The retry delay is stored as a database timestamp and the claim compares it
/// with `transaction_timestamp()`, so the test observes the row becoming due
/// instead of sleeping a fixed span that has to guess that clock.
async fn wait_until_retry_is_due(database: &TestDatabase, event: &CapturedEvent) {
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            let due: bool = database
                .admin
                .query_one(
                    "SELECT state = 'pending'
                            AND next_attempt_at IS NOT NULL
                            AND next_attempt_at <= transaction_timestamp()
                       FROM registry_internal.registry_webhook_delivery_state
                      WHERE event_id = $1 AND compiled_delivery_id = $2",
                    &[&event.event_id, &event.compiled_delivery_id],
                )
                .await
                .expect("administrator can inspect the exact retry schedule")
                .get(0);
            if due {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the scheduled retry becomes claimable");
}

async fn assert_exact_audit_outcome(
    database: &TestDatabase,
    profile: &AuditProfile,
    event: &CapturedEvent,
    generation: i64,
    attempt: i64,
    phase: &str,
    expected: &str,
) {
    assert_eq!(
        audit_outcomes(database, profile, event, generation, attempt, phase,).await,
        [expected.to_owned()],
        "one exact event/generation/attempt audit outcome is committed"
    );
}

async fn assert_no_audit_outcome(
    database: &TestDatabase,
    profile: &AuditProfile,
    event: &CapturedEvent,
    generation: i64,
    attempt: i64,
    phase: &str,
) {
    assert!(
        audit_outcomes(database, profile, event, generation, attempt, phase,)
            .await
            .is_empty(),
        "the refused terminal audit and transition are both absent"
    );
}

async fn audit_outcomes(
    database: &TestDatabase,
    profile: &AuditProfile,
    event: &CapturedEvent,
    generation: i64,
    attempt: i64,
    phase: &str,
) -> Vec<String> {
    let event_reference = profile
        .key_hasher()
        .audit_reference_hash(
            "breg-hook-event-v1",
            &event.delivery_activation_id,
            &event.event_id.to_string(),
        )
        .expect("test can derive the keyed event reference");
    let delivery_reference = profile
        .key_hasher()
        .audit_reference_hash(
            "breg-hook-delivery-v1",
            &event.delivery_activation_id,
            &event.compiled_delivery_id,
        )
        .expect("test can derive the keyed delivery reference");
    database
        .audit_entries()
        .into_iter()
        .filter(|entry| entry["schema"] == HOOK_AUDIT_SCHEMA)
        .filter_map(|entry| entry.get("record").cloned())
        .filter(|record| {
            record.get("eventReference").and_then(Value::as_str) == Some(event_reference.as_str())
                && record.get("deliveryReference").and_then(Value::as_str)
                    == Some(delivery_reference.as_str())
                && record.get("generation").and_then(Value::as_i64) == Some(generation)
                && record.get("attempt").and_then(Value::as_i64) == Some(attempt)
                && record.get("phase").and_then(Value::as_str) == Some(phase)
        })
        .filter_map(|record| {
            record
                .get("outcome")
                .and_then(Value::as_str)
                .map(str::to_owned)
        })
        .collect()
}

async fn assert_webhook_audits_are_closed_and_value_free(database: &TestDatabase) {
    let audits = database
        .audit_entries()
        .into_iter()
        .filter(|entry| entry["schema"] == HOOK_AUDIT_SCHEMA)
        .map(|entry| entry.to_string())
        .collect::<Vec<_>>();
    assert!(!audits.is_empty());
    let joined = audits.join("\n");
    for forbidden in [
        DESTINATION_ID,
        "https://localhost",
        DELIVERY_PATH,
        RECORD_VALUE_CANARY,
        KEY_REF_CANARY,
        CA_REF_CANARY,
        std::str::from_utf8(HMAC_KEY).expect("test HMAC key is UTF-8"),
        "webhook-signature",
        "upstream",
    ] {
        assert!(!joined.contains(forbidden), "hook audit remains value-free");
    }
}

fn header<'a>(request: &'a ReceivedRequest, name: &str) -> &'a str {
    request
        .headers
        .get(name)
        .map(String::as_str)
        .expect("closed hook header is present")
}

async fn assert_exact_request(request: &ReceivedRequest, event: &CapturedEvent) {
    assert_eq!(request.method, "POST");
    assert_eq!(request.target, DELIVERY_PATH);
    assert!(
        request.body == event.payload,
        "request body is the exact captured canonical bytes"
    );
    let application_headers = request
        .headers
        .keys()
        .map(String::as_str)
        .filter(|name| !matches!(*name, "host" | "content-length"))
        .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(
        application_headers,
        std::collections::BTreeSet::from([
            "accept",
            "content-type",
            "webhook-id",
            "webhook-timestamp",
            "webhook-signature",
        ])
    );
    assert_eq!(header(request, "webhook-id"), event.event_id.to_string());
    assert_eq!(header(request, "accept"), "application/json");
    assert_eq!(header(request, "content-type"), "application/json");
    let envelope: Value = serde_json::from_slice(&request.body).unwrap();
    assert_eq!(envelope["id"], header(request, "webhook-id"));
    assert_eq!(envelope["source"], EVENT_SOURCE);
    assert_eq!(envelope["type"], "case-created");
    assert_eq!(
        envelope["time"],
        OffsetDateTime::from(event.created_at)
            .format(&Rfc3339)
            .unwrap()
    );
    assert_eq!(envelope["dataschema"], event.data_schema);
    verify_request(request, HMAC_KEY);
}

fn verify_request(request: &ReceivedRequest, key: &[u8]) {
    let keys = DeliveryKeys::new(DeliveryKey::new(key).unwrap(), None).unwrap();
    verify(
        &keys,
        SignedContent {
            id: header(request, "webhook-id"),
            timestamp: header(request, "webhook-timestamp"),
            signature: header(request, "webhook-signature"),
            body: &request.body,
        },
        SystemTime::now(),
        DELIVERY_TOLERANCE,
    )
    .expect("the exact packet verifies");
}

fn compiled_registry() -> registry_breg::CompiledRegistry {
    let project = parse_project_json(WEBHOOK_PROJECT).expect("hook delivery fixture parses");
    compile_project(&project, &[], CompileProfile::Production)
        .expect("hook delivery fixture compiles")
}

const WEBHOOK_SOURCE_REVISION: &str = "webhook-delivery-fixture";
const WEBHOOK_PROJECT: &[u8] = br#"{"datasets":{"test-dataset": {}},
          "apiVersion":"id.registrystack.org/formats/breg/project/v1",
          "kind":"BRegProject",
          "package":{"sourceRevision":"webhook-delivery-fixture"},
          "project":{"id":"webhook-delivery-registry","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://authoring.example.test"},
          "recordTypes":{"case": {"primaryDataset":"test-dataset","route":"cases","mutationMode":"create-only","classification":"restricted",
            "fields":[
              {"id":"jurisdiction","type":"string","maximumLength":32,"required":true,"classification":"public"},
              {"id":"label","type":"string","maximumLength":64,"required":true,"classification":"internal"},
              {"id":"restricted_note","type":"string","maximumLength":64,"required":true,"classification":"restricted"}
            ],
            "hooks":[{
              "phase": "after",
              "id":"case-created","trigger":"created","projection":["label","restricted_note"],
              "handler":{
                "type": "url",
                "destinationId":"case-operations"
              }
            }]
          }},
          "accessProfiles":{"operator": {"default":true,"principalClaim":"registry_principal","requiredScopes":["records:write"],
            "requiredPurposes":["case-management"],
            "permissions":{"records":[{
              "recordType":"case","operations":["create","get","list"],
              "readableFields":["jurisdiction","label","restricted_note"],
              "writableFields":["jurisdiction","label","restricted_note"],
              "rowBoundaries":[{"field":"jurisdiction","claim":"jurisdiction","operator":"equals"}]
            }]}
          }}
        }"#;

/// The same registry as [`compiled_registry`], with its one hook bound to a
/// reviewed local script instead of an operator destination.
fn local_hook_compiled_registry() -> registry_breg::CompiledRegistry {
    let project = parse_project_json(
        br#"{"datasets":{"test-dataset": {}},
          "apiVersion":"id.registrystack.org/formats/breg/project/v1",
          "kind":"BRegProject",
          "project":{"id":"webhook-delivery-registry","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://authoring.example.test"},
          "recordTypes":{"case": {"primaryDataset":"test-dataset","route":"cases","mutationMode":"create-only","classification":"restricted",
            "fields":[
              {"id":"jurisdiction","type":"string","maximumLength":32,"required":true,"classification":"public"},
              {"id":"label","type":"string","maximumLength":64,"required":true,"classification":"internal"},
              {"id":"restricted_note","type":"string","maximumLength":64,"required":true,"classification":"restricted"}
            ],
            "hooks":[{
              "phase": "after",
              "id":"case-created","trigger":"created","projection":["label","restricted_note"],
              "handler":{
                "type": "rhai",
                "script": "hooks/case-created.rhai",
                "abi": "registry.hook-handler/v1"
              }
            }]
          }},
          "accessProfiles":{"operator": {"default":true,"principalClaim":"registry_principal","requiredScopes":["records:write"],
            "requiredPurposes":["case-management"],
            "permissions":{"records":[{
              "recordType":"case","operations":["create","get","list"],
              "readableFields":["jurisdiction","label","restricted_note"],
              "writableFields":["jurisdiction","label","restricted_note"],
              "rowBoundaries":[{"field":"jurisdiction","claim":"jurisdiction","operator":"equals"}]
            }]}
          }}
        }"#,
    )
    .expect("local hook fixture parses");
    compile_project_with_assets(
        &project,
        &[],
        &[ModuleAssetSource {
            module: None,
            path: "hooks/case-created.rhai".to_owned(),
            bytes: LOCAL_HOOK_SCRIPT.to_vec(),
        }],
        CompileProfile::Authoring,
    )
    .expect("local hook fixture compiles")
}

fn registry_state_test_identity() -> RegistryStateTestIdentity<'static> {
    RegistryStateTestIdentity {
        package_id: "webhook-delivery-registry",
        database_id: "webhook-delivery-database",
        label: PACKAGE_REVISION,
    }
}

fn mutation_claims(registry: &registry_breg::CompiledRegistry) -> ClaimContext {
    ClaimContext::for_compiled(
        registry,
        "case",
        Some("operator-principal".to_owned()),
        "operator",
        Some("case-management".to_owned()),
        vec![RowBoundaryContext::Equals {
            field: "jurisdiction".to_owned(),
            value: "zone-a".to_owned(),
        }],
    )
    .expect("compiled authority context is valid")
}

struct DestinationFixture {
    root: tempfile::TempDir,
    secret_root: PathBuf,
    package_root: PathBuf,
    receiver_port: u16,
}

impl DestinationFixture {
    fn new(receiver: &HttpsReceiver) -> Self {
        let parent = std::env::temp_dir()
            .canonicalize()
            .expect("temporary parent canonicalizes");
        let root = tempfile::Builder::new()
            .prefix("breg-webhook-delivery-")
            .tempdir_in(parent)
            .expect("the private webhook fixture directory creates");
        let secret_root = root.path().join("secrets");
        let package_root = root.path().join("package");
        fs::create_dir(&secret_root).expect("secret root creates");
        write_secret(&secret_root.join(KEY_REF_CANARY), HMAC_KEY);
        write_secret(
            &secret_root.join(CA_REF_CANARY),
            receiver.certificate_pem.as_bytes(),
        );
        Self {
            root,
            secret_root,
            package_root,
            receiver_port: receiver.address.port(),
        }
    }

    fn publish_operator_package(&self, schema_fingerprint: String) -> String {
        prepare_package(PackageBuildRequest {
            from_package_digest: None,
            compiler_source_revision: WEBHOOK_SOURCE_REVISION.to_owned(),
            schema_fingerprint,
            project: PackageSourceFile {
                path: "source/registry.yaml".to_owned(),
                bytes: WEBHOOK_PROJECT.to_vec(),
            },
            modules: Vec::new(),
            fixture_journeys: PackageSourceFile {
                path: FIXTURE_JOURNEYS_PATH.to_owned(),
                bytes: b"apiVersion: id.registrystack.org/formats/breg/journeys/v1\nkind: BRegJourneys\njourneys: []\n"
                    .to_vec(),
            },
            migration_plan: PackageMigrationPlanInput::InitialCompiledDdl,
        })
        .expect("the webhook fixture prepares a package")
        .publish_to_directory(&self.package_root)
        .expect("the webhook fixture publishes its package")
        .digest()
        .to_owned()
    }

    async fn replay_with_bregctl(
        &self,
        binary: &Path,
        mut database_url: url::Url,
        database: &TestDatabase,
        event: &CapturedEvent,
        receiver: &HttpsReceiver,
    ) {
        let runtime = database.runtime_raw_config();
        let password =
            std::str::from_utf8(runtime.get_password().expect("test role has a password"))
                .expect("test role password is UTF-8");
        database_url
            .set_username(database.runtime_role.as_str())
            .expect("test runtime role fits the URL");
        database_url
            .set_password(Some(password))
            .expect("test role password fits the URL");
        database_url.set_path(runtime.get_dbname().expect("test database is named"));
        write_secret(
            &self.secret_root.join("database-url"),
            database_url.as_str().as_bytes(),
        );
        write_secret(&self.secret_root.join("audit-key"), &POSTURE_AUDIT_KEY);
        let audit_directory = self.root.path().join("audit");
        fs::create_dir(&audit_directory).expect("operator audit directory creates");
        let config = self.root.path().join("runtime.yaml");
        let config_text = self
            .runtime_config_with_hooks_yaml("")
            .replace("  pool:\n", "  transport: loopback-plaintext\n  pool:\n")
            .replace(
                "package:\n",
                &format!("package:\n  expectedDigest: {}\n", event.package_digest),
            )
            .replace(
                "migration: registry_migration",
                &format!("migration: {}", database.migration_role.as_str()),
            )
            .replace(
                "runtime: registry_runtime",
                &format!("runtime: {}", database.runtime_role.as_str()),
            );
        write_secret(&config, config_text.as_bytes());

        let run_replay = |expected_generation: &str| {
            let mut command = Command::new(binary);
            command
                .env_clear()
                .stdin(Stdio::null())
                .args([
                    "--format",
                    "json",
                    "hook",
                    "replay",
                    "--posture",
                    "production",
                ])
                .arg("--runtime-config")
                .arg(&config)
                .arg("--event-id")
                .arg(event.event_id.to_string())
                .arg("--delivery-id")
                .arg(&event.compiled_delivery_id)
                .args(["--expected-generation", expected_generation]);
            wait_for_replay_output(command, self.root.path())
        };
        let audit_path = audit_directory.join("audit.bregctl.jsonl");
        let audit_count = || match fs::read_to_string(&audit_path) {
            Ok(audit) => audit.lines().count(),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => 0,
            Err(error) => panic!("read the operator audit: {error}"),
        };
        let audit_before = audit_count();
        let connections_before = receiver.accepted_count();
        let requests_before = receiver.count().await;
        assert_eq!(connections_before, 2);
        assert_eq!(requests_before, 2);
        let mismatch = run_replay("2").await;
        assert_eq!(
            mismatch.status.code(),
            Some(1),
            "a mismatched positive generation is refused on an eligible dead letter"
        );
        assert!(mismatch.stderr.is_empty());
        let report: Value =
            serde_json::from_slice(&mismatch.stdout).expect("generation mismatch refusal is JSON");
        assert_eq!(report["diagnostics"][0]["code"], "hook.operation.refused");
        assert_eq!(report["diagnostics"][0]["path"], "hook");
        assert_eq!(
            delivery_state(database, event).await,
            (1, "dead-lettered".to_owned(), 2),
            "the mismatch leaves the dead letter unchanged"
        );
        assert_eq!(
            audit_count(),
            audit_before,
            "the mismatch wrote no audit entry"
        );
        assert_eq!(
            receiver.count().await,
            requests_before,
            "the mismatch sent nothing"
        );
        assert_eq!(
            receiver.accepted_count(),
            connections_before,
            "the mismatch opened no receiver connection"
        );

        let first = run_replay("1").await;
        let stale = run_replay("1").await;
        assert_eq!(
            receiver.count().await,
            requests_before,
            "no operator invocation completed a receiver request"
        );
        assert_eq!(
            receiver.accepted_count(),
            connections_before,
            "no operator invocation opened a receiver connection"
        );
        let audit = fs::read_to_string(&audit_path).expect("the operator audit is persisted");
        for bytes in [
            &mismatch.stdout[..],
            &mismatch.stderr,
            &first.stdout[..],
            &first.stderr,
            &stale.stdout,
            &stale.stderr,
            audit.as_bytes(),
        ] {
            let output = std::str::from_utf8(bytes).expect("operator output is UTF-8");
            for forbidden in [
                password,
                database_url.as_str(),
                std::str::from_utf8(HMAC_KEY).unwrap(),
                std::str::from_utf8(&POSTURE_AUDIT_KEY).unwrap(),
                KEY_REF_CANARY,
                CA_REF_CANARY,
                RECORD_VALUE_CANARY,
                "webhook-signature",
            ] {
                assert!(
                    !output.contains(forbidden),
                    "operator output and audit are value-free"
                );
            }
        }
        assert!(first.status.success(), "the configured replay succeeds");
        assert_eq!(
            stale.status.code(),
            Some(1),
            "the stale generation is refused"
        );
        assert!(first.stderr.is_empty() && stale.stderr.is_empty());
        let report: Value = serde_json::from_slice(&first.stdout).expect("replay report is JSON");
        assert_eq!(report["ok"], true);
        assert_eq!(report["command"], "hook replay");
        assert_eq!(report["eventId"], event.event_id.to_string());
        assert_eq!(report["deliveryId"], event.compiled_delivery_id);
        assert_eq!(report["generation"], 2);
        let report: Value = serde_json::from_slice(&stale.stdout).expect("replay refusal is JSON");
        assert_eq!(report["diagnostics"][0]["code"], "hook.operation.refused");
        assert_eq!(report["diagnostics"][0]["path"], "hook");
        let outcomes = audit
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).expect("operator audit entry is JSON"))
            .filter(|entry| entry["schema"] == HOOK_AUDIT_SCHEMA)
            .map(|entry| {
                let record = &entry["record"];
                assert_eq!(record["phase"], "replay");
                assert_eq!(record["generation"], 2);
                assert_eq!(record["attempt"], 0);
                record["outcome"]
                    .as_str()
                    .expect("replay audit has an outcome")
                    .to_owned()
            })
            .collect::<Vec<_>>();
        assert_eq!(outcomes, ["replay-requested", "replay-committed"]);
    }

    fn activate(
        &self,
        compiled: &registry_breg::CompiledRegistry,
    ) -> ActivatedEventDestinationRegistry {
        self.activate_with_previous(compiled, "")
    }

    fn activate_with_previous(
        &self,
        compiled: &CompiledRegistry,
        previous: &str,
    ) -> ActivatedEventDestinationRegistry {
        self.activate_yaml(compiled, &self.runtime_config_with_hooks_yaml(previous))
    }

    fn activate_yaml(
        &self,
        compiled: &CompiledRegistry,
        yaml: &str,
    ) -> ActivatedEventDestinationRegistry {
        parse_runtime_config(
            yaml,
            registry_platform_config::DeclaredPosture {
                posture: registry_platform_config::Posture::Development,
                source: registry_platform_config::PostureSource::Flag,
            },
        )
        .expect("strict pinned-loopback HTTPS config parses")
        .activate_event_destinations(compiled)
        .expect("exact destination inventory and TLS material activate")
    }

    fn runtime_config_with_hooks(
        &self,
        previous: &str,
        posture: registry_platform_config::Posture,
    ) -> registry_breg::runtime_config::RuntimeConfig {
        parse_runtime_config(
            &self.runtime_config_with_hooks_yaml(previous),
            registry_platform_config::DeclaredPosture {
                posture,
                source: registry_platform_config::PostureSource::Flag,
            },
        )
        .expect("strict pinned-loopback HTTPS config parses")
    }

    fn runtime_config_with_hooks_yaml(&self, previous: &str) -> String {
        self.runtime_config(&format!(
            r#"destinations:
  hooks:
    {DESTINATION_ID}:
      origin: https://localhost:{}/
      path: {DELIVERY_PATH}
      networkProfile: pinned-loopback-https-test
      dnsFamily: ipv4-only
      allowedPrivateCidrs: []
      hmacSha256KeyRef: secret:file/{KEY_REF_CANARY}
{previous}      classificationCeiling: restricted
      tls:
        caBundleRef: secret:file/{CA_REF_CANARY}
      deliveryCeilings:
        # The captured attempt timeout is measured from the claim transaction, so
        # it covers the claim commit and the reload transaction that precede
        # egress as well as the request itself. Two seconds leaves room for those
        # database round trips on a loaded host.
        attemptTimeoutMilliseconds: 2000
        maximumAttempts: 2
"#,
            self.receiver_port,
        ))
    }

    /// The same deployment with no destination configured at all, for a
    /// package whose only hook runs a local program.
    fn activate_without_destinations(
        &self,
        compiled: &registry_breg::CompiledRegistry,
    ) -> ActivatedEventDestinationRegistry {
        parse_runtime_config(
            &self.runtime_config(""),
            registry_platform_config::DeclaredPosture {
                posture: registry_platform_config::Posture::Development,
                source: registry_platform_config::PostureSource::Flag,
            },
        )
        .expect("a deployment without destinations parses")
        .activate_event_destinations(compiled)
        .expect("an empty destination inventory matches a local-only package")
    }

    fn runtime_config(&self, event_destinations: &str) -> String {
        let audit_path = self
            .secret_root
            .with_file_name("audit")
            .join("audit.jsonl")
            .display()
            .to_string();
        format!(
            r#"apiVersion: id.registrystack.org/formats/breg/runtime/v1
kind: BRegRuntimeConfig
listener:
  bind: 127.0.0.1:8080
  tlsTermination: loopback-plaintext
identity:
  environment: local
  instanceId: webhook-delivery-instance
  databaseId: webhook-delivery-database
secretProviders:
  file:
    root: {}
database:
  runtimeUrlRef: secret:file/database-url
  migrationUrlRef: secret:file/migration-database-url
  pool:
    maximumConnections: 12
    waitTimeoutMilliseconds: 1000
    createTimeoutMilliseconds: 1000
    recycleTimeoutMilliseconds: 1000
  roles:
    migration: registry_migration
    runtime: registry_runtime
package:
  root: {}
authentication:
  oidc:
    issuers:
      primary:
        issuer: https://issuer.example
        audience: urn:breg:hook-delivery
        allowedAlgorithm: EdDSA
        accessTokenType: JWT
        scopeClaim: scope
        scopeSeparator: " "
        allowedClients: [registry-client]
        revokedKeyIds: [denied-kid]
        maximumTokenLifetimeSeconds: 300
        leewayMilliseconds: 60000
        jwksCache:
          cacheTtlSeconds: 600
          negativeCacheTtlSeconds: 60
          refreshCooldownSeconds: 30
          maximumDocumentBytes: 65536
          attemptTimeoutMilliseconds: 5000
          outageToleranceSeconds: 900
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
{event_destinations}operationalTimeouts:
  httpRequestMilliseconds: 10000
  shutdownGraceMilliseconds: 30000
  recordLockMilliseconds: 5000
  migrationLockMilliseconds: 30000
  migrationStatementMilliseconds: 60000
"#,
            self.secret_root.display(),
            self.package_root.display(),
        )
    }
}

fn write_secret(path: &std::path::Path, value: &[u8]) {
    fs::write(path, value).expect("test secret writes");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
            .expect("test secret permissions set");
    }
}

#[derive(Clone)]
enum ResponsePlan {
    Status(u16),
    Development(u16),
    Delay(Duration, u16),
    Gate(Arc<Notify>, u16),
    /// A 2xx that answers with the exact body a remote hook handler returns.
    Answer {
        body: Vec<u8>,
    },
    Break,
}

#[derive(Clone)]
struct ReceivedRequest {
    method: String,
    target: String,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

async fn wait_for_replay_output(mut command: Command, scratch: &Path) -> Output {
    // Private file captures let the child write independently while the
    // single-threaded test runtime continues to drive the TLS receiver.
    let capture = || tempfile::tempfile_in(scratch).expect("a private output capture opens");
    let read_capture = |mut file: fs::File| {
        file.rewind().expect("the output capture rewinds");
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)
            .expect("the output capture reads");
        bytes
    };
    let stdout = capture();
    let stderr = capture();
    let mut child = command
        .stdout(stdout.try_clone().expect("the stdout capture clones"))
        .stderr(stderr.try_clone().expect("the stderr capture clones"))
        .spawn()
        .expect("the source-built bregctl starts");
    let status = tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            if let Some(status) = child.try_wait()? {
                return Ok::<_, std::io::Error>(status);
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    if !matches!(&status, Ok(Ok(_))) {
        child.kill().expect("the unfinished bregctl is killed");
        child.wait().expect("the terminated bregctl is reaped");
    }
    Output {
        status: status
            .expect("bregctl exits within the replay timeout")
            .expect("bregctl exit status is available"),
        stdout: read_capture(stdout),
        stderr: read_capture(stderr),
    }
}

struct HttpsReceiver {
    address: std::net::SocketAddr,
    certificate_pem: String,
    plans: Arc<Mutex<VecDeque<ResponsePlan>>>,
    accepted_connections: Arc<AtomicUsize>,
    requests: Arc<Mutex<Vec<ReceivedRequest>>>,
    notify: Arc<Notify>,
    shutdown: Option<oneshot::Sender<()>>,
    task: tokio::task::JoinHandle<()>,
}

impl HttpsReceiver {
    async fn start() -> Self {
        registry_platform_crypto::tls::install_default_provider()
            .expect("the TLS provider installs");
        let CertifiedKey { cert, signing_key } =
            generate_simple_self_signed(vec!["localhost".to_owned()])
                .expect("loopback TLS certificate generates");
        let certificate_der = cert.der().clone();
        let certificate_pem = pem("CERTIFICATE", certificate_der.as_ref());
        let private_key =
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(signing_key.serialize_der()));
        let server_config =
            ServerConfig::builder_with_provider(registry_platform_crypto::tls::provider())
                .with_safe_default_protocol_versions()
                .expect("TLS protocol versions")
                .with_no_client_auth()
                .with_single_cert(vec![certificate_der], private_key)
                .expect("loopback TLS server configuration builds");
        let acceptor = TlsAcceptor::from(Arc::new(server_config));
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("loopback TLS receiver binds");
        let address = listener
            .local_addr()
            .expect("receiver address is available");
        let plans = Arc::new(Mutex::new(VecDeque::new()));
        let accepted_connections = Arc::new(AtomicUsize::new(0));
        let requests = Arc::new(Mutex::new(Vec::new()));
        let notify = Arc::new(Notify::new());
        let (shutdown_tx, mut shutdown_rx) = oneshot::channel();
        let task_plans = Arc::clone(&plans);
        let task_accepted_connections = Arc::clone(&accepted_connections);
        let task_requests = Arc::clone(&requests);
        let task_notify = Arc::clone(&notify);
        let task = tokio::spawn(async move {
            loop {
                let accepted = tokio::select! {
                    _ = &mut shutdown_rx => return,
                    accepted = listener.accept() => accepted,
                };
                let Ok((stream, _)) = accepted else {
                    return;
                };
                task_accepted_connections.fetch_add(1, Ordering::Relaxed);
                let acceptor = acceptor.clone();
                let plans = Arc::clone(&task_plans);
                let requests = Arc::clone(&task_requests);
                let notify = Arc::clone(&task_notify);
                tokio::spawn(async move {
                    let Ok(mut stream) = acceptor.accept(stream).await else {
                        return;
                    };
                    let Ok(request) = read_request(&mut stream).await else {
                        return;
                    };
                    requests.lock().await.push(request);
                    notify.notify_waiters();
                    let plan = plans
                        .lock()
                        .await
                        .pop_front()
                        .unwrap_or(ResponsePlan::Status(204));
                    let response_posture = if matches!(plan, ResponsePlan::Development(_)) {
                        "Registry-Posture: development\r\n"
                    } else {
                        ""
                    };
                    let (delay, status, body) = match plan {
                        ResponsePlan::Status(status) | ResponsePlan::Development(status) => {
                            (Duration::ZERO, status, Vec::new())
                        }
                        ResponsePlan::Delay(delay, status) => (delay, status, Vec::new()),
                        ResponsePlan::Gate(release, status) => {
                            release.notified().await;
                            (Duration::ZERO, status, Vec::new())
                        }
                        ResponsePlan::Answer { body } => (Duration::ZERO, 200, body),
                        ResponsePlan::Break => {
                            let _ = stream.shutdown().await;
                            return;
                        }
                    };
                    if !delay.is_zero() {
                        tokio::time::sleep(delay).await;
                    }
                    let reason = match status {
                        200 => "OK",
                        204 => "No Content",
                        _ => "Server Error",
                    };
                    let response = format!(
                        "HTTP/1.1 {status} {reason}\r\n{response_posture}Content-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = stream.write_all(response.as_bytes()).await;
                    if !body.is_empty() {
                        let _ = stream.write_all(&body).await;
                    }
                    let _ = stream.shutdown().await;
                });
            }
        });
        Self {
            address,
            certificate_pem,
            plans,
            accepted_connections,
            requests,
            notify,
            shutdown: Some(shutdown_tx),
            task,
        }
    }

    async fn enqueue(&self, plan: ResponsePlan) {
        self.plans.lock().await.push_back(plan);
    }

    async fn count(&self) -> usize {
        self.requests.lock().await.len()
    }

    fn accepted_count(&self) -> usize {
        self.accepted_connections.load(Ordering::Relaxed)
    }

    async fn request(&self, index: usize) -> ReceivedRequest {
        self.requests
            .lock()
            .await
            .get(index)
            .cloned()
            .expect("requested receiver observation exists")
    }

    async fn wait_for_count(&self, expected: usize) {
        tokio::time::timeout(Duration::from_secs(30), async {
            // `notify.notified()` must be constructed before the count check below,
            // not after it. Notify::notify_waiters() stores no permit for waiters
            // that register later, so a construct-after-check ordering can miss a
            // notification that lands between the check and the construction. This
            // loop mirrors tokio's documented `Notify` usage: keep the future
            // registered (via `enable`), check the condition, wait, and only then
            // build the next future.
            let notified = self.notify.notified();
            tokio::pin!(notified);
            loop {
                notified.as_mut().enable();
                if self.count().await >= expected {
                    return;
                }
                notified.as_mut().await;
                notified.set(self.notify.notified());
            }
        })
        .await
        .expect("confined receiver observes the expected request count");
    }

    async fn stop(mut self) {
        if let Some(shutdown) = self.shutdown.take() {
            let _ = shutdown.send(());
        }
        let _ = self.task.await;
    }
}

async fn read_request<S>(stream: &mut S) -> Result<ReceivedRequest, ()>
where
    S: AsyncReadExt + Unpin,
{
    let mut bytes = Vec::with_capacity(2_048);
    let header_end = loop {
        let mut chunk = [0_u8; 1_024];
        let read = stream.read(&mut chunk).await.map_err(|_| ())?;
        if read == 0 || bytes.len() + read > 2_097_152 {
            return Err(());
        }
        bytes.extend_from_slice(&chunk[..read]);
        if let Some(position) = bytes.windows(4).position(|window| window == b"\r\n\r\n") {
            break position + 4;
        }
    };
    let header_text = std::str::from_utf8(&bytes[..header_end]).map_err(|_| ())?;
    let mut lines = header_text.split("\r\n");
    let mut request_line = lines.next().ok_or(())?.split_whitespace();
    let method = request_line.next().ok_or(())?.to_owned();
    let target = request_line.next().ok_or(())?.to_owned();
    let mut headers = BTreeMap::new();
    for line in lines.filter(|line| !line.is_empty()) {
        let (name, value) = line.split_once(':').ok_or(())?;
        headers.insert(name.to_ascii_lowercase(), value.trim().to_owned());
    }
    let content_length = headers
        .get("content-length")
        .ok_or(())?
        .parse::<usize>()
        .map_err(|_| ())?;
    while bytes.len() - header_end < content_length {
        let mut chunk = [0_u8; 1_024];
        let read = stream.read(&mut chunk).await.map_err(|_| ())?;
        if read == 0 || bytes.len() + read > 2_097_152 {
            return Err(());
        }
        bytes.extend_from_slice(&chunk[..read]);
    }
    Ok(ReceivedRequest {
        method,
        target,
        headers,
        body: bytes[header_end..header_end + content_length].to_vec(),
    })
}

fn pem(label: &str, der: &[u8]) -> String {
    let encoded = STANDARD.encode(der);
    let body = encoded
        .as_bytes()
        .chunks(64)
        .map(|line| std::str::from_utf8(line).expect("base64 is UTF-8"))
        .collect::<Vec<_>>()
        .join("\n");
    format!("-----BEGIN {label}-----\n{body}\n-----END {label}-----\n")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn runtime_prunes_old_terminal_hooks_and_keeps_recent_and_pending_work() {
    let receiver = HttpsReceiver::start().await;
    let database = TestDatabase::create(12).await;
    let (migration, migration_task) = database.connect_migration().await;
    let compiled = compiled_registry();
    database.provision_policy_roles(&compiled).await;
    install_compiled_schema(&migration, &compiled, &database.runtime_role)
        .await
        .expect("migration installs delivery state with the compiled schema");
    let identity = initialize_compiled_registry_state_with_posture_for_test(
        &migration,
        &database.runtime_role,
        &compiled,
        registry_state_test_identity(),
        registry_platform_config::Posture::Development,
    )
    .await
    .expect("migration initializes active package identity with empty history");
    migration_task.abort();

    let fixture = DestinationFixture::new(&receiver);
    let destinations = Arc::new(fixture.activate(&compiled));
    let pool = database
        .runtime_config
        .build_pool()
        .expect("bounded runtime pool builds");
    let audit_profile = AuditProfile::production_from_secret_bytes(vec![0x6b; 32].into())
        .expect("test owns a keyed audit profile");
    let lock_key = RegistryLockKey::derive("webhook-delivery-registry")
        .expect("test lock identity is bounded")
        .for_posture(registry_platform_config::Posture::Development);
    let coordinator = MutationTransaction::new_with_event_destinations(
        lock_key,
        Duration::from_secs(2),
        identity.clone(),
        "webhook-delivery-instance",
        database.audit(audit_profile.clone()),
        Some(Arc::clone(&destinations)),
    );
    let service = HookDeliveryService::new(
        pool.clone(),
        Arc::clone(&destinations),
        hook_handlers(&compiled, &identity.activation_id),
        Arc::new(compiled.clone()),
        identity.clone(),
        "webhook-delivery-instance",
        lock_key,
        Duration::from_secs(2),
        database.audit(audit_profile.clone()),
    );
    let plan = MutationPlan::from_compiled(&compiled, "records.case.create")
        .expect("create plan retains the exact compiler delivery");
    let claims = mutation_claims(&compiled);
    let mut mutation_client = pool
        .get_for_test()
        .await
        .expect("runtime mutation connection is available");

    let mut events = Vec::new();
    for key in [
        "canary-old-terminal",
        "canary-recent-terminal",
        "canary-pending",
        "canary-leased",
        "canary-replayable",
    ] {
        if matches!(key, "canary-old-terminal" | "canary-recent-terminal") {
            receiver.enqueue(ResponsePlan::Status(204)).await;
        }
        let event = create_event(
            &database,
            &coordinator,
            &mut mutation_client,
            &plan,
            &claims,
            key,
            key,
        )
        .await;
        if matches!(key, "canary-old-terminal" | "canary-recent-terminal") {
            service.deliver_once().await.unwrap();
        }
        events.push(event);
    }
    database.admin.execute("UPDATE registry_internal.registry_webhook_delivery_state SET updated_at=transaction_timestamp()-interval '400 days', delivered_at=transaction_timestamp()-interval '400 days' WHERE event_id=$1", &[&events[0].event_id]).await.unwrap();
    database.admin.execute("UPDATE registry_internal.registry_webhook_delivery_state SET next_attempt_at=transaction_timestamp()+interval '1 day' WHERE event_id=$1", &[&events[2].event_id]).await.unwrap();
    database.admin.execute("UPDATE registry_internal.registry_webhook_delivery_state SET state='leased', attempt=1, next_attempt_at=NULL, attempt_started_at=transaction_timestamp(), lease_expires_at=transaction_timestamp()+interval '1 day', lease_token=$2, updated_at=transaction_timestamp()-interval '400 days' WHERE event_id=$1", &[&events[3].event_id, &Uuid::new_v4()]).await.unwrap();
    database.admin.execute("UPDATE registry_internal.registry_webhook_delivery_state SET state='dead-lettered', attempt=1, next_attempt_at=NULL, dead_lettered_at=transaction_timestamp()-interval '400 days', updated_at=transaction_timestamp()-interval '400 days', dead_letter_reason='http-non-success' WHERE event_id=$1", &[&events[4].event_id]).await.unwrap();
    // The old terminal template plus 512 copies require more than one
    // platform batch, while all recent and nonterminal fixtures remain.
    for table in [
        "registry_outbox",
        "registry_webhook_deliveries",
        "registry_webhook_delivery_state",
    ] {
        let sequence = if table == "registry_outbox" {
            ", 'outbox_id', nextval('registry_internal.registry_outbox_outbox_id_seq')"
        } else {
            ""
        };
        let overriding = if table == "registry_outbox" {
            " OVERRIDING SYSTEM VALUE"
        } else {
            ""
        };
        database
            .admin
            .batch_execute(&format!(
                "INSERT INTO registry_internal.{table}{overriding}
             SELECT (jsonb_populate_record(NULL::registry_internal.{table},
                 to_jsonb(template) || jsonb_build_object(
                     'event_id', md5('canary-retention-batch-' || n){sequence}))).*
             FROM registry_internal.{table} template CROSS JOIN generate_series(1,512) n
             WHERE template.event_id='{event}'::uuid",
                event = events[0].event_id,
            ))
            .await
            .unwrap();
    }
    let receipts: i64 = database
        .admin
        .query_one(
            "SELECT count(*) FROM registry_internal.registry_idempotency",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    let audit_count = database.audit_entries().len();
    let (removed, bound_reached) = service.prune_terminal_for_test(1).await.unwrap();
    assert_eq!(removed, 256);
    assert!(
        bound_reached,
        "a bounded tick yields with terminal backlog remaining"
    );
    // The worker must now drain the remaining 257 rows before its next tick.

    drop(mutation_client);
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let worker =
        tokio::spawn(registry_breg::hooks::HookWorker::new(service.clone()).run(shutdown_rx));
    let pruned = tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            let n: i64 = database
                .admin
                .query_one(
                    "SELECT count(*) FROM registry_internal.registry_outbox
                     WHERE event_id=$1 OR event_id IN (
                         SELECT md5('canary-retention-batch-' || n)::uuid
                         FROM generate_series(1,512) n)",
                    &[&events[0].event_id],
                )
                .await
                .unwrap()
                .get(0);
            if n == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    shutdown_tx.send_replace(true);
    worker.await.unwrap();
    assert!(pruned.is_ok(), "runtime must prune old terminal metadata");
    for event in &events[1..] {
        let n: i64 = database
            .admin
            .query_one(
                "SELECT count(*) FROM registry_internal.registry_outbox WHERE event_id=$1",
                &[&event.event_id],
            )
            .await
            .unwrap()
            .get(0);
        assert_eq!(n, 1, "recent or pending metadata remains");
    }
    let retained_receipts: i64 = database
        .admin
        .query_one(
            "SELECT count(*) FROM registry_internal.registry_idempotency",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(retained_receipts, receipts, "spent keys remain");
    assert_eq!(
        database.audit_entries().len(),
        audit_count,
        "pruning leaves the audit journal intact"
    );
    // Metadata retention must not shorten the delivery worker's graceful
    // shutdown: an in-flight acknowledged delivery still finalizes.
    receiver
        .enqueue(ResponsePlan::Delay(Duration::from_millis(200), 204))
        .await;
    let mut mutation_client = pool.get_for_test().await.unwrap();
    let finishing = create_event(
        &database,
        &coordinator,
        &mut mutation_client,
        &plan,
        &claims,
        "canary-shutdown",
        "canary-shutdown",
    )
    .await;
    drop(mutation_client);
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let worker = tokio::spawn(registry_breg::hooks::HookWorker::new(service).run(shutdown_rx));
    receiver.wait_for_count(3).await;
    shutdown_tx.send_replace(true);
    tokio::time::timeout(Duration::from_secs(30), worker)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        delivery_state(&database, &finishing).await.1,
        "delivered",
        "graceful shutdown finishes the current delivery"
    );
    drop(pool);
    database.cleanup().await;
}

#[tokio::test]
async fn early_discard_metadata_uses_completed_erasure_without_shortening_expiry_horizons() {
    exercise_terminal_metadata_horizons(false).await;
}

#[tokio::test]
async fn dead_letter_metadata_horizon_starts_at_dead_lettering_and_requires_completed_erasure() {
    exercise_terminal_metadata_horizons(true).await;
}

async fn exercise_terminal_metadata_horizons(check_dead_letter: bool) {
    let receiver = HttpsReceiver::start().await;
    let database = TestDatabase::create(12).await;
    let (mut migration, migration_task) = database.connect_migration().await;
    let compiled = compiled_registry();
    database.provision_policy_roles(&compiled).await;
    install_compiled_schema(&migration, &compiled, &database.runtime_role)
        .await
        .expect("migration installs delivery state with the compiled schema");
    let identity = initialize_compiled_registry_state_with_posture_for_test(
        &migration,
        &database.runtime_role,
        &compiled,
        registry_state_test_identity(),
        registry_platform_config::Posture::Development,
    )
    .await
    .expect("migration initializes active package identity with empty history");

    let fixture = DestinationFixture::new(&receiver);
    let destinations = Arc::new(fixture.activate(&compiled));
    let pool = database
        .runtime_config
        .build_pool()
        .expect("bounded runtime pool builds");
    let audit_profile = AuditProfile::production_from_secret_bytes(vec![0x6b; 32].into())
        .expect("test owns a keyed audit profile");
    let lock_key = RegistryLockKey::derive("webhook-delivery-registry")
        .expect("test lock identity is bounded")
        .for_posture(registry_platform_config::Posture::Development);
    let coordinator = MutationTransaction::new_with_event_destinations(
        lock_key,
        Duration::from_secs(2),
        identity.clone(),
        "webhook-delivery-instance",
        database.audit(audit_profile.clone()),
        Some(Arc::clone(&destinations)),
    );
    let service = HookDeliveryService::new(
        pool.clone(),
        Arc::clone(&destinations),
        hook_handlers(&compiled, &identity.activation_id),
        Arc::new(compiled.clone()),
        identity.clone(),
        "webhook-delivery-instance",
        lock_key,
        Duration::from_secs(2),
        database.audit(audit_profile.clone()),
    );
    let plan = MutationPlan::from_compiled(&compiled, "records.case.create")
        .expect("create plan retains the exact compiler delivery");
    let claims = mutation_claims(&compiled);
    let mut mutation_client = pool
        .get_for_test()
        .await
        .expect("runtime mutation connection is available");

    let discarded = create_event(
        &database,
        &coordinator,
        &mut mutation_client,
        &plan,
        &claims,
        "canary-early-discard",
        "canary-early-discard",
    )
    .await;
    assert_eq!(
        service
            .discard(discarded.event_id, &discarded.compiled_delivery_id, 1)
            .await,
        Ok(2)
    );
    assert!(!outbox_payload_available(&database, &discarded).await);
    assert_eq!(delivery_state(&database, &discarded).await.1, "expired");

    let natural = create_event(
        &database,
        &coordinator,
        &mut mutation_client,
        &plan,
        &claims,
        "canary-natural-expiry",
        "canary-natural-expiry",
    )
    .await;
    // Age creation and its original deadline together, then let the real
    // expiry operation stamp the terminal transition and write its audit.
    database
        .admin
        .execute(
            "UPDATE registry_internal.registry_outbox
         SET created_at=created_at-interval '8 days',
             payload_expires_at=payload_expires_at-interval '8 days'
         WHERE event_id=$1",
            &[&natural.event_id],
        )
        .await
        .unwrap();
    assert_eq!(service.deliver_once().await, Ok(HookWorkOutcome::Idle));
    assert_eq!(delivery_state(&database, &natural).await.1, "expired");
    assert!(!outbox_payload_available(&database, &natural).await);

    receiver.enqueue(ResponsePlan::Break).await;
    receiver.enqueue(ResponsePlan::Break).await;
    let dead_letter = create_event(
        &database,
        &coordinator,
        &mut mutation_client,
        &plan,
        &claims,
        "canary-dead-letter-expiry",
        "canary-dead-letter-expiry",
    )
    .await;
    assert_eq!(
        service.deliver_once().await,
        Ok(HookWorkOutcome::RetryScheduled)
    );
    wait_until_retry_is_due(&database, &dead_letter).await;
    assert_eq!(
        service.deliver_once().await,
        Ok(HookWorkOutcome::DeadLettered)
    );
    database
        .admin
        .execute(
            "UPDATE registry_internal.registry_outbox
         SET created_at=created_at-interval '8 days',
             payload_expires_at=payload_expires_at-interval '8 days'
         WHERE event_id=$1",
            &[&dead_letter.event_id],
        )
        .await
        .unwrap();
    database
        .admin
        .execute(
            "UPDATE registry_internal.registry_webhook_delivery_state
         SET dead_lettered_at=dead_lettered_at-interval '8 days',
             updated_at=updated_at-interval '8 days'
         WHERE event_id=$1",
            &[&dead_letter.event_id],
        )
        .await
        .unwrap();
    if check_dead_letter {
        let terminal: SystemTime = database.admin.query_one(
            "SELECT dead_lettered_at FROM registry_internal.registry_webhook_delivery_state WHERE event_id=$1",
            &[&dead_letter.event_id],
        ).await.unwrap().get(0);
        let transaction = migration.transaction().await.unwrap();
        assert_eq!(
            registry_platform_hooks::delivery::prune_terminal_deliveries(
                &transaction,
                "registry_internal",
                terminal + Duration::from_secs(3600),
            )
            .await
            .unwrap(),
            0,
            "old dead letters remain replayable until real expiry completes"
        );
        transaction.rollback().await.unwrap();
        assert!(outbox_payload_available(&database, &dead_letter).await);
    }
    assert_eq!(service.deliver_once().await, Ok(HookWorkOutcome::Idle));
    assert_eq!(
        delivery_state(&database, &dead_letter).await.1,
        "dead-lettered"
    );
    assert!(!outbox_payload_available(&database, &dead_letter).await);
    assert_exact_audit_outcome(
        &database,
        &audit_profile,
        &natural,
        1,
        0,
        "terminal",
        "payload-expired",
    )
    .await;
    assert_eq!(
        audit_outcomes(&database, &audit_profile, &dead_letter, 1, 2, "terminal").await,
        ["destination-transport-unavailable", "payload-expired"],
        "dead-letter finalization and subsequent expiry each retain their outcome"
    );
    let audits = database.audit_entries();
    let receipts: i64 = database
        .admin
        .query_one(
            "SELECT count(*) FROM registry_internal.registry_idempotency",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    let last_expiry: SystemTime = database
        .admin
        .query_one(
            "SELECT max(expired_at) FROM registry_internal.registry_webhook_delivery_state",
            &[],
        )
        .await
        .unwrap()
        .get(0);

    if check_dead_letter {
        // The documented metadata horizon starts at the dead-letter terminal
        // transition. Later completed erasure is an eligibility condition,
        // not another terminal transition or a restart of that horizon.
        let terminal: SystemTime = database.admin.query_one(
            "SELECT dead_lettered_at FROM registry_internal.registry_webhook_delivery_state WHERE event_id=$1",
            &[&dead_letter.event_id],
        ).await.unwrap().get(0);
        let transaction = migration.transaction().await.unwrap();
        assert_eq!(
            registry_platform_hooks::delivery::prune_terminal_deliveries(
                &transaction,
                "registry_internal",
                terminal - Duration::from_micros(1),
            )
            .await
            .unwrap(),
            0,
            "completed expiry cannot shorten the terminal metadata horizon"
        );
        transaction.rollback().await.unwrap();
        let cutoff = terminal + Duration::from_secs(3600);
        assert!(cutoff < last_expiry);
        let transaction = migration.transaction().await.unwrap();
        let removed = registry_platform_hooks::delivery::prune_terminal_deliveries(
            &transaction,
            "registry_internal",
            cutoff,
        )
        .await
        .unwrap();
        transaction.rollback().await.unwrap();
        drop(migration);
        migration_task.abort();
        drop(mutation_client);
        drop(service);
        drop(pool);
        database.cleanup().await;
        assert_eq!(removed, 1, "dead-letter metadata is due after its original terminal horizon and completed erasure; recent natural expiry and discard remain");
        return;
    }

    // At a product clock one hour beyond the full horizon, original scheduled
    // expiry is not a second metadata clock for an already erased discard.
    let after_horizon = last_expiry + Duration::from_secs(3600);
    let scheduled: SystemTime = database
        .admin
        .query_one(
            "SELECT payload_expires_at FROM registry_internal.registry_outbox WHERE event_id=$1",
            &[&discarded.event_id],
        )
        .await
        .unwrap()
        .get(0);
    assert!(scheduled > after_horizon);
    let transaction = migration.transaction().await.unwrap();
    let removed = registry_platform_hooks::delivery::prune_terminal_deliveries(
        &transaction,
        "registry_internal",
        after_horizon,
    )
    .await
    .unwrap();
    transaction.commit().await.unwrap();
    drop(migration);
    migration_task.abort();
    let remaining_receipts: i64 = database
        .admin
        .query_one(
            "SELECT count(*) FROM registry_internal.registry_idempotency",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(remaining_receipts, receipts);
    assert_eq!(database.audit_entries(), audits);
    drop(mutation_client);
    drop(service);
    drop(pool);
    database.cleanup().await;
    assert_eq!(
        removed, 3,
        "completed discard erasure must not wait an extra scheduled horizon"
    );
}

#[path = "support/webhook_retention_logs.rs"]
mod retention_logs;

#[path = "support/webhook_retention_function.rs"]
mod retention_function;
