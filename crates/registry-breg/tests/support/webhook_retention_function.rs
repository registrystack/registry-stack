// SPDX-License-Identifier: Apache-2.0

use super::*;
use registry_breg::postgres::{
    verify_catalog_identity_for_catalog, CatalogIdentity, PostgresKernelError, SqlIdentifier,
};
use tokio_postgres::error::SqlState;
use tokio_postgres::types::ToSql;
use tokio_postgres::GenericClient;

const HOOK_RETENTION_BOUNDS_MESSAGE: &str = "hook metadata retention horizon is invalid";

struct PreservedState {
    receipts: i64,
    audits: Vec<Value>,
}

struct RetentionFixture {
    database: TestDatabase,
    expected_catalog: ExpectedManagedCatalog,
    identity: ExpectedRegistryIdentity,
    single_role: bool,
    pool: registry_breg::postgres::RuntimePool,
    audit_profile: AuditProfile,
    coordinator: MutationTransaction,
    service: HookDeliveryService,
    plan: MutationPlan,
    claims: ClaimContext,
    receiver: HttpsReceiver,
}

impl RetentionFixture {
    async fn start() -> Self {
        Self::start_with_role_mode(false).await
    }

    async fn start_single_role() -> Self {
        Self::start_with_role_mode(true).await
    }

    async fn start_with_role_mode(single_role: bool) -> Self {
        let receiver = HttpsReceiver::start().await;
        let database = TestDatabase::create(8).await;
        let (migration, migration_task) = database.connect_migration().await;
        let compiled = compiled_registry();
        let expected_catalog = ExpectedManagedCatalog::compiled(&compiled);
        let runtime_role = if single_role {
            &database.migration_role
        } else {
            &database.runtime_role
        };
        if single_role {
            let required = registry_breg::postgres::required_policy_roles(&compiled, runtime_role);
            registry_breg::postgres::provision_policy_roles(
                &database.admin,
                runtime_role,
                &required,
            )
            .await
            .expect("test administrator can provision derived policy roles");
        } else {
            database.provision_policy_roles(&compiled).await;
        }
        install_compiled_schema(&migration, &compiled, runtime_role)
            .await
            .expect("migration installs delivery state with the compiled schema");
        let identity = initialize_compiled_registry_state_with_posture_for_test(
            &migration,
            runtime_role,
            &compiled,
            registry_state_test_identity(),
            registry_platform_config::Posture::Development,
        )
        .await
        .expect("migration initializes active package identity with empty history");
        drop(migration);
        migration_task.abort();

        let destination = DestinationFixture::new(&receiver);
        let destinations = Arc::new(destination.activate(&compiled));
        let pool_config = if single_role {
            &database.migration_config
        } else {
            &database.runtime_config
        };
        let pool = pool_config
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

        Self {
            database,
            expected_catalog,
            identity,
            single_role,
            pool,
            audit_profile,
            coordinator,
            service,
            plan,
            claims,
            receiver,
        }
    }

    fn active_runtime_role(&self) -> &SqlIdentifier {
        if self.single_role {
            &self.database.migration_role
        } else {
            &self.database.runtime_role
        }
    }

    async fn verify_catalog(
        &self,
        client: &impl GenericClient,
    ) -> registry_breg::postgres::Result<CatalogIdentity> {
        verify_catalog_identity_for_catalog(
            client,
            &self.identity,
            &self.expected_catalog,
            &self.database.migration_role,
            self.active_runtime_role(),
        )
        .await
    }

    async fn runtime_client(&self) -> deadpool_postgres::Client {
        self.pool
            .get_for_test()
            .await
            .expect("runtime connection is available")
    }

    async fn admin_execute(&self, sql: &str, params: &[&(dyn ToSql + Sync)]) {
        self.database
            .admin
            .execute(sql, params)
            .await
            .expect("administrator updates hook test fixture state");
    }

    async fn create_event(&self, key: &str) -> CapturedEvent {
        let mut mutation_client = self.runtime_client().await;
        create_event(
            &self.database,
            &self.coordinator,
            &mut mutation_client,
            &self.plan,
            &self.claims,
            key,
            key,
        )
        .await
    }

    async fn create_delivered(&self, key: &str) -> CapturedEvent {
        self.receiver.enqueue(ResponsePlan::Status(204)).await;
        let event = self.create_event(key).await;
        assert_eq!(
            self.service.deliver_once().await,
            Ok(HookWorkOutcome::Delivered)
        );
        event
    }

    async fn create_aged_delivered(&self, key: &str, days: i32) -> CapturedEvent {
        let event = self.create_delivered(key).await;
        self.age_delivered(&event, days).await;
        event
    }

    async fn age_delivered(&self, event: &CapturedEvent, days: i32) {
        self.admin_execute(
            "UPDATE registry_internal.registry_webhook_delivery_state
             SET updated_at = transaction_timestamp() - make_interval(days => $2),
                 delivered_at = transaction_timestamp() - make_interval(days => $2)
             WHERE event_id = $1 AND compiled_delivery_id = $3",
            &[&event.event_id, &days, &event.compiled_delivery_id],
        )
        .await;
    }

    async fn hook_table_counts(&self) -> (i64, i64, i64) {
        let row = self
            .database
            .admin
            .query_one(
                "SELECT
                     (SELECT count(*) FROM registry_internal.registry_outbox),
                     (SELECT count(*) FROM registry_internal.registry_webhook_deliveries),
                     (SELECT count(*) FROM registry_internal.registry_webhook_delivery_state)",
                &[],
            )
            .await
            .expect("administrator reads hook table row counts");
        (row.get(0), row.get(1), row.get(2))
    }

    async fn event_row_counts(&self, event_id: Uuid) -> (i64, i64, i64) {
        let row = self
            .database
            .admin
            .query_one(
                "SELECT
                     (SELECT count(*) FROM registry_internal.registry_outbox WHERE event_id = $1),
                     (SELECT count(*) FROM registry_internal.registry_webhook_deliveries WHERE event_id = $1),
                     (SELECT count(*) FROM registry_internal.registry_webhook_delivery_state WHERE event_id = $1)",
                &[&event_id],
            )
            .await
            .expect("administrator reads per-event hook row counts");
        (row.get(0), row.get(1), row.get(2))
    }

    async fn assert_pruned(&self, events: &[&CapturedEvent]) {
        for (index, event) in events.iter().enumerate() {
            assert_eq!(
                self.event_row_counts(event.event_id).await,
                (0, 0, 0),
                "expected event #{index} metadata to be pruned across state, deliveries, and outbox"
            );
        }
    }

    async fn assert_retained(&self, events: &[&CapturedEvent]) {
        for (index, event) in events.iter().enumerate() {
            assert_eq!(
                self.event_row_counts(event.event_id).await,
                (1, 1, 1),
                "expected event #{index} metadata to remain across state, deliveries, and outbox"
            );
        }
    }

    async fn receipt_count(&self) -> i64 {
        self.database
            .admin
            .query_one(
                "SELECT count(*) FROM registry_internal.registry_idempotency",
                &[],
            )
            .await
            .expect("administrator reads idempotency receipt count")
            .get(0)
    }

    async fn snapshot_preserved_state(&self) -> PreservedState {
        PreservedState {
            receipts: self.receipt_count().await,
            audits: self.database.audit_entries(),
        }
    }

    async fn assert_preserved_state(&self, before: &PreservedState) {
        assert_eq!(
            self.receipt_count().await,
            before.receipts,
            "hook retention function must leave idempotency receipts intact"
        );
        let audits_after = self.database.audit_entries();
        assert!(
            audits_after == before.audits,
            "hook retention function must leave the audit journal intact (before={}, after={})",
            before.audits.len(),
            audits_after.len()
        );
    }

    async fn prune_as_runtime(
        &self,
        receipt_days: Option<i32>,
        payload_days: Option<i32>,
    ) -> Result<i64, tokio_postgres::Error> {
        let runtime_client = self.runtime_client().await;
        runtime_client
            .query_one(
                "SELECT registry_internal.prune_terminal_hook_deliveries($1::integer, $2::integer)",
                &[&receipt_days, &payload_days],
            )
            .await
            .map(|row| row.get(0))
    }

    async fn prune_valid(&self, receipt_days: i32, payload_days: i32) -> i64 {
        match self
            .prune_as_runtime(Some(receipt_days), Some(payload_days))
            .await
        {
            Ok(pruned) => pruned,
            Err(error) => panic!(
                "runtime role executes hook retention function for ({receipt_days}, {payload_days}): sqlstate={:?}",
                error.code().map(SqlState::code)
            ),
        }
    }

    async fn prune_via_service(&self) -> (u64, bool) {
        self.service
            .prune_terminal_for_test(10)
            .await
            .expect("product hook retention pass must succeed")
    }

    async fn finish(self) {
        drop(self.service);
        drop(self.pool);
        self.receiver.stop().await;
        self.database.cleanup().await;
    }
}

#[tokio::test]
async fn runtime_cannot_delete_hook_rows_and_prunes_only_through_the_function() {
    let fixture = RetentionFixture::start().await;

    let acl = fixture
        .database
        .admin
        .query_one(
            "SELECT
                 pg_catalog.has_table_privilege($1, 'registry_internal.registry_outbox', 'DELETE'),
                 pg_catalog.has_table_privilege($1, 'registry_internal.registry_webhook_deliveries', 'DELETE'),
                 pg_catalog.has_table_privilege($1, 'registry_internal.registry_webhook_delivery_state', 'DELETE'),
                 pg_catalog.has_function_privilege(
                     $1,
                     'registry_internal.prune_terminal_hook_deliveries(integer, integer)',
                     'EXECUTE'
                 ),
                 pg_catalog.has_function_privilege(
                     'public',
                     'registry_internal.prune_terminal_hook_deliveries(integer, integer)',
                     'EXECUTE'
                 )",
            &[&fixture.database.runtime_role.as_str()],
        )
        .await
        .expect("administrator inspects split-role hook retention privileges");
    assert_eq!(
        (
            acl.get::<_, bool>(0),
            acl.get::<_, bool>(1),
            acl.get::<_, bool>(2),
            acl.get::<_, bool>(3),
            acl.get::<_, bool>(4),
        ),
        (false, false, false, true, false),
        "runtime must lack hook table DELETE and hold EXECUTE on the retention function without PUBLIC"
    );

    let old_delivered = fixture
        .create_aged_delivered("canary-fn-old-delivered", 10)
        .await;
    let recent_delivered = fixture
        .create_aged_delivered("canary-fn-recent-delivered", 2)
        .await;

    let pending = fixture.create_event("canary-fn-pending").await;
    fixture
        .admin_execute(
            "UPDATE registry_internal.registry_webhook_delivery_state
             SET next_attempt_at = transaction_timestamp() + interval '1 day'
             WHERE event_id = $1",
            &[&pending.event_id],
        )
        .await;

    let leased = fixture.create_event("canary-fn-leased").await;
    fixture
        .admin_execute(
            "UPDATE registry_internal.registry_webhook_delivery_state
             SET state = 'leased',
                 attempt = 1,
                 next_attempt_at = NULL,
                 attempt_started_at = transaction_timestamp(),
                 lease_expires_at = transaction_timestamp() + interval '1 day',
                 lease_token = $2,
                 updated_at = transaction_timestamp() - interval '10 days'
             WHERE event_id = $1",
            &[&leased.event_id, &Uuid::new_v4()],
        )
        .await;

    let replayable_dead_letter = fixture
        .create_event("canary-fn-replayable-dead-letter")
        .await;
    fixture
        .admin_execute(
            "UPDATE registry_internal.registry_webhook_delivery_state
             SET state = 'dead-lettered',
                 attempt = 1,
                 next_attempt_at = NULL,
                 dead_lettered_at = transaction_timestamp() - interval '10 days',
                 updated_at = transaction_timestamp() - interval '10 days',
                 dead_letter_reason = 'http-non-success'
             WHERE event_id = $1",
            &[&replayable_dead_letter.event_id],
        )
        .await;

    // Shared outbox event with one eligible terminal delivery and one
    // ineligible sibling delivery.
    let sibling_event = fixture.create_delivered("canary-fn-sibling").await;
    let sibling_delivery_id = "sibling-ineligible";
    add_sibling_delivery(&fixture.database, &sibling_event, sibling_delivery_id).await;
    fixture.age_delivered(&sibling_event, 10).await;

    let counts_before = fixture.hook_table_counts().await;
    assert_eq!(counts_before, (6, 7, 7));
    let preserved_before = fixture.snapshot_preserved_state().await;

    let runtime_client = fixture.runtime_client().await;
    for table in [
        "registry_webhook_delivery_state",
        "registry_webhook_deliveries",
        "registry_outbox",
    ] {
        let error = runtime_client
            .execute(&format!("DELETE FROM registry_internal.{table}"), &[])
            .await
            .expect_err("runtime role must not delete directly from hook tables");
        assert_eq!(
            error.code().map(SqlState::code),
            Some("42501"),
            "direct DELETE on {table} must fail with SQLSTATE 42501"
        );
    }
    drop(runtime_client);
    assert_eq!(
        fixture.hook_table_counts().await,
        counts_before,
        "refused direct DELETEs must not change hook table row counts"
    );

    assert_eq!(
        fixture.prune_valid(7, 7).await,
        2,
        "only the old delivered row and the eligible sibling delivery should be pruned"
    );
    fixture.assert_pruned(&[&old_delivered]).await;
    fixture
        .assert_retained(&[
            &sibling_event,
            &recent_delivered,
            &pending,
            &leased,
            &replayable_dead_letter,
        ])
        .await;
    let remaining_sibling: String = fixture
        .database
        .admin
        .query_one(
            "SELECT compiled_delivery_id
             FROM registry_internal.registry_webhook_deliveries
             WHERE event_id = $1",
            &[&sibling_event.event_id],
        )
        .await
        .expect("ineligible sibling delivery remains")
        .get(0);
    assert!(
        remaining_sibling == sibling_delivery_id,
        "only the ineligible sibling delivery should remain"
    );

    // Once the final sibling becomes eligible, pruning removes both the last
    // delivery and the now-unreferenced outbox row.
    fixture
        .admin_execute(
            "UPDATE registry_internal.registry_webhook_delivery_state
             SET state = 'delivered',
                 attempt = 1,
                 next_attempt_at = NULL,
                 delivered_at = transaction_timestamp() - interval '10 days',
                 updated_at = transaction_timestamp() - interval '10 days'
             WHERE event_id = $1 AND compiled_delivery_id = $2",
            &[&sibling_event.event_id, &sibling_delivery_id],
        )
        .await;
    assert_eq!(fixture.prune_valid(7, 7).await, 1);
    fixture.assert_pruned(&[&sibling_event]).await;

    fixture.assert_preserved_state(&preserved_before).await;
    fixture.finish().await;
}

#[tokio::test]
async fn hook_retention_function_enforces_horizon_bounds() {
    let fixture = RetentionFixture::start().await;

    let aged_400_days = fixture
        .create_aged_delivered("canary-bounds-400d", 400)
        .await;
    let aged_20_days = fixture.create_aged_delivered("canary-bounds-20d", 20).await;
    let aged_12_hours = fixture.create_delivered("canary-bounds-12h").await;
    fixture
        .admin_execute(
            "UPDATE registry_internal.registry_webhook_delivery_state
             SET updated_at = transaction_timestamp() - interval '12 hours',
                 delivered_at = transaction_timestamp() - interval '12 hours'
             WHERE event_id = $1 AND compiled_delivery_id = $2",
            &[&aged_12_hours.event_id, &aged_12_hours.compiled_delivery_id],
        )
        .await;

    let counts_before = fixture.hook_table_counts().await;
    assert_eq!(counts_before, (3, 3, 3));
    let preserved_before = fixture.snapshot_preserved_state().await;

    for (receipt_days, payload_days) in [
        (Some(0), Some(7)),
        (Some(366), Some(7)),
        (Some(7), Some(0)),
        (Some(7), Some(31)),
        (None, Some(7)),
        (Some(7), None),
    ] {
        let error = fixture
            .prune_as_runtime(receipt_days, payload_days)
            .await
            .expect_err("out-of-bounds or NULL retention horizon must fail");
        assert_eq!(
            error.code().map(SqlState::code),
            Some("22023"),
            "({receipt_days:?}, {payload_days:?}) must fail with SQLSTATE 22023"
        );
        assert!(
            error.as_db_error().map(|db| db.message()) == Some(HOOK_RETENTION_BOUNDS_MESSAGE),
            "({receipt_days:?}, {payload_days:?}) must return the fixed bounds error message"
        );
    }
    assert_eq!(
        fixture.hook_table_counts().await,
        counts_before,
        "refused horizon arguments must delete nothing"
    );

    // Upper valid bound (365, 30) is accepted and removes only rows older than 365 days.
    assert_eq!(fixture.prune_valid(365, 30).await, 1);
    fixture.assert_pruned(&[&aged_400_days]).await;
    fixture
        .assert_retained(&[&aged_20_days, &aged_12_hours])
        .await;

    // Both horizons are enforced: the later horizon protects 20-day-old metadata.
    assert_eq!(fixture.prune_valid(7, 30).await, 0);
    assert_eq!(fixture.prune_valid(30, 7).await, 0);
    fixture.assert_retained(&[&aged_20_days]).await;

    // Once both horizons are at or below 20 days, the 20-day-old row is pruned.
    assert_eq!(fixture.prune_valid(7, 7).await, 1);
    fixture.assert_pruned(&[&aged_20_days]).await;

    // Minimum valid bound (1, 1) is accepted and keeps metadata younger than 1 day.
    assert_eq!(fixture.prune_valid(1, 1).await, 0);
    fixture.assert_retained(&[&aged_12_hours]).await;

    fixture.age_delivered(&aged_12_hours, 2).await;
    assert_eq!(fixture.prune_valid(1, 1).await, 1);
    fixture.assert_pruned(&[&aged_12_hours]).await;

    fixture.assert_preserved_state(&preserved_before).await;
    fixture.finish().await;
}

#[tokio::test]
async fn hook_retention_skips_locked_rows() {
    let fixture = RetentionFixture::start().await;

    let locked_state = fixture
        .create_aged_delivered("canary-locked-state", 10)
        .await;
    let locked_outbox = fixture
        .create_aged_delivered("canary-locked-outbox", 10)
        .await;
    let unlocked = fixture.create_aged_delivered("canary-unlocked", 10).await;

    let preserved_before = fixture.snapshot_preserved_state().await;

    let (mut locker, locker_task) = fixture.database.connect_admin().await;
    let lock_tx = locker
        .transaction()
        .await
        .expect("admin lock transaction starts");
    lock_tx
        .query_one(
            "SELECT 1
             FROM registry_internal.registry_webhook_delivery_state
             WHERE event_id = $1 AND compiled_delivery_id = $2
             FOR UPDATE",
            &[&locked_state.event_id, &locked_state.compiled_delivery_id],
        )
        .await
        .expect("admin locks eligible delivery state row FOR UPDATE");
    lock_tx
        .query_one(
            "SELECT 1
             FROM registry_internal.registry_outbox
             WHERE event_id = $1
             FOR UPDATE",
            &[&locked_outbox.event_id],
        )
        .await
        .expect("admin locks eligible outbox row FOR UPDATE");

    let first_pass = tokio::time::timeout(Duration::from_secs(30), fixture.prune_via_service())
        .await
        .expect("prune_terminal_for_test must skip locked rows instead of waiting");
    assert_eq!(first_pass, (1, false));
    fixture.assert_pruned(&[&unlocked]).await;
    fixture
        .assert_retained(&[&locked_state, &locked_outbox])
        .await;

    lock_tx.rollback().await.expect("admin releases row locks");
    drop(locker);
    locker_task.abort();

    let second_pass = tokio::time::timeout(Duration::from_secs(30), fixture.prune_via_service())
        .await
        .expect("second pass completes promptly after lock release");
    assert_eq!(second_pass, (2, false));
    assert_eq!(fixture.hook_table_counts().await, (0, 0, 0));

    fixture.assert_preserved_state(&preserved_before).await;
    fixture.finish().await;
}

#[tokio::test]
async fn hook_retention_function_applies_day_horizons_to_dead_letter_and_discarded_metadata() {
    let fixture = RetentionFixture::start().await;

    let discarded = fixture.create_event("canary-day-discarded").await;
    assert_eq!(
        fixture
            .service
            .discard(discarded.event_id, &discarded.compiled_delivery_id, 1)
            .await,
        Ok(2)
    );
    assert!(!outbox_payload_available(&fixture.database, &discarded).await);
    assert!(
        delivery_state(&fixture.database, &discarded).await.1 == "expired",
        "discarded delivery must enter expired state"
    );

    let recent_discarded = fixture.create_event("canary-day-recent-discarded").await;
    assert_eq!(
        fixture
            .service
            .discard(
                recent_discarded.event_id,
                &recent_discarded.compiled_delivery_id,
                1,
            )
            .await,
        Ok(2)
    );

    fixture.receiver.enqueue(ResponsePlan::Break).await;
    fixture.receiver.enqueue(ResponsePlan::Break).await;
    let dead_letter = fixture.create_event("canary-day-dead-letter").await;
    assert_eq!(
        fixture.service.deliver_once().await,
        Ok(HookWorkOutcome::RetryScheduled)
    );
    wait_until_retry_is_due(&fixture.database, &dead_letter).await;
    assert_eq!(
        fixture.service.deliver_once().await,
        Ok(HookWorkOutcome::DeadLettered)
    );
    fixture
        .admin_execute(
            "UPDATE registry_internal.registry_outbox
             SET created_at = created_at - interval '8 days',
                 payload_expires_at = payload_expires_at - interval '8 days'
             WHERE event_id = $1",
            &[&dead_letter.event_id],
        )
        .await;
    fixture
        .admin_execute(
            "UPDATE registry_internal.registry_webhook_delivery_state
             SET dead_lettered_at = dead_lettered_at - interval '8 days',
                 updated_at = updated_at - interval '8 days'
             WHERE event_id = $1",
            &[&dead_letter.event_id],
        )
        .await;

    // Before payload expiry completes, an old dead letter stays replayable.
    assert_eq!(
        fixture.prune_via_service().await,
        (0, false),
        "old dead letter remains replayable until real payload expiry completes"
    );
    assert!(outbox_payload_available(&fixture.database, &dead_letter).await);

    // Run real expiry so expired_at is stamped today while dead_lettered_at
    // remains 8 days old.
    assert_eq!(
        fixture.service.deliver_once().await,
        Ok(HookWorkOutcome::Idle)
    );
    assert!(
        delivery_state(&fixture.database, &dead_letter).await.1 == "dead-lettered",
        "expired dead letter must remain in dead-lettered state"
    );
    assert!(!outbox_payload_available(&fixture.database, &dead_letter).await);
    let expiry_after_dead_letter: bool = fixture
        .database
        .admin
        .query_one(
            "SELECT expired_at IS NOT NULL
                    AND expired_at > dead_lettered_at + interval '7 days'
             FROM registry_internal.registry_webhook_delivery_state
             WHERE event_id = $1 AND compiled_delivery_id = $2",
            &[&dead_letter.event_id, &dead_letter.compiled_delivery_id],
        )
        .await
        .expect("administrator reads dead-letter expiry timing")
        .get(0);
    assert!(
        expiry_after_dead_letter,
        "real expiry must stamp a recent expired_at after the aged dead_lettered_at"
    );
    let terminal_outcomes = audit_outcomes(
        &fixture.database,
        &fixture.audit_profile,
        &dead_letter,
        1,
        2,
        "terminal",
    )
    .await;
    assert!(
        terminal_outcomes == ["destination-transport-unavailable", "payload-expired"],
        "dead-letter finalization and payload expiry terminal audit outcomes must match (count={})",
        terminal_outcomes.len()
    );

    let preserved_before = fixture.snapshot_preserved_state().await;

    // Dead-letter horizon starts at dead_lettered_at (8 days ago), not at the
    // recent expired_at.
    assert_eq!(fixture.prune_valid(9, 7).await, 0);
    fixture.assert_retained(&[&dead_letter]).await;
    assert_eq!(
        fixture.prune_via_service().await,
        (1, false),
        "default 7-day horizon prunes the dead letter from dead_lettered_at despite recent expired_at"
    );
    fixture.assert_pruned(&[&dead_letter]).await;
    fixture
        .assert_retained(&[&discarded, &recent_discarded])
        .await;

    // Discarded metadata ages from completed erasure (expired_at) and does not
    // wait for the original future payload_expires_at.
    fixture
        .admin_execute(
            "UPDATE registry_internal.registry_webhook_delivery_state
             SET expired_at = expired_at - interval '8 days',
                 updated_at = updated_at - interval '8 days'
             WHERE event_id = $1 AND compiled_delivery_id = $2",
            &[&discarded.event_id, &discarded.compiled_delivery_id],
        )
        .await;
    let scheduled_still_future: bool = fixture
        .database
        .admin
        .query_one(
            "SELECT payload_expires_at > transaction_timestamp()
             FROM registry_internal.registry_outbox
             WHERE event_id = $1",
            &[&discarded.event_id],
        )
        .await
        .expect("administrator reads discarded payload_expires_at")
        .get(0);
    assert!(
        scheduled_still_future,
        "discarded outbox row keeps its original future payload_expires_at"
    );

    assert_eq!(fixture.prune_valid(9, 7).await, 0);
    fixture.assert_retained(&[&discarded]).await;
    assert_eq!(
        fixture.prune_via_service().await,
        (1, false),
        "default 7-day horizon prunes aged discard without waiting for future payload_expires_at"
    );
    fixture.assert_pruned(&[&discarded]).await;
    fixture.assert_retained(&[&recent_discarded]).await;

    fixture.assert_preserved_state(&preserved_before).await;
    fixture.finish().await;
}

#[tokio::test]
async fn hook_retention_catalog_refuses_reset_search_path_drift() {
    let fixture = RetentionFixture::start().await;
    let (migration, migration_task) = fixture.database.connect_migration().await;

    let verified = fixture
        .verify_catalog(&migration)
        .await
        .expect("installed split-role catalog verifies before tampering");
    assert_eq!(verified.package_id, fixture.identity.package_id);
    assert_eq!(verified.database_id, fixture.identity.database_id);
    assert_eq!(verified.package_digest, fixture.identity.package_digest);
    assert_eq!(verified.activation_id, fixture.identity.activation_id);
    assert_eq!(
        verified.schema_fingerprint,
        fixture.identity.schema_fingerprint
    );

    migration
        .batch_execute(
            "ALTER FUNCTION registry_internal.prune_terminal_hook_deliveries(integer, integer)
                 RESET search_path",
        )
        .await
        .expect("fixture resets search_path on the hook retention function");
    let drift_error = fixture.verify_catalog(&migration).await.expect_err(
        "resetting search_path on the hook retention function must refuse the active catalog",
    );
    assert!(
        matches!(
            drift_error,
            PostgresKernelError::CatalogInvariant(_)
                | PostgresKernelError::SchemaFingerprintMismatch { .. }
        ),
        "resetting search_path must fail catalog verification, not transport or configuration: {drift_error:?}"
    );

    migration
        .batch_execute(
            "ALTER FUNCTION registry_internal.prune_terminal_hook_deliveries(integer, integer)
                 SET search_path = pg_catalog, registry_internal",
        )
        .await
        .expect("fixture restores search_path on the hook retention function");
    fixture
        .verify_catalog(&migration)
        .await
        .expect("restoring the pinned search_path restores the active catalog");

    drop(migration);
    migration_task.abort();
    fixture.finish().await;
}

/// Documents the single-role residual (`BREG-RES-02`): the product retention
/// path still prunes eligible terminal hooks through the bounded function
/// while leaving pending work intact, and the owner role retains direct table
/// `DELETE` rather than a split-role refusal boundary.
#[tokio::test]
async fn single_role_hook_retention_prunes_via_product_and_retains_owner_delete() {
    let fixture = RetentionFixture::start_single_role().await;

    let ledger_row = fixture
        .database
        .admin
        .query_one(
            "SELECT role_mode, runtime_role
             FROM registry_internal.registry_migrations
             WHERE activation_id::text = $1",
            &[&fixture.identity.activation_id],
        )
        .await
        .expect("administrator reads single-role activation ledger row");
    assert_eq!(ledger_row.get::<_, String>(0), "single");
    assert_eq!(
        ledger_row.get::<_, String>(1),
        fixture.database.migration_role.as_str()
    );

    {
        let runtime_client = fixture.runtime_client().await;
        let current_user: String = runtime_client
            .query_one("SELECT current_user", &[])
            .await
            .expect("single-role pool session reports current_user")
            .get(0);
        assert_eq!(
            current_user,
            fixture.database.migration_role.as_str(),
            "single-role product pool must connect as the migration owner"
        );
        let verified = fixture
            .verify_catalog(&**runtime_client)
            .await
            .expect("installed single-role catalog verifies");
        assert_eq!(
            verified.schema_fingerprint,
            fixture.identity.schema_fingerprint
        );
    }

    let acl = fixture
        .database
        .admin
        .query_one(
            "SELECT
                 pg_catalog.has_table_privilege($1, 'registry_internal.registry_outbox', 'DELETE'),
                 pg_catalog.has_table_privilege($1, 'registry_internal.registry_webhook_deliveries', 'DELETE'),
                 pg_catalog.has_table_privilege($1, 'registry_internal.registry_webhook_delivery_state', 'DELETE'),
                 pg_catalog.has_function_privilege(
                     $1,
                     'registry_internal.prune_terminal_hook_deliveries(integer, integer)',
                     'EXECUTE'
                 ),
                 pg_catalog.has_function_privilege(
                     'public',
                     'registry_internal.prune_terminal_hook_deliveries(integer, integer)',
                     'EXECUTE'
                 )",
            &[&fixture.database.migration_role.as_str()],
        )
        .await
        .expect("administrator inspects single-role hook retention privileges");
    assert_eq!(
        (
            acl.get::<_, bool>(0),
            acl.get::<_, bool>(1),
            acl.get::<_, bool>(2),
            acl.get::<_, bool>(3),
            acl.get::<_, bool>(4),
        ),
        (true, true, true, true, false),
        "BREG-RES-02: single-role owner keeps table DELETE and function EXECUTE without PUBLIC EXECUTE"
    );

    let old_delivered = fixture
        .create_aged_delivered("canary-single-old-delivered", 10)
        .await;
    let pending = fixture.create_event("canary-single-pending").await;
    fixture
        .admin_execute(
            "UPDATE registry_internal.registry_webhook_delivery_state
             SET next_attempt_at = transaction_timestamp() + interval '1 day'
             WHERE event_id = $1",
            &[&pending.event_id],
        )
        .await;

    let preserved_before = fixture.snapshot_preserved_state().await;

    assert_eq!(
        fixture.prune_via_service().await,
        (1, false),
        "single-role product retention pass must prune the eligible terminal hook"
    );
    fixture.assert_pruned(&[&old_delivered]).await;
    fixture.assert_retained(&[&pending]).await;
    fixture.assert_preserved_state(&preserved_before).await;

    // BREG-RES-02 residual evidence: in single-role mode the owner role is
    // also the runtime role, so direct DELETE remains available on the hook
    // tables. Roll back immediately so the synthetic pending row is untouched.
    let mut runtime_client = fixture.runtime_client().await;
    let tx = runtime_client
        .transaction()
        .await
        .expect("single-role rollback transaction starts");
    for table in [
        "registry_webhook_delivery_state",
        "registry_webhook_deliveries",
        "registry_outbox",
    ] {
        let deleted = tx
            .execute(
                &format!("DELETE FROM registry_internal.{table} WHERE event_id = $1"),
                &[&pending.event_id],
            )
            .await
            .expect("BREG-RES-02: single-role owner retains direct DELETE on hook tables");
        assert_eq!(
            deleted, 1,
            "BREG-RES-02: direct DELETE on {table} removes the synthetic pending row inside the rollback probe"
        );
    }
    tx.rollback()
        .await
        .expect("single-role direct DELETE probe rolls back cleanly");
    drop(runtime_client);

    fixture.assert_retained(&[&pending]).await;
    fixture.assert_preserved_state(&preserved_before).await;
    fixture.finish().await;
}
