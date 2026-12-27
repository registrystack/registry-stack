// SPDX-License-Identifier: Apache-2.0

//! Each destination is sent to by its own loop, so an address that never
//! answers delays only itself. These journeys run the real worker.

use super::*;
use std::sync::Mutex as StdMutex;
use tokio::sync::watch;
use tokio::task::JoinHandle;

/// How the receiver treats one destination's requests.
#[derive(Clone, Copy)]
enum Answer {
    Accept,
    /// Read the request, and answer only once [`LoopbackReceiver::release`]
    /// was called. Until then the destination is silent.
    Held,
}

/// The longest attempt a deployment may allow. Twenty held requests keep a
/// destination silent for well over the limits these tests wait for.
const SILENT_ATTEMPT_MS: u32 = 5_000;

/// The destination and event of each request, in the order they arrived.
type Arrivals = Arc<StdMutex<Vec<(String, Uuid, ReceivedRequest)>>>;

/// A plain HTTP receiver. The path names the destination.
struct LoopbackReceiver {
    port: u16,
    arrivals: Arrivals,
    released: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl LoopbackReceiver {
    async fn start(answers: &[(&str, Answer)]) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let arrivals = Arrivals::default();
        let seen = Arc::clone(&arrivals);
        let (released, release) = watch::channel(false);
        let answers: BTreeMap<String, Answer> = answers
            .iter()
            .map(|(id, answer)| ((*id).to_owned(), *answer))
            .collect();
        let task = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let (answers, seen) = (answers.clone(), Arc::clone(&seen));
                let mut release = release.clone();
                tokio::spawn(async move {
                    let Ok(request) = read_request(&mut stream).await else {
                        return;
                    };
                    let destination = request.target.trim_start_matches('/').to_owned();
                    let event = Uuid::parse_str(header(&request, "webhook-id")).unwrap();
                    seen.lock()
                        .unwrap()
                        .push((destination.clone(), event, request));
                    match answers[&destination] {
                        Answer::Accept => {}
                        Answer::Held => {
                            if release.wait_for(|released| *released).await.is_err() {
                                return;
                            }
                        }
                    }
                    let _ = stream
                        .write_all(b"HTTP/1.1 204 No Content\r\nconnection: close\r\n\r\n")
                        .await;
                });
            }
        });
        Self {
            port,
            arrivals,
            released,
            task,
        }
    }

    /// Answer the held requests, and every later one at once.
    fn release(&self) {
        self.released.send_replace(true);
    }

    fn arrivals(&self, destination: &str) -> Vec<Uuid> {
        let arrivals = self.arrivals.lock().unwrap();
        arrivals
            .iter()
            .filter(|(id, _, _)| id == destination)
            .map(|(_, event, _)| *event)
            .collect()
    }

    /// Check that every request at `destination` carries its own signature.
    fn verify_signatures(&self, destination: &str, key: &[u8]) {
        let arrivals = self.arrivals.lock().unwrap();
        for (_, _, request) in arrivals.iter().filter(|(id, _, _)| id == destination) {
            verify_request(request, key);
        }
    }
}

/// A hook of the test register and the destination it sends to. One without a
/// destination runs inside the registry.
type Hook = (String, Option<String>);

fn compile_hooks(hooks: &[Hook]) -> CompiledRegistry {
    let mut project: Value = serde_json::from_slice(WEBHOOK_PROJECT).unwrap();
    let declared = &mut project["recordTypes"]["case"]["hooks"];
    let template = declared[0].clone();
    *declared = hooks
        .iter()
        .map(|(id, destination)| {
            let mut hook = template.clone();
            hook["id"] = json!(id);
            match destination {
                Some(destination) => hook["handler"]["destinationId"] = json!(destination),
                None => {
                    hook["handler"] = json!({
                        "type": "rhai",
                        "script": "hooks/case-created.rhai",
                        "abi": "registry.hook-handler/v1",
                    });
                }
            }
            hook
        })
        .collect();
    let assets: Vec<_> = hooks
        .iter()
        .find(|(_, destination)| destination.is_none())
        .map(|_| ModuleAssetSource {
            module: None,
            path: "hooks/case-created.rhai".to_owned(),
            bytes: LOCAL_HOOK_SCRIPT.to_vec(),
        })
        .into_iter()
        .collect();
    let project = parse_project_json(&serde_json::to_vec(&project).unwrap()).unwrap();
    compile_project_with_assets(&project, &[], &assets, CompileProfile::Production).unwrap()
}

/// One register whose every new record is sent to each of `destinations`.
struct Register {
    database: TestDatabase,
    compiled: CompiledRegistry,
    identity: ExpectedRegistryIdentity,
    destinations: Arc<ActivatedEventDestinationRegistry>,
    receiver: LoopbackReceiver,
    /// Every destination the receiver answers for, in the order of its keys.
    names: Vec<String>,
    timeout_ms: u32,
    files: DestinationFixture,
}

/// Events that are due at the same time arrive in no promised order.
fn sorted(mut events: Vec<Uuid>) -> Vec<Uuid> {
    events.sort_unstable();
    events
}

fn signing_key(index: usize) -> [u8; 32] {
    [u8::try_from(index).unwrap() + 1; 32]
}

/// The runtime file must name exactly the destinations the package sends to.
fn activate_destinations(
    files: &DestinationFixture,
    compiled: &CompiledRegistry,
    names: &[String],
    port: u16,
    timeout_ms: u32,
) -> ActivatedEventDestinationRegistry {
    let mut hooks = String::from("destinations:\n  hooks:\n");
    for id in names.iter().filter(|id| {
        let deliveries = &compiled.event_deliveries().deliveries;
        deliveries
            .iter()
            .any(|delivery| delivery.destination_id.as_ref() == Some(id))
    }) {
        hooks.push_str(&format!(
            "    {id}:
      origin: http://127.0.0.1:{port}/
      path: /{id}
      networkProfile: loopback-http
      dnsFamily: dual-stack-strict
      allowedPrivateCidrs: []
      hmacSha256KeyRef: secret:file/key-{id}
      classificationCeiling: restricted
      deliveryCeilings:
        attemptTimeoutMilliseconds: {timeout_ms}
",
        ));
    }
    parse_runtime_config(
        &files.runtime_config(&hooks),
        registry_platform_config::DeclaredPosture {
            posture: registry_platform_config::Posture::Development,
            source: registry_platform_config::PostureSource::Flag,
        },
    )
    .unwrap()
    .activate_event_destinations(compiled)
    .unwrap()
}

struct RunningWorker {
    stop: watch::Sender<bool>,
    task: JoinHandle<()>,
    pool: registry_breg::postgres::RuntimePool,
}

impl RunningWorker {
    fn signal_stop(&self) {
        self.stop.send(true).unwrap();
    }

    async fn stop(self) {
        self.signal_stop();
        self.finish().await;
    }

    async fn finish(self) {
        tokio::time::timeout(Duration::from_secs(30), self.task)
            .await
            .expect("every delivery loop observes the stop signal")
            .expect("no delivery loop panicked");
    }
}

impl Register {
    async fn start(pool_size: usize, timeout_ms: u32, destinations: &[(&str, Answer)]) -> Self {
        let hooks: Vec<Hook> = destinations
            .iter()
            .map(|(id, _)| (format!("created-{id}"), Some((*id).to_owned())))
            .collect();
        Self::start_with_hooks(pool_size, timeout_ms, destinations, &hooks).await
    }

    async fn start_with_hooks(
        pool_size: usize,
        timeout_ms: u32,
        destinations: &[(&str, Answer)],
        hooks: &[Hook],
    ) -> Self {
        let receiver = LoopbackReceiver::start(destinations).await;
        let names: Vec<String> = destinations
            .iter()
            .map(|(id, _)| (*id).to_owned())
            .collect();
        let compiled = compile_hooks(hooks);

        let database = TestDatabase::create(pool_size).await;
        let (migration, migration_task) = database.connect_migration().await;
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

        // Only the secrets and the runtime file are used from this fixture.
        let unused = HttpsReceiver::start().await;
        let files = DestinationFixture::new(&unused);
        unused.stop().await;
        for (index, id) in names.iter().enumerate() {
            write_secret(
                &files.secret_root.join(format!("key-{id}")),
                &signing_key(index),
            );
        }
        let destinations =
            activate_destinations(&files, &compiled, &names, receiver.port, timeout_ms);
        Self {
            database,
            compiled,
            identity,
            destinations: Arc::new(destinations),
            receiver,
            names,
            timeout_ms,
            files,
        }
    }

    /// Activate a package whose hooks are `hooks`, as an operator does with
    /// events still waiting.
    async fn activate(&mut self, hooks: &[Hook]) {
        self.compiled = compile_hooks(hooks);
        self.destinations = Arc::new(activate_destinations(
            &self.files,
            &self.compiled,
            &self.names,
            self.receiver.port,
            self.timeout_ms,
        ));
        self.identity.package_digest = SUCCESSOR_PACKAGE_REVISION.to_owned();
        self.identity.activation_id =
            registry_breg::postgres::test_activation_id(SUCCESSOR_PACKAGE_REVISION);
        self.database
            .admin
            .execute(
                "UPDATE registry_internal.registry_state
                    SET active_package_digest = $1, active_activation_id = $2::text::uuid
                  WHERE singleton",
                &[&self.identity.package_digest, &self.identity.activation_id],
            )
            .await
            .unwrap();
    }

    fn lock_key() -> RegistryLockKey {
        RegistryLockKey::derive("webhook-delivery-registry")
            .unwrap()
            .for_posture(registry_platform_config::Posture::Development)
    }

    fn audit(&self) -> registry_breg::audit::RegistryAudit {
        self.database
            .audit(AuditProfile::production_from_secret_bytes(vec![0x7e; 32].into()).unwrap())
    }

    /// Save `count` records and return their events for `destination`, oldest
    /// first.
    async fn save(&self, key: &str, count: usize, destination: &str) -> Vec<Uuid> {
        let coordinator = MutationTransaction::new_with_event_destinations(
            Self::lock_key(),
            Duration::from_secs(2),
            self.identity.clone(),
            "webhook-delivery-instance",
            self.audit(),
            Some(Arc::clone(&self.destinations)),
        );
        let plan = MutationPlan::from_compiled(&self.compiled, "records.case.create").unwrap();
        let claims = mutation_claims(&self.compiled);
        let pool = self.database.runtime_config.build_pool().unwrap();
        let mut client = pool.get_for_test().await.unwrap();
        for index in 0..count {
            save_record(
                &coordinator,
                &mut client,
                &plan,
                &claims,
                &format!("{key}-{index}"),
                key,
            )
            .await;
        }
        let rows = self
            .database
            .admin
            .query(
                "SELECT event_id FROM registry_internal.registry_webhook_deliveries
                   JOIN registry_internal.registry_outbox USING (event_id)
                  WHERE logical_destination_id = $1 ORDER BY outbox_id DESC LIMIT $2",
                &[&destination, &i64::try_from(count).unwrap()],
            )
            .await
            .unwrap();
        rows.iter().rev().map(|row| row.get(0)).collect()
    }

    /// Leave `count` due events waiting for `destination`, as copies of one
    /// saved event, each with thirteen attempts behind it.
    async fn save_backlog(&self, count: i32, destination: &str) {
        let event = self.save("backlog", 1, destination).await[0];
        self.database
            .admin
            .batch_execute(&format!(
                "CREATE TEMP TABLE copied AS
                 SELECT number, gen_random_uuid() AS event_id
                   FROM generate_series(1, {count}) AS number;
                 INSERT INTO registry_internal.registry_outbox
                     (event_id, event_type, trigger, entity_id, record_reference, record_revision,
                      application_reference, package_revision, schema_fingerprint, payload,
                      payload_expires_at, created_at)
                 SELECT copied.event_id, event_type, trigger, entity_id, record_reference,
                        record_revision, application_reference, package_revision,
                        schema_fingerprint,
                        convert_to(replace(convert_from(payload, 'UTF8'), '{event}',
                                           copied.event_id::text), 'UTF8'),
                        payload_expires_at, created_at
                   FROM registry_internal.registry_outbox AS saved, copied
                  WHERE saved.event_id = '{event}';
                 INSERT INTO registry_internal.registry_webhook_deliveries
                 SELECT (jsonb_populate_record(saved, jsonb_build_object(
                             'event_id', copied.event_id,
                             'payload_digest', sha256(outbox.payload)))).*
                   FROM registry_internal.registry_webhook_deliveries AS saved, copied
                   JOIN registry_internal.registry_outbox AS outbox USING (event_id)
                  WHERE saved.event_id = '{event}';
                 INSERT INTO registry_internal.registry_webhook_delivery_state
                     (event_id, compiled_delivery_id, generation, state, attempt, next_attempt_at)
                 SELECT copied.event_id, saved.compiled_delivery_id, 1, 'pending', 13,
                        transaction_timestamp() - ({count} - number) * interval '10 milliseconds'
                   FROM registry_internal.registry_webhook_deliveries AS saved, copied
                  WHERE saved.event_id = '{event}';
                 DROP TABLE copied;"
            ))
            .await
            .unwrap();
    }

    fn work(&self) -> RunningWorker {
        self.work_with_lock_timeout(Duration::from_secs(2))
    }

    fn work_with_lock_timeout(&self, lock_timeout: Duration) -> RunningWorker {
        let pool = self.database.runtime_config.build_pool().unwrap();
        let service = HookDeliveryService::new(
            pool.clone(),
            Arc::clone(&self.destinations),
            hook_handlers(&self.compiled, &self.identity.activation_id),
            Arc::new(self.compiled.clone()),
            self.identity.clone(),
            "webhook-delivery-instance",
            Self::lock_key(),
            lock_timeout,
            self.audit(),
        );
        let (stop, stopped) = watch::channel(false);
        RunningWorker {
            stop,
            task: tokio::spawn(HookWorker::new(service).run(stopped)),
            pool,
        }
    }

    /// How many of `destination`'s deliveries are in `state`.
    async fn count(&self, destination: &str, state: &str) -> i64 {
        self.database
            .admin
            .query_one(
                "SELECT count(*) FROM registry_internal.registry_webhook_delivery_state AS state
                   JOIN registry_internal.registry_webhook_deliveries AS delivery
                     USING (event_id, compiled_delivery_id)
                  WHERE logical_destination_id = $1 AND state.state = $2",
                &[&destination, &state],
            )
            .await
            .unwrap()
            .get(0)
    }

    /// How many deliveries of hooks inside the registry are done.
    async fn local_delivered(&self) -> i64 {
        self.database
            .admin
            .query_one(
                "SELECT count(*) FROM registry_internal.registry_webhook_delivery_state AS state
                   JOIN registry_internal.registry_webhook_deliveries AS delivery
                     USING (event_id, compiled_delivery_id)
                  WHERE handler_kind = 'rhai' AND state.state = 'delivered'",
                &[],
            )
            .await
            .unwrap()
            .get(0)
    }

    /// Give the waiting events of `destination` to a hook that the active
    /// package no longer declares, ahead of everything else that is due.
    async fn retire_hook_of(&self, destination: &str) {
        self.database
            .admin
            .batch_execute(&format!(
                "BEGIN;
                 SET LOCAL session_replication_role = 'replica';
                 UPDATE registry_internal.registry_webhook_delivery_state AS state
                    SET compiled_delivery_id = 'events.case.retired.webhook',
                        next_attempt_at = transaction_timestamp() - interval '1 hour'
                   FROM registry_internal.registry_webhook_deliveries AS delivery
                  WHERE delivery.event_id = state.event_id
                    AND delivery.compiled_delivery_id = state.compiled_delivery_id
                    AND logical_destination_id = '{destination}';
                 UPDATE registry_internal.registry_webhook_deliveries
                    SET compiled_delivery_id = 'events.case.retired.webhook'
                  WHERE logical_destination_id = '{destination}';
                 COMMIT;"
            ))
            .await
            .unwrap();
    }

    async fn wait_for(&self, destination: &str, state: &str, count: i64, limit: Duration) {
        let deadline = tokio::time::Instant::now() + limit;
        while self.count(destination, state).await != count {
            assert!(
                tokio::time::Instant::now() < deadline,
                "{destination} did not reach {count} {state} deliveries within {limit:?}"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    async fn end(self) {
        self.receiver.task.abort();
        self.database.cleanup().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_silent_destination_does_not_delay_a_healthy_one() {
    let register = Register::start(
        4,
        SILENT_ATTEMPT_MS,
        &[("silent", Answer::Held), ("healthy", Answer::Accept)],
    )
    .await;
    register.save("waiting", 20, "silent").await;
    let worker = register.work();
    register
        .wait_for("healthy", "delivered", 20, Duration::from_secs(30))
        .await;
    // Nothing is left for the healthy destination, so its loop is idle when
    // the next event is saved behind some eighteen waiting timeouts.
    tokio::time::sleep(Duration::from_secs(1)).await;
    let event = register.save("new", 1, "healthy").await[0];
    register
        .wait_for("healthy", "delivered", 21, Duration::from_secs(30))
        .await;
    assert_eq!(register.receiver.arrivals("healthy").last(), Some(&event));
    assert_eq!(register.count("silent", "delivered").await, 0);
    worker.signal_stop();
    register.receiver.release();
    worker.finish().await;
    register.end().await;
}

/// The bulk import that leaves this backlog runs before PostgreSQL has any
/// statistics for it, so a claim must not depend on them to find its row.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_large_backlog_for_a_silent_destination_delays_no_other() {
    let names: Vec<String> = (0..11).map(|index| format!("healthy-{index}")).collect();
    let mut destinations: Vec<_> = names
        .iter()
        .map(|id| (id.as_str(), Answer::Accept))
        .collect();
    destinations.push(("silent", Answer::Held));
    let register = Register::start(4, SILENT_ATTEMPT_MS, &destinations).await;
    register.save_backlog(100_000, "silent").await;
    let worker = register.work();
    for (saved, key) in (2..).zip(["first", "second", "third"]) {
        register.save(key, 1, "silent").await;
        for id in &names {
            // The pages a claim reads are bounded in registry-platform-hooks,
            // so this limit only has to be far below the backlog's own.
            register
                .wait_for(id, "delivered", saved, Duration::from_secs(30))
                .await;
        }
    }
    assert!(!register.receiver.arrivals("silent").is_empty());
    worker.signal_stop();
    register.receiver.release();
    worker.finish().await;
    register.end().await;
}

/// Every loop's claim stops at one table lock. The loops may then hold only
/// their share of the pool, so a request still gets a connection at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn more_destinations_than_connections_leave_the_pool_to_requests() {
    let names: Vec<String> = (0..12).map(|index| format!("receiver-{index}")).collect();
    let destinations: Vec<_> = names
        .iter()
        .map(|id| (id.as_str(), Answer::Accept))
        .collect();
    let register = Register::start(4, 1_000, &destinations).await;
    register.save("event", 3, "receiver-0").await;
    let admin = &register.database.admin;
    admin
        .batch_execute(
            "BEGIN;
             LOCK TABLE registry_internal.registry_webhook_delivery_state
               IN ACCESS EXCLUSIVE MODE",
        )
        .await
        .unwrap();
    // No loop gives up its connection because its wait for the lock timed out.
    let worker = register.work_with_lock_timeout(Duration::from_secs(30));
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    while admin
        .query_one("SELECT count(*) FROM pg_locks WHERE NOT granted", &[])
        .await
        .unwrap()
        .get::<_, i64>(0)
        < 2
    {
        assert!(
            tokio::time::Instant::now() < deadline,
            "the delivery loops reach the locked table"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    let client = tokio::time::timeout(Duration::from_secs(5), worker.pool.get_for_test())
        .await
        .expect("a request waits for no delivery loop")
        .expect("a request gets a connection");
    drop(client);
    admin.batch_execute("ROLLBACK").await.unwrap();

    for (id, _) in &destinations {
        register
            .wait_for(id, "delivered", 3, Duration::from_secs(15))
            .await;
    }
    worker.stop().await;
    register.end().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn events_for_one_destination_arrive_in_the_order_they_were_saved() {
    let register = Register::start(
        4,
        1_000,
        &[("first", Answer::Accept), ("second", Answer::Accept)],
    )
    .await;
    let first = register.save("event", 15, "first").await;
    let second = register
        .database
        .admin
        .query(
            "SELECT event_id FROM registry_internal.registry_webhook_deliveries
               JOIN registry_internal.registry_outbox USING (event_id)
              WHERE logical_destination_id = 'second' ORDER BY outbox_id",
            &[],
        )
        .await
        .unwrap();
    let second: Vec<Uuid> = second.iter().map(|row| row.get(0)).collect();
    let worker = register.work();
    for destination in ["first", "second"] {
        register
            .wait_for(destination, "delivered", 15, Duration::from_secs(15))
            .await;
    }
    worker.stop().await;
    assert_eq!(register.receiver.arrivals("first"), first);
    assert_eq!(register.receiver.arrivals("second"), second);
    register.end().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stop_lets_every_loop_finish_its_attempt_and_take_no_other() {
    let register = Register::start(
        4,
        SILENT_ATTEMPT_MS,
        &[("first", Answer::Held), ("second", Answer::Held)],
    )
    .await;
    register.save("event", 3, "first").await;
    let worker = register.work();
    // Neither receiver has answered when both requests are there.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    while ["first", "second"]
        .iter()
        .any(|id| register.receiver.arrivals(id).is_empty())
    {
        assert!(
            tokio::time::Instant::now() < deadline,
            "both loops send at the same time"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    worker.signal_stop();
    register.receiver.release();
    worker.finish().await;
    for destination in ["first", "second"] {
        assert_eq!(register.receiver.arrivals(destination).len(), 1);
        assert_eq!(register.count(destination, "delivered").await, 1);
        assert_eq!(register.count(destination, "leased").await, 0);
        assert_eq!(register.count(destination, "pending").await, 2);
    }
    register.end().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_processes_send_each_event_once() {
    let register = Register::start(
        4,
        1_000,
        &[("first", Answer::Accept), ("second", Answer::Accept)],
    )
    .await;
    register.save("event", 40, "first").await;
    let workers = [register.work(), register.work()];
    for destination in ["first", "second"] {
        register
            .wait_for(destination, "delivered", 40, Duration::from_secs(20))
            .await;
    }
    for worker in workers {
        worker.stop().await;
    }
    for destination in ["first", "second"] {
        let arrivals = register.receiver.arrivals(destination);
        assert_eq!(arrivals.len(), 40);
        assert_eq!(arrivals.into_iter().collect::<BTreeSet<_>>().len(), 40);
    }
    register.end().await;
}

/// Startup refuses a removed destination while its events wait. An event that
/// still gets past that check keeps its place at the head of its hook's queue.
/// It is sent nowhere, spends no attempt, and the hook's next event passes it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_event_for_a_removed_destination_waits_and_does_not_hold_up_the_next() {
    let register = Register::start(4, 1_000, &[("kept", Answer::Accept)]).await;
    register.save("event", 1, "kept").await;
    register
        .database
        .admin
        .batch_execute(
            "UPDATE registry_internal.registry_webhook_deliveries
                SET logical_destination_id = 'removed';
             UPDATE registry_internal.registry_webhook_delivery_state
                SET attempt = 99,
                    next_attempt_at = transaction_timestamp() - interval '1 hour'",
        )
        .await
        .unwrap();
    let next = register.save("next", 1, "kept").await;
    let worker = register.work();
    register
        .wait_for("kept", "delivered", 1, Duration::from_secs(30))
        .await;
    worker.stop().await;
    assert_eq!(register.receiver.arrivals("kept"), next);
    assert_eq!(register.count("removed", "pending").await, 1);
    let attempt: i16 = register
        .database
        .admin
        .query_one(
            "SELECT attempt FROM registry_internal.registry_webhook_delivery_state
              WHERE state = 'pending'",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(attempt, 99, "a blocked delivery spends no attempt");
    register.end().await;
}

/// A hook the active package no longer declares has no destination loop, so
/// the remaining loop finds its queue among those of the declared hooks.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_event_of_a_retired_hook_is_still_sent() {
    let register = Register::start(
        4,
        1_000,
        &[("first", Answer::Accept), ("silent", Answer::Held)],
    )
    .await;
    let events = register.save("event", 2, "first").await;
    register.retire_hook_of("first").await;
    let worker = register.work();
    register
        .wait_for("first", "delivered", 2, Duration::from_secs(30))
        .await;
    worker.stop().await;
    assert_eq!(sorted(register.receiver.arrivals("first")), sorted(events));
    register.end().await;
}

/// A retired hook whose receiver never answers holds up neither the hooks that
/// run inside the registry nor their next event after they were idle.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_retired_hook_with_a_silent_receiver_does_not_delay_local_hooks() {
    let register = Register::start_with_hooks(
        4,
        SILENT_ATTEMPT_MS,
        &[("silent", Answer::Held)],
        &[
            ("created-silent".to_owned(), Some("silent".to_owned())),
            ("created-local".to_owned(), None),
        ],
    )
    .await;
    register.save("waiting", 20, "silent").await;
    register.retire_hook_of("silent").await;
    let worker = register.work();
    for (delivered, key) in [(20, None), (21, Some("after-idle"))] {
        if let Some(key) = key {
            tokio::time::sleep(Duration::from_secs(1)).await;
            register.save(key, 1, "silent").await;
        }
        let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
        while register.local_delivered().await != delivered {
            assert!(
                tokio::time::Instant::now() < deadline,
                "local hooks finish before the retired hook's twenty timeouts"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
    assert!(!register.receiver.arrivals("silent").is_empty());
    worker.signal_stop();
    register.receiver.release();
    worker.finish().await;
    register.end().await;
}

/// An event saved before its hook moved belongs to the receiver it was saved
/// for: the new receiver gets later events only, each signed with its own key.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_moved_hook_sends_its_waiting_event_to_the_old_destination_only() {
    let hook = |id: &str, destination: &str| (id.to_owned(), Some(destination.to_owned()));
    let mut register = Register::start_with_hooks(
        4,
        1_000,
        &[("old", Answer::Accept), ("new", Answer::Accept)],
        &[hook("moved", "old"), hook("stays", "old")],
    )
    .await;
    // Each of the two hooks gets an event of its own.
    let waiting = register.save("before-move", 1, "old").await[0];
    register
        .activate(&[hook("moved", "new"), hook("stays", "old")])
        .await;
    let worker = register.work();
    register
        .wait_for("old", "delivered", 2, Duration::from_secs(30))
        .await;
    assert_eq!(register.receiver.arrivals("new"), Vec::<Uuid>::new());
    let old = register.receiver.arrivals("old");
    assert_eq!(old.len(), 2);
    assert!(old.contains(&waiting));

    let new = register.save("after-move", 1, "new").await;
    register
        .wait_for("new", "delivered", 1, Duration::from_secs(30))
        .await;
    register
        .wait_for("old", "delivered", 3, Duration::from_secs(30))
        .await;
    worker.stop().await;
    assert_eq!(register.receiver.arrivals("new"), new);
    assert_eq!(register.receiver.arrivals("old").len(), 3);
    register.receiver.verify_signatures("old", &signing_key(0));
    register.receiver.verify_signatures("new", &signing_key(1));
    register.end().await;
}
