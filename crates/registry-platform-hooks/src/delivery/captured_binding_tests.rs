// SPDX-License-Identifier: Apache-2.0

//! What a deployment change does to URL deliveries captured before it, over a
//! real PostgreSQL database and real loopback receivers.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use registry_platform_config::{SecretProvider, SecretResolver};
use serde_json::json;
use tokio_postgres::Transaction;
use uuid::Uuid;

use super::service::tests::{
    connect_test_database, stored_envelope, DirectClient, RecordedAudit, UnusedHandler,
    STORED_DATA_SCHEMA, STORED_SOURCE,
};
use super::*;
use crate::envelope::EnvelopeLimits;
use crate::{delivery_schema, HookHandlerKind};

const BINDING_SCHEMA: &str = "registry.test-hook-destinations/v1";
const DELIVERY_ID: &str = "events.permit.granted.webhook";
const REVISION: &str = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const FINGERPRINT: &str = "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

/// A loopback receiver that acknowledges every request and counts them.
struct Receiver {
    url: String,
    requests: Arc<AtomicUsize>,
}

impl Receiver {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind the receiver");
        let url = format!("http://{}/hooks", listener.local_addr().expect("address"));
        let requests = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&requests);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = stream.expect("accept a delivery");
                counted.fetch_add(1, Ordering::SeqCst);
                let mut request = Vec::new();
                let mut chunk = [0_u8; 4096];
                while !request_is_complete(&request) {
                    let read = stream.read(&mut chunk).expect("read the delivery");
                    assert_ne!(read, 0, "the sender closed before its request was whole");
                    request.extend_from_slice(&chunk[..read]);
                }
                stream
                    .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\nconnection: close\r\n\r\n")
                    .expect("acknowledge the delivery");
            }
        });
        Self { url, requests }
    }

    fn count(&self) -> usize {
        self.requests.load(Ordering::SeqCst)
    }
}

fn request_is_complete(request: &[u8]) -> bool {
    let Some(end) = request.windows(4).position(|window| window == b"\r\n\r\n") else {
        return false;
    };
    let head = std::str::from_utf8(&request[..end])
        .expect("request head")
        .to_ascii_lowercase();
    let length: usize = head
        .lines()
        .find_map(|line| line.strip_prefix("content-length:"))
        .expect("content length")
        .trim()
        .parse()
        .expect("content length value");
    request.len() >= end + 4 + length
}

/// One destination as an operator writes it.
#[derive(Clone)]
struct Written {
    url: String,
    key: &'static str,
    timeout: u32,
    attempts: u8,
}

impl Written {
    fn new(receiver: &Receiver) -> Self {
        Self {
            url: receiver.url.clone(),
            key: "events-key",
            timeout: 5_000,
            attempts: 3,
        }
    }
}

type Destinations = BTreeMap<String, SharedUrlDestination>;

fn activate(written: &[(&str, Written)]) -> Destinations {
    let directory = tempfile::tempdir().expect("secret directory");
    for (index, name) in ["events-key", "other-key", "mirror-key"]
        .into_iter()
        .enumerate()
    {
        let path = directory.path().join(name);
        std::fs::write(&path, [u8::try_from(index).expect("small"); 32]).expect("write key");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
            .expect("restrict key");
    }
    let configured = written
        .iter()
        .map(|(id, written)| {
            let config = serde_json::from_value(json!({
                "url": written.url,
                "hmacSha256KeyRef": format!("secret:file/{}", written.key),
                "attemptTimeoutMilliseconds": written.timeout,
                "maximumAttempts": written.attempts,
            }))
            .expect("the destination reads");
            ((*id).to_owned(), config)
        })
        .collect();
    let secrets =
        SecretResolver::new([SecretProvider::File], directory.path()).expect("secret resolver");
    activate_url_hook_destinations(
        BINDING_SCHEMA,
        &configured,
        &secrets,
        64 * 1024,
        registry_platform_httputil::PeerPolicy::RefuseDevelopmentPeer,
    )
    .expect("the destinations activate")
    .bindings
    .into_iter()
    .map(|(id, destination)| (id, SharedUrlDestination(destination)))
    .collect()
}

#[derive(Clone)]
struct UrlSeams {
    url: String,
    destinations: Arc<Mutex<Destinations>>,
    /// The destinations that take over once an attempt is audited, which is
    /// after its claim and before its send.
    after_claim: Arc<Mutex<Option<Destinations>>>,
    audit: Arc<Mutex<Vec<(Uuid, RecordedAudit)>>>,
}

#[async_trait::async_trait]
impl DeliverySeams for UrlSeams {
    type Destination = SharedUrlDestination;
    type Handler = UnusedHandler;

    async fn connection(&self) -> Result<DeliveryConnection, DeliveryError> {
        Ok(Box::new(DirectClient(
            connect_test_database(&self.url).await,
        )))
    }

    async fn verify_transaction(
        &self,
        _transaction: &Transaction<'_>,
    ) -> Result<(), DeliveryError> {
        Ok(())
    }

    fn destination(&self, logical_destination_id: &str) -> Option<Self::Destination> {
        self.destinations
            .lock()
            .expect("destinations lock")
            .get(logical_destination_id)
            .cloned()
    }

    fn handler(&self, _binding: HookHandlerBinding<'_>) -> Option<Self::Handler> {
        None
    }

    async fn record_audit(&self, record: DeliveryAuditRecord<'_>) -> Result<(), DeliveryError> {
        self.audit.lock().expect("audit lock").push((
            record.event_id,
            (record.phase, record.outcome, record.disposition),
        ));
        if let Some(next) = self.after_claim.lock().expect("next lock").take() {
            *self.destinations.lock().expect("destinations lock") = next;
        }
        Ok(())
    }

    fn operational_event(&self, event: DeliveryOperationalEvent) {
        panic!("a retained delivery raised {event:?}");
    }

    fn iteration_succeeded(&self) {}

    async fn apply_proposal(
        &self,
        _application: ProposalApplication<'_>,
    ) -> Result<ProposalOutcome, DeliveryError> {
        Err(DeliveryError::Unavailable)
    }

    async fn recover_proposal_receipt(
        &self,
        _recovery: ProposalReceiptRecovery<'_>,
    ) -> Result<Option<ProposalOutcome>, DeliveryError> {
        Ok(None)
    }

    async fn recover_proposal_receipt_in_transaction(
        &self,
        _transaction: &Transaction<'_>,
        _recovery: ProposalReceiptRecovery<'_>,
    ) -> Result<Option<ProposalOutcome>, DeliveryError> {
        Ok(None)
    }
}

/// One product database with URL deliveries retained in it.
struct Retained {
    url: String,
    schema: &'static str,
    client: tokio_postgres::Client,
    audit: Arc<Mutex<Vec<(Uuid, RecordedAudit)>>>,
    after_claim: Arc<Mutex<Option<Destinations>>>,
}

impl Retained {
    async fn install(schema: &'static str) -> Self {
        let url = std::env::var("HOOKS_TEST_DATABASE_URL")
            .expect("HOOKS_TEST_DATABASE_URL is required for the real PostgreSQL test");
        let client = connect_test_database(&url).await;
        client
            .batch_execute(&format!(
                "DROP SCHEMA IF EXISTS {schema} CASCADE; CREATE SCHEMA {schema};"
            ))
            .await
            .expect("reset the test schema");
        delivery_schema::install(&client, schema)
            .await
            .expect("install the delivery schema");
        Self {
            url,
            schema,
            client,
            audit: Arc::default(),
            after_claim: Arc::default(),
        }
    }

    /// Capture one event for `id` the way a product does: under the digest
    /// and delivery budget of the destination that is active now.
    async fn capture(&mut self, id: &str, active: &Destinations) -> Uuid {
        let event_id = Uuid::new_v4();
        let mut envelope = stored_envelope();
        envelope.id = event_id.to_string();
        envelope.causation = crate::Causation::root(&envelope.id);
        let payload = envelope
            .to_canonical_bytes(&EnvelopeLimits::default())
            .expect("envelope bytes");
        let destination = &active[id];
        let timeout = i64::try_from(destination.attempt_timeout().as_millis()).expect("timeout");
        let attempts = i16::from(destination.maximum_attempts());
        let retry_delays = vec![1_000_i64; usize::from(destination.maximum_attempts()) - 1];
        let schema = self.schema;
        let transaction = self.client.transaction().await.expect("capture");
        transaction
            .execute(
                &format!(
                    "INSERT INTO {schema}.registry_outbox
                     (event_id, event_type, trigger, entity_id, record_reference,
                      record_revision, package_revision, schema_fingerprint, payload,
                      payload_expires_at, created_at)
                     VALUES ($1, 'permit.granted', 'test', 'permit', $2, 3, $3, $4, $5,
                             transaction_timestamp() + interval '1 day',
                             to_timestamp(1767225600.123))"
                ),
                &[
                    &event_id,
                    &"8f14e45fceea467a9cc18b2a4b9e2a1103b41d5ad4c88c8f2a0a9ac4f4c0d2b7",
                    &REVISION,
                    &FINGERPRINT,
                    &payload,
                ],
            )
            .await
            .expect("insert the outbox row");
        insert_delivery(
            &transaction,
            schema,
            event_id,
            DeliveryCapture {
                compiled_delivery_id: DELIVERY_ID,
                handler_kind: HookHandlerKind::Url,
                logical_destination_id: Some(id),
                destination_binding_digest: destination.binding_digest(),
                package_revision: REVISION,
                schema_fingerprint: FINGERPRINT,
                data_schema: STORED_DATA_SCHEMA,
                classification_ceiling: "public",
                authentication_profile: "hmac-sha256-v1",
                delivery_mode: "after-commit",
                attempt_timeout_ms: timeout,
                initial_backoff_ms: 1_000,
                maximum_backoff_ms: 1_000,
                exponential_backoff_multiplier: 2,
                maximum_attempts: attempts,
                retry_delays_ms: &retry_delays,
                maximum_payload_bytes: 65_536,
                payload: &payload,
                deployed_attempt_timeout_ms: timeout,
                deployed_maximum_attempts: attempts,
                dead_letter: "required",
                operator_replay: false,
            },
        )
        .await
        .expect("insert the delivery row");
        transaction.commit().await.expect("commit the capture");
        event_id
    }

    /// Start the delivery worker over the same database under `active`.
    fn start(&self, active: &Destinations) -> DeliveryService<UrlSeams> {
        DeliveryService::new(
            UrlSeams {
                url: self.url.clone(),
                destinations: Arc::new(Mutex::new(active.clone())),
                after_claim: Arc::clone(&self.after_claim),
                audit: Arc::clone(&self.audit),
            },
            DeliveryConfig {
                schema: self.schema.to_owned(),
                delivery_source: STORED_SOURCE.to_owned(),
            },
        )
    }

    async fn state(&self, event_id: Uuid) -> (String, i16, i64) {
        let row = self
            .client
            .query_one(
                &format!(
                    "SELECT state, attempt, generation
                       FROM {}.registry_webhook_delivery_state WHERE event_id = $1",
                    self.schema
                ),
                &[&event_id],
            )
            .await
            .expect("read the delivery state");
        (row.get(0), row.get(1), row.get(2))
    }

    fn audited(&self, event_id: Uuid) -> usize {
        self.audit
            .lock()
            .expect("audit lock")
            .iter()
            .filter(|(id, _)| *id == event_id)
            .count()
    }
}

#[tokio::test]
#[ignore = "requires a local PostgreSQL test database named by HOOKS_TEST_DATABASE_URL"]
async fn a_changed_delivery_budget_still_sends_what_was_captured_before_it() {
    let receiver = Receiver::start();
    let before = Written::new(&receiver);
    let mut retained = Retained::install("hooks_changed_budget_test").await;
    let captured = activate(&[("events", before.clone())]);
    let event = retained.capture("events", &captured).await;

    let mut after = before;
    after.timeout = 2_000;
    after.attempts = 7;
    let service = retained.start(&activate(&[("events", after)]));

    assert_eq!(service.verify_retained_bindings().await, Ok(()));
    assert_eq!(service.deliver_once().await, Ok(DeliveryOutcome::Delivered));
    assert_eq!(receiver.count(), 1);
    assert_eq!(
        retained.state(event).await,
        ("delivered".to_owned(), 1, 1),
        "the delivery is sent on its first attempt"
    );
}

#[tokio::test]
#[ignore = "requires a local PostgreSQL test database named by HOOKS_TEST_DATABASE_URL"]
async fn a_changed_recipient_blocks_its_own_deliveries_and_no_others() {
    let old = Receiver::start();
    let new = Receiver::start();
    let mirror = Receiver::start();
    let before = Written::new(&old);
    let mut mirrored = Written::new(&mirror);
    mirrored.key = "mirror-key";
    let captured = activate(&[("events", before.clone()), ("mirror", mirrored.clone())]);

    let mut moved = before.clone();
    moved.url = new.url.clone();
    let mut rekeyed = before.clone();
    rekeyed.key = "other-key";
    let changes = [
        ("another URL", vec![("events", moved)]),
        ("another key reference", vec![("events", rekeyed)]),
        ("no destination under that id", vec![]),
        (
            "another destination id for the same receiver",
            vec![("renamed", before.clone())],
        ),
    ];
    for (index, (change, mut written)) in changes.into_iter().enumerate() {
        let mut retained = Retained::install("hooks_changed_recipient_test").await;
        let blocked = retained.capture("events", &captured).await;
        let unaffected = retained.capture("mirror", &captured).await;
        written.push(("mirror", mirrored.clone()));
        let service = retained.start(&activate(&written));

        // The blocked delivery was captured first, so it is due first.
        assert_eq!(
            service.deliver_once().await,
            Ok(DeliveryOutcome::Delivered),
            "{change}: the other destination's delivery is sent"
        );
        assert_eq!(service.deliver_once().await, Ok(DeliveryOutcome::Idle));
        assert_eq!(retained.state(unaffected).await.0, "delivered", "{change}");
        assert_eq!(
            retained.state(blocked).await,
            ("pending".to_owned(), 0, 1),
            "{change}: the blocked delivery keeps every attempt"
        );
        assert_eq!(retained.audited(blocked), 0, "{change}: nothing was tried");
        assert_eq!(new.count(), 0, "{change}");
        assert_eq!(old.count(), index, "{change}");

        // It continues once the destination it was captured for is back.
        let service = retained.start(&captured);
        assert_eq!(service.deliver_once().await, Ok(DeliveryOutcome::Delivered));
        assert_eq!(old.count(), index + 1, "{change}");
        assert_eq!(retained.state(blocked).await.0, "delivered", "{change}");
    }
    assert_eq!(new.count(), 0);
    assert_eq!(mirror.count(), 4);
}

#[tokio::test]
#[ignore = "requires a local PostgreSQL test database named by HOOKS_TEST_DATABASE_URL"]
async fn a_blocked_delivery_does_not_hide_the_next_one_of_its_hook_from_a_destination_loop() {
    // The loop of the hook's own destination, then the one for the other hooks.
    for own_loop in [DELIVERY_ID, "events.permit.other.webhook"] {
        let old = Receiver::start();
        let new = Receiver::start();
        let before = Written::new(&old);
        let mut moved = before.clone();
        moved.url = new.url.clone();
        let captured = activate(&[("events", before)]);
        let active = activate(&[("events", moved)]);

        let mut retained = Retained::install("hooks_blocked_head_test").await;
        retained
            .client
            .batch_execute(&delivery_schema::queue_index_spec(retained.schema).statement)
            .await
            .expect("add the queue index");
        // The blocked delivery was captured first, so it heads the queue.
        let blocked = retained.capture("events", &captured).await;
        let next = retained.capture("events", &active).await;

        let (stop, stopped) = tokio::sync::watch::channel(false);
        let worker = tokio::spawn(
            DeliveryWorker::new(retained.start(&active))
                .with_destination_loops(&[vec![own_loop.to_owned()]], &[])
                .run(stopped),
        );
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while retained.state(next).await.0 != "delivered" && std::time::Instant::now() < deadline {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        stop.send(true).expect("stop the worker");
        worker.await.expect("the worker stops");

        assert_eq!(retained.state(next).await.0, "delivered", "{own_loop}");
        assert_eq!(new.count(), 1, "{own_loop}");
        assert_eq!(
            retained.state(blocked).await,
            ("pending".to_owned(), 0, 1),
            "{own_loop}: the blocked delivery keeps every attempt"
        );
        assert_eq!(old.count(), 0, "{own_loop}");
    }
}

#[tokio::test]
#[ignore = "requires a local PostgreSQL test database named by HOOKS_TEST_DATABASE_URL"]
async fn a_recipient_changed_between_the_claim_and_the_send_receives_nothing() {
    let old = Receiver::start();
    let new = Receiver::start();
    let before = Written::new(&old);
    let captured = activate(&[("events", before.clone())]);

    let mut moved = before.clone();
    moved.url = new.url.clone();
    let mut rekeyed = before;
    rekeyed.key = "other-key";
    for (change, written) in [
        ("another URL", vec![("events", moved)]),
        ("another key reference", vec![("events", rekeyed)]),
        ("no destination under that id", vec![]),
    ] {
        let mut retained = Retained::install("hooks_changed_after_claim_test").await;
        let event = retained.capture("events", &captured).await;
        let service = retained.start(&captured);
        *retained.after_claim.lock().expect("next lock") = Some(activate(&written));

        // The claim accepted the recipient, so only the check at the send
        // can refuse it. The attempt is spent and retried, never sent.
        assert_eq!(
            service.deliver_once().await,
            Ok(DeliveryOutcome::RetryScheduled),
            "{change}"
        );
        assert_eq!([old.count(), new.count()], [0, 0], "{change}");
        assert!(
            retained
                .audit
                .lock()
                .expect("audit lock")
                .iter()
                .any(|(id, (_, outcome, _))| *id == event
                    && *outcome == DeliveryAuditOutcome::DestinationBindingRefused),
            "{change}: the refusal is audited with its reason"
        );
        let (state, attempt, _) = retained.state(event).await;
        assert_eq!((state.as_str(), attempt), ("pending", 1), "{change}");
    }
}

#[tokio::test]
#[ignore = "requires a local PostgreSQL test database named by HOOKS_TEST_DATABASE_URL"]
async fn a_recipient_captured_by_an_overlapping_worker_is_blocked_when_it_arrives() {
    let receivers = [Receiver::start(), Receiver::start(), Receiver::start()];
    let captured = receivers
        .iter()
        .map(|receiver| activate(&[("events", Written::new(receiver))]))
        .collect::<Vec<_>>();
    let mut retained = Retained::install("hooks_overlapping_capture_test").await;
    let service = retained.start(&captured[2]);

    // The worker is already running and has refused one binding when an
    // older worker commits a delivery for a second one.
    let first = retained.capture("events", &captured[0]).await;
    assert_eq!(service.deliver_once().await, Ok(DeliveryOutcome::Idle));
    let second = retained.capture("events", &captured[1]).await;
    let current = retained.capture("events", &captured[2]).await;
    assert_eq!(service.deliver_once().await, Ok(DeliveryOutcome::Delivered));
    assert_eq!(service.deliver_once().await, Ok(DeliveryOutcome::Idle));

    assert_eq!(retained.state(current).await.0, "delivered");
    for blocked in [first, second] {
        assert_eq!(retained.state(blocked).await, ("pending".to_owned(), 0, 1));
    }
    assert_eq!(receivers.each_ref().map(Receiver::count), [0, 0, 1]);
}

#[tokio::test]
#[ignore = "requires a local PostgreSQL test database named by HOOKS_TEST_DATABASE_URL"]
async fn a_blocked_delivery_is_reported_with_its_reason_and_can_be_discarded_or_expire() {
    let old = Receiver::start();
    let new = Receiver::start();
    let captured = activate(&[("events", Written::new(&old))]);
    let mut retained = Retained::install("hooks_blocked_report_test").await;
    let discarded = retained.capture("events", &captured).await;
    let expired = retained.capture("events", &captured).await;
    let dead = retained.capture("events", &captured).await;
    let schema = retained.schema;
    retained
        .client
        .batch_execute(&format!(
            "UPDATE {schema}.registry_webhook_deliveries SET operator_replay = true
              WHERE event_id = '{dead}';
             UPDATE {schema}.registry_webhook_delivery_state
                SET state = 'dead-lettered', attempt = 3, next_attempt_at = NULL,
                    dead_lettered_at = transaction_timestamp(),
                    dead_letter_reason = 'http-non-success'
              WHERE event_id = '{dead}';"
        ))
        .await
        .expect("retain a replayable dead letter");

    let unchanged = retained.start(&captured);
    assert_eq!(unchanged.blocked_deliveries().await, Ok(vec![]));
    assert!(unchanged
        .list(10)
        .await
        .expect("list")
        .iter()
        .all(|status| status.blocked_reason.is_none()));

    let service = retained.start(&activate(&[("events", Written::new(&new))]));
    assert_eq!(
        service.blocked_deliveries().await,
        Ok(vec![BlockedDeliveries {
            reason: DeliveryFailureReason::DestinationBindingRefused,
            logical_destination_id: Some("events".to_owned()),
            compiled_delivery_id: DELIVERY_ID.to_owned(),
            package_revision: REVISION.to_owned(),
            unfinished: 2,
            dead_lettered: 1,
        }])
    );
    assert_eq!(
        service.verify_retained_bindings().await,
        Err(RetainedBindingError::Mismatch {
            retained_deliveries: 3
        }),
        "a product that still asks for the refusal gets it"
    );
    assert_eq!(
        service.blocked_destinations().await,
        service
            .blocked_deliveries()
            .await
            .map_err(RetainedBindingError::from),
        "a product that runs no local handler may start with them"
    );
    for status in service.list(10).await.expect("list") {
        assert!(!status.binding_active);
        assert!(!status.replay_eligible);
        assert_eq!(
            status.blocked_reason,
            (status.event_id != dead).then_some(DeliveryFailureReason::DestinationBindingRefused)
        );
    }

    assert_eq!(
        service.replay(dead, DELIVERY_ID, 1).await,
        Err(DeliveryError::Unavailable),
        "a replay cannot send a dead letter to another recipient"
    );
    assert_eq!(service.discard(discarded, DELIVERY_ID, 1).await, Ok(2));
    retained
        .client
        .execute(
            &format!(
                "UPDATE {schema}.registry_outbox
                    SET payload_expires_at = transaction_timestamp() - interval '1 second'
                  WHERE event_id = $1"
            ),
            &[&expired],
        )
        .await
        .expect("reach the payload expiry");
    assert_eq!(service.deliver_once().await, Ok(DeliveryOutcome::Idle));
    assert_eq!(retained.state(discarded).await.0, "expired");
    assert_eq!(retained.state(expired).await.0, "expired");
    assert_eq!([old.count(), new.count()], [0, 0]);
}

#[tokio::test]
#[ignore = "requires a local PostgreSQL test database named by HOOKS_TEST_DATABASE_URL"]
async fn a_retained_local_handler_is_refused_where_blocked_destinations_are_reported() {
    let old = Receiver::start();
    let new = Receiver::start();
    let captured = activate(&[("events", Written::new(&old))]);
    let mut retained = Retained::install("hooks_blocked_handler_test").await;
    retained.capture("events", &captured).await;
    let local = retained.capture("events", &captured).await;
    retained
        .client
        .execute(
            &format!(
                "UPDATE {}.registry_webhook_deliveries
                    SET handler_kind = 'rhai', logical_destination_id = NULL
                  WHERE event_id = $1",
                retained.schema
            ),
            &[&local],
        )
        .await
        .expect("retain a delivery for a local handler");

    // The worker would dead-letter the local delivery instead of holding it,
    // so only that one is refused, beside a blocked recipient.
    let service = retained.start(&activate(&[("events", Written::new(&new))]));
    assert_eq!(
        service.blocked_destinations().await,
        Err(RetainedBindingError::Mismatch {
            retained_deliveries: 1
        })
    );
}
