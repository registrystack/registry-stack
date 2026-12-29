// SPDX-License-Identifier: Apache-2.0

//! Database-backed commitment tests: the six commitments, availability,
//! cursors, the hold-expiry cycle, and the unanchored-supply refusal,
//! exercised through the pinned HTTP surface against a real PostgreSQL
//! deployment.
//!
//! Every test runs in its own schema inside the database named by
//! `BOOKING_TEST_DATABASE_URL`, adopted under one project id, seeded
//! with one location, two pools of one member each, and driven through the
//! same router the runtime serves. A test binary that passes because its
//! database URL is absent is not database verification, so the variable is
//! required: without it every test in this file fails on the spot.

use axum::body::{to_bytes, Body};
use axum::http::{Request, StatusCode};
use axum::Router;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use chrono::{DateTime, SecondsFormat, TimeDelta, Timelike, Utc};
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use registry_booking::audit::{AuditCapture, BookingAudit, BOOKING_AUDIT_SCHEMA};
use registry_booking::auth::{AuthorizationProfiles, BookingAuthenticator, IssuerSource};
use registry_booking::config::DatabaseConfig;
use registry_booking::config::{ReminderDestinationConfig, UrlHookDestinationConfig};
use registry_booking::hooks::{ActivatedHooks, HookRuntimeIdentity};
use registry_booking::http::{router, HttpState};
use registry_booking::operational::{
    OperationalProjectionConfig, OperationalProjectionField, OperationalReadPermissionConfig,
    OperationalReadProfileConfig, OperationalResourceScope,
};
use registry_booking::runtime::{
    claim_due_intent_for_test, dispatch_due_intents, finish_intent_for_test, reminder_transport,
    send_claimed_intent_for_test, IntentLeaseForTest, ReminderTransport,
};
use registry_booking::service::BookingService;
use registry_booking::source_busy::{BusyImpactProjection, BusyImportProfileConfig};
use registry_booking::store::{
    activation_layout, attempt_key_reference, ActivationRequest, ActivePackage, BundleSupplyLine,
    ClaimState, CommitError, CommitOutcome, CommitSupply, Commitment, PostgresStore, RoleMode,
    StoreError,
};
use registry_booking_core::{
    location_closure_intervals, location_open_intervals, AdmissionRefusal, AdmissionRequest,
    BookingFacts, BookingPolicy, CalendarExceptionRecord, Channel, ExceptionRecordKind,
    LocationRecord, OfferingPolicy, PartyCounts, PoolMember, PublishedWindow, RequiredUnitsPolicy,
    ResourcePool, WindowStaffing, WindowSubquota, AUTHORED_POLICY_FILE, SERVICES_PATH,
};
use registry_platform_audit::{AuditHashSecret, AuditKeyHasher};
use registry_platform_config::{
    DatabasePoolConfig, DatabaseTransport, Gated, SecretProvider, SecretReference, SecretResolver,
};
use registry_platform_crypto::delivery_signature::{
    verify, DeliveryKey, DeliveryKeys, SignedContent, DELIVERY_TOLERANCE,
};
use registry_platform_hooks::delivery::DeliveryOutcome;
use registry_platform_hooks::{EnvelopeLimits, HookEnvelope, HookHandlerSource};
use registry_platform_httputil::probe::{HEALTH_BODY, HEALTH_PATH, READY_PATH};
use registry_platform_oidc::call_context::{
    CallContextCall, CallContextFunction, CallContextPerson, CallContextSigner,
    CallContextSigningInput, CallContextVerifier, SignedCallContext, ACTING_FOR_ACTOR_HEADER,
    ACTING_FOR_HEADER, TXN_TOKEN_HEADER,
};
use registry_platform_oidc::{
    task_grant::{TaskGrantStatusEndpoint, TaskGrantStatusRegistry},
    DeclaredKinds, JwksFetcher, JwksFetcherConfig, TokenVerifierConfig,
};
use registry_platform_testing::{ReservedPort, SplitLogins};
use registry_platform_yaml::Url;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;
use tower::ServiceExt;
use uuid::Uuid;
use wiremock::matchers::{body_string_contains, header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

#[path = "postgres_commitments/atomic_allocations.rs"]
mod atomic_allocations;
#[path = "postgres_commitments/attendance.rs"]
mod attendance;
#[path = "postgres_commitments/booking_party.rs"]
mod booking_party;
#[path = "postgres_commitments/commit_fate.rs"]
mod commit_fate;
#[path = "postgres_commitments/hold_publication.rs"]
mod hold_publication;
#[path = "postgres_commitments/multi_window.rs"]
mod multi_window;
#[path = "postgres_commitments/operational_reads.rs"]
mod operational_reads;
#[path = "postgres_commitments/public_availability.rs"]
mod public_availability;
#[path = "postgres_commitments/reservation_review.rs"]
mod reservation_review;
#[path = "postgres_commitments/resource_availability.rs"]
mod resource_availability;
#[path = "postgres_commitments/review_regressions.rs"]
mod review_regressions;
#[path = "postgres_commitments/selected_lifecycle.rs"]
mod selected_lifecycle;
#[path = "postgres_commitments/service_admission_regressions.rs"]
mod service_admission_regressions;
#[path = "postgres_commitments/source_busy.rs"]
mod source_busy;

const ISSUER: &str = "https://task-token.test";

/// Read an authored project the way the runtime and `bookingctl` do.
fn read_policy(text: &str) -> Result<BookingPolicy, registry_platform_yaml::Report> {
    BookingPolicy::read(AUTHORED_POLICY_FILE, text.as_bytes()).map(|decoded| decoded.value)
}
const AUDIENCE: &str = "urn:registry-booking:test";
const CLIENT: &str = "task-agent";
const SECRET: &[u8] = b"01234567890123456789012345678901";
/// A second issuer the deployment trusts, with its own key and client.
const SECOND_ISSUER: &str = "https://second-issuer.test";
const SECOND_CLIENT: &str = "second-agent";
const SECOND_SECRET: &[u8] = b"abcdefghijklmnopqrstuvwxyz012345";
const PROJECT_ID: &str = "commitments-test";
/// The database identity and package the fixture records as active, which
/// the hook worker's identity check reads back from the activation record.
const DATABASE_ID: &str = "commitments-test-database";
const PACKAGE_DIGEST: &str =
    "sha256:0000000000000000000000000000000000000000000000000000000000000001";
const OFFERING: &str = "registry-update-30";
const SECOND_OFFERING: &str = "registry-review-45";
/// An offering whose service runs twice its start increment, so consecutive
/// published starts overlap each other. It is the only shape that can move an
/// appointment inside the interval it already holds.
const OVERLAPPING_OFFERING: &str = "registry-update-60";

fn observer_policy() -> String {
    format!(
        "{POLICY}hooks:\n  confirmed-observer:\n    phase: after\n    trigger: appointment.confirmed\n    projection: [appointmentId, offering, start, end, revision, policyRevision, state]\n    handler: {{type: url, destinationId: appointment-events}}\n  rescheduled-observer:\n    phase: after\n    trigger: appointment.rescheduled\n    projection: [appointmentId, offering, start, end, revision, policyRevision, state]\n    handler: {{type: url, destinationId: appointment-events}}\n  cancelled-observer:\n    phase: after\n    trigger: appointment.cancelled\n    projection: [appointmentId, revision, state]\n    handler: {{type: url, destinationId: appointment-events}}\n  attendance-observer:\n    phase: after\n    trigger: appointment.attendance-observed\n    projection: [appointmentId, appointmentRevision, attendanceRevision, attendanceState, observedAt, recordedAt, policyRevision]\n    handler: {{type: url, destinationId: appointment-events}}\n"
    )
}

/// One plain booking grid: slots every 30 minutes around the clock, every
/// day, one hour of lead time, a four-hour cancellation cutoff, and a
/// ten-minute hold. The wide opening keeps every query window these tests
/// use, all at least 110 minutes wide, certain to contain a bookable start
/// regardless of when the test runs, and the single member per pool makes
/// every commitment's capacity effect total: a booked or held slot is not
/// availability. A third offering serves an hour on the same pool at the same
/// half-hour increment, so its published starts overlap one another. The last
/// offering sells a second pool so one fixture can also pin a commitment
/// against a pool the publication never anchored.
const POLICY: &str = r#"apiVersion: id.registrystack.org/formats/booking/project/v1alpha1
kind: BookingProject
project: {id: commitments-test, version: "1"}
services:
  registry-update: {label: Registry record update}
  registry-review: {label: Registry record review}
channels: [public, assisted, urgent, walk-in]
holidaySets: {none: {revision: 1, label: test}}
openings:
  all-day:
    location: north-counter
    holidaySet: none
    weekdays: [mon, tue, wed, thu, fri, sat, sun]
    startTime: "00:00"
    endTime: "23:30"
    effectiveFrom: "2026-01-01"
    effectiveUntil: "2035-06-30"
    because: test
offerings:
  registry-update-30:
    service: registry-update
    label: 30-minute counter update
    mode: exact-time
    location: north-counter
    because: test
    cancellationCutoffMinutes: 240
    exactTime:
      durationMinutes: 30
      bufferBeforeMinutes: 0
      bufferAfterMinutes: 0
      leadTimeMinutes: 60
      horizonDays: 60
      pool: north-counter
      startIncrementMinutes: 30
      maximumRecipients: 1
    reminders: [{offsetMinutes: 60, because: test}]
  registry-update-60:
    service: registry-update
    label: 60-minute counter update
    mode: exact-time
    location: north-counter
    because: test
    cancellationCutoffMinutes: 240
    exactTime:
      durationMinutes: 60
      bufferBeforeMinutes: 0
      bufferAfterMinutes: 0
      leadTimeMinutes: 60
      horizonDays: 60
      pool: north-counter
      startIncrementMinutes: 30
      maximumRecipients: 1
  registry-review-45:
    service: registry-review
    label: 45-minute record review
    mode: exact-time
    location: north-counter
    because: test
    cancellationCutoffMinutes: 240
    exactTime:
      durationMinutes: 30
      bufferBeforeMinutes: 0
      bufferAfterMinutes: 0
      leadTimeMinutes: 60
      horizonDays: 60
      pool: two-counter
      startIncrementMinutes: 30
      maximumRecipients: 1
holdPolicy: {ttlMinutes: 10, maximumPerCaller: 2, because: test}
"#;

struct Fixture {
    http: Router,
    /// What the router was built over, so a test can serve the same
    /// deployment under another declared posture.
    service: Arc<BookingService>,
    authenticator: Arc<BookingAuthenticator>,
    /// The store the service runs on. It connects as the runtime login, which
    /// holds only what a split activation granted it.
    store: PostgresStore,
    /// The migration login's store, for the operator command that activates a
    /// package.
    owner: PostgresStore,
    logins: SplitLogins,
    hooks: ActivatedHooks,
    hook_secret_ref: String,
    schema: String,
    /// A session on the test's own schema, for the facts operator tooling
    /// owns and for the rows a test needs to observe or hold directly.
    admin: tokio_postgres::Client,
    revision: u64,
    /// A standing reader: the reads scope, no task grant.
    reader: String,
    /// The booking agent: reads and explain scopes plus the full task grant.
    agent: String,
    /// The audit destination the service and hook delivery write to, and
    /// what it accepted.
    audit: BookingAudit,
    capture: AuditCapture,
}

/// Drive one request through the router. The free function takes the router
/// by value so a test can hold two requests in flight at once.
async fn send(
    http: Router,
    method: String,
    uri: String,
    token: String,
    idempotency: Option<String>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder()
        .method(method.as_str())
        .uri(uri)
        .header("authorization", format!("Bearer {token}"))
        .header("content-type", "application/json");
    if let Some(key) = idempotency {
        builder = builder.header("idempotency-key", key);
    }
    let body = match body {
        Some(value) => Body::from(value.to_string()),
        None => Body::empty(),
    };
    let response = http
        .oneshot(builder.body(body).expect("a well-formed test request"))
        .await
        .expect("an in-process request always answers");
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 1 << 20)
        .await
        .expect("a bounded test body");
    let value = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).expect("a JSON test body")
    };
    (status, value)
}

impl Fixture {
    /// The same deployment served as `posture` declares it.
    fn http_declared(&self, posture: registry_platform_config::Posture) -> Router {
        router(HttpState {
            posture: registry_platform_config::PostureReport::new(
                registry_platform_config::DeclaredPosture {
                    posture,
                    source: registry_platform_config::PostureSource::Flag,
                },
            ),
            service: Arc::clone(&self.service),
            authenticator: Arc::clone(&self.authenticator),
        })
    }

    /// The same deployment served over `authenticator`, in the development
    /// posture, so a refusal names the check that made it.
    fn http_authenticating(&self, authenticator: BookingAuthenticator) -> Router {
        router(HttpState {
            posture: registry_platform_config::PostureReport::new(
                registry_platform_config::DeclaredPosture {
                    posture: registry_platform_config::Posture::Development,
                    source: registry_platform_config::PostureSource::Flag,
                },
            ),
            service: Arc::clone(&self.service),
            authenticator: Arc::new(authenticator),
        })
    }

    async fn request(
        &self,
        method: &str,
        uri: &str,
        token: &str,
        idempotency: Option<&str>,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        send(
            self.http.clone(),
            method.to_owned(),
            uri.to_owned(),
            token.to_owned(),
            idempotency.map(str::to_owned),
            body,
        )
        .await
    }

    async fn get(&self, uri: &str, token: &str) -> (StatusCode, Value) {
        self.request("GET", uri, token, None, None).await
    }

    async fn post(&self, uri: &str, token: &str, key: &str, body: Value) -> (StatusCode, Value) {
        self.request("POST", uri, token, Some(key), Some(body))
            .await
    }

    async fn delete(&self, uri: &str, token: &str) -> (StatusCode, Value) {
        self.request("DELETE", uri, token, None, None).await
    }
}

async fn begin_current_test_writer(client: &tokio_postgres::Client) {
    client
        .batch_execute("BEGIN; SET LOCAL registry_scheduling.allocation_writer = 'v2'")
        .await
        .expect("begin a current atomic-allocation test writer");
}

async fn commit_current_test_writer(client: &tokio_postgres::Client) {
    client
        .batch_execute("COMMIT")
        .await
        .expect("commit the current test writer");
}

fn fixture_audit_hasher() -> AuditKeyHasher {
    AuditKeyHasher::Keyed(AuditHashSecret::new(vec![0x42; 32]).expect("the test audit hash secret"))
}

/// A fresh deployment in its own schema: migrated, adopted, seeded, published
/// with every pool the policy names, and serving through the same router the
/// runtime serves.
async fn fixture() -> Fixture {
    let policy = read_policy(POLICY).expect("the booking test policy");
    let mut pool_ids: Vec<String> = policy
        .offerings
        .iter()
        .filter_map(|offering| offering.exact_time.as_ref().map(|exact| exact.pool.clone()))
        .collect();
    pool_ids.sort();
    pool_ids.dedup();
    fixture_anchoring(&pool_ids).await
}

/// A fresh deployment whose publication anchored exactly `pool_ids`, so a
/// test can pin what happens when a policy names a pool no anchor covers.
async fn fixture_anchoring(pool_ids: &[String]) -> Fixture {
    fixture_publishing(POLICY, pool_ids).await
}

/// A fresh deployment publishing `policy_yaml` and anchoring exactly
/// `pool_ids`. Window anchors are owned by the records replacement path.
async fn fixture_publishing(policy_yaml: &str, pool_ids: &[String]) -> Fixture {
    let policy = read_policy(policy_yaml).expect("the booking test policy");
    fixture_publishing_policy(policy, pool_ids).await
}

/// A fresh deployment publishing `policy` as given. A test that pins a store
/// refusal the authoring check would raise first builds the policy here.
async fn fixture_publishing_policy(policy: BookingPolicy, pool_ids: &[String]) -> Fixture {
    fixture_publishing_with_hook_url(policy, pool_ids, "http://127.0.0.1:9/booking-hooks").await
}

async fn fixture_publishing_with_hook_url(
    policy: BookingPolicy,
    pool_ids: &[String],
    hook_url: &str,
) -> Fixture {
    fixture_publishing_with_hook_and_status(
        &database_url(),
        policy,
        pool_ids,
        hook_url,
        None,
        registry_platform_config::Posture::Production,
        1,
    )
    .await
}

fn database_url() -> String {
    std::env::var("BOOKING_TEST_DATABASE_URL")
        .expect("BOOKING_TEST_DATABASE_URL names a disposable PostgreSQL test server")
}

async fn fixture_publishing_with_hook_and_status(
    base: &str,
    policy: BookingPolicy,
    pool_ids: &[String],
    hook_url: &str,
    task_grant_status: Option<Arc<TaskGrantStatusRegistry>>,
    posture: registry_platform_config::Posture,
    hook_maximum_attempts: u8,
) -> Fixture {
    // The admin connection owns the facts and the assertions only. The
    // migration login owns the schema, and the service connects as the
    // runtime login.
    let logins = SplitLogins::create(base, "booking").await;
    let mut admin = logins.connect_admin().await;
    let (database, secrets) = split_config(&logins);
    let hook_secret_name = format!("BOOKING_HOOK_{}", Uuid::new_v4().simple()).to_ascii_uppercase();
    std::env::set_var(&hook_secret_name, "0123456789abcdef0123456789abcdef");
    let owner =
        PostgresStore::connect_migration(&database, &secrets, None).expect("the migration store");
    owner.migrate().await.expect("the booking migrations");
    let store =
        PostgresStore::connect_runtime(&database, &secrets, None).expect("the runtime store");
    // Every handle cloned from this store, the service and the router
    // included, reads the pinned instant as its now.
    let now = pinned_now();
    store.pin_clock(Arc::new(move || now));
    owner.pin_clock(Arc::new(move || now));

    // The admin connection seeds the facts the policy resolves supply
    // against (the path operator tooling owns), and the store adopts the
    // deployment identity, the same claim `bookingctl apply` makes on a
    // fresh database.
    let seed = admin
        .transaction()
        .await
        .expect("the facts seed transaction");
    seed.batch_execute("SET LOCAL registry_scheduling.allocation_writer = 'v2'")
        .await
        .expect("the atomic allocation writer marker");
    for statement in [
        "INSERT INTO scheduling_locations(location_id, timezone) VALUES('north-counter','UTC')",
        "INSERT INTO scheduling_pools(pool_id) VALUES('north-counter')",
        "INSERT INTO scheduling_pools(pool_id) VALUES('two-counter')",
        "INSERT INTO scheduling_pools(pool_id) VALUES('chairs')",
        "INSERT INTO scheduling_pool_members(resource_id, pool_id, available) \
         VALUES('station-1','north-counter',true)",
        "INSERT INTO scheduling_pool_members(resource_id, pool_id, available) \
         VALUES('station-2','two-counter',true)",
        "INSERT INTO scheduling_pool_members(resource_id, pool_id, available, capacity_units) \
         VALUES('chair-stock','chairs',true,30)",
    ] {
        seed.batch_execute(statement)
            .await
            .expect("seed the booking facts");
    }
    seed.commit().await.expect("commit the booking facts");
    owner
        .adopt(PROJECT_ID)
        .await
        .expect("adopt the booking deployment");

    let digest = policy.policy_digest();
    let revision = owner
        .apply_policy(PROJECT_ID, &digest, pool_ids, &policy)
        .await
        .expect("publish the booking policy");
    grant_by_activation(&owner, &logins, &admin, &policy, pool_ids).await;
    let declarations = policy.hook_declarations();
    let mut hook_destinations = BTreeMap::new();
    for destination_id in declarations.iter().filter_map(|hook| match &hook.handler {
        HookHandlerSource::Url { destination_id } => Some(destination_id),
        HookHandlerSource::Rhai { .. } => None,
    }) {
        hook_destinations.insert(
            destination_id.clone(),
            UrlHookDestinationConfig {
                url: Url::new(hook_url).expect("the test hook URL"),
                transport: None,
                allowed_private_cidrs: registry_platform_config::PrivateRanges::default(),
                hmac_sha256_key_ref: SecretReference::parse(format!(
                    "secret:env/{hook_secret_name}"
                ))
                .expect("the test hook key reference"),
                previous_hmac_sha256_key_ref: None,
                attempt_timeout_milliseconds: 5_000,
                maximum_attempts: hook_maximum_attempts,
            },
        );
    }
    let hooks = ActivatedHooks::activate(
        &declarations,
        &hook_destinations,
        &secrets,
        HookRuntimeIdentity {
            posture,
            database_id: DATABASE_ID.to_owned(),
            package_digest: PACKAGE_DIGEST.to_owned(),
            project_id: PROJECT_ID.to_owned(),
            policy_revision: revision,
            policy_digest: digest.clone(),
        },
        logins.schema.clone(),
        Duration::from_secs(7 * 24 * 60 * 60),
    )
    .expect("activate the booking test hooks");
    let (audit, capture) = BookingAudit::capture();
    let service = Arc::new(
        BookingService::new(
            store.clone(),
            policy,
            PROJECT_ID.to_owned(),
            revision,
            digest,
            fixture_audit_hasher(),
            audit.clone(),
            7,
            &authenticator(),
        )
        .with_hooks(hooks.clone())
        .with_task_grant_status(task_grant_status),
    );
    let authenticator = Arc::new(authenticator());
    let http = router(HttpState {
        posture: registry_platform_config::PostureReport::new(
            registry_booking::config::DEFAULT_POSTURE,
        ),
        service: Arc::clone(&service),
        authenticator: Arc::clone(&authenticator),
    });
    Fixture {
        http,
        service,
        authenticator,
        store,
        owner,
        schema: logins.schema.clone(),
        logins,
        hooks,
        hook_secret_ref: format!("secret:env/{hook_secret_name}"),
        admin,
        revision: u64::try_from(revision).expect("a bounded policy revision"),
        reader: reader_token(),
        agent: agent_token(),
        audit,
        capture,
    }
}

/// The database members that name each login of `logins`, and their resolver.
fn split_config(logins: &SplitLogins) -> (DatabaseConfig, SecretResolver) {
    let reference = |role: &str, url: &str| {
        let name = role.to_ascii_uppercase();
        std::env::set_var(&name, url);
        format!("secret:env/{name}")
    };
    (
        DatabaseConfig {
            runtime_url_ref: reference(&logins.runtime_role, &logins.runtime_url),
            migration_url_ref: reference(&logins.migration_role, &logins.migration_url),
            ca_bundle_ref: None,
            transport: Some(Gated::everywhere(DatabaseTransport::LoopbackPlaintext).unwrap()),
        },
        SecretResolver::new([SecretProvider::Environment], "/no-file-secrets")
            .expect("the booking test secret resolver"),
    )
}

/// Grants the runtime login its privileges the way an operator does, by a
/// split activation of the policy already published. What else that activation
/// wrote is removed again: a test that reads the ledger records the activation
/// it needs, and only the pools in `pool_ids` stay anchored.
async fn grant_by_activation(
    owner: &PostgresStore,
    logins: &SplitLogins,
    admin: &tokio_postgres::Client,
    policy: &BookingPolicy,
    pool_ids: &[String],
) {
    owner
        .activate(
            &split_activation(logins, policy, PACKAGE_DIGEST, DATABASE_ID),
            |_| async { Ok(Vec::new()) },
        )
        .await
        .expect("the split activation grants the runtime login its privileges");
    let anchored = pool_ids.join("','");
    admin
        .batch_execute(&format!(
            "BEGIN; SET LOCAL registry_scheduling.allocation_writer = 'v2'; \
             DELETE FROM scheduling_activations; \
             DELETE FROM scheduling_supply WHERE supply_id NOT IN ('{anchored}'); \
             COMMIT"
        ))
        .await
        .expect("the test administrator removes what only the activation wrote");
}

/// The activation of `policy` for a service that runs as `logins`' runtime
/// login.
fn split_activation<'a>(
    logins: &'a SplitLogins,
    policy: &'a BookingPolicy,
    package_digest: &'a str,
    database_id: &'a str,
) -> ActivationRequest<'a> {
    ActivationRequest {
        posture: registry_platform_config::Posture::Production,
        activation_id: Uuid::new_v4(),
        package_digest,
        database_id,
        policy,
        operator_reference_hash: None,
        backup_references: &[],
        role_mode: RoleMode::Split,
        runtime_role: &logins.runtime_role,
    }
}

fn exact_task_status_grant() -> Value {
    json!({
        "grantId": "11111111-1111-4111-8111-111111111111",
        "sourceIssuer": "https://authority.test",
        "principal": "principal-agent",
        "client": CLIENT,
        "resource": AUDIENCE,
        "purpose": "registry-update",
        "bounds": grant_claims()["registry_grant_bounds"].clone(),
        "subjects": {"subject_reference": "synthetic-subject"},
        "expiresAt": pinned_now().timestamp() + 600,
    })
}

async fn activated_task_status(
    response: ResponseTemplate,
) -> (MockServer, Arc<TaskGrantStatusRegistry>) {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "synthetic-status-service",
            "token_type": "Bearer",
            "expires_in": 300,
            "scope": "casework:grants:status"
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(
            "/v1/task-grants/11111111-1111-4111-8111-111111111111/status",
        ))
        .respond_with(response)
        .mount(&server)
        .await;

    let secret_name = format!("BOOKING_STATUS_{}", Uuid::new_v4().simple()).to_ascii_uppercase();
    let mut key = registry_platform_crypto::generate_private_jwk(
        registry_platform_crypto::GeneratedKeyAlgorithm::Rs384,
    )
    .expect("generate the status client key");
    key.alg = Some("RS256".into());
    let mut private = serde_json::to_value(&key).expect("serialize the status client key");
    for (name, value) in [
        ("d", &key.d),
        ("p", &key.p),
        ("q", &key.q),
        ("dp", &key.dp),
        ("dq", &key.dq),
        ("qi", &key.qi),
    ] {
        if let Some(value) = value {
            private[name] = Value::String(value.clone());
        }
    }
    std::env::set_var(
        &secret_name,
        serde_json::to_string(&private).expect("encode the status client key"),
    );
    let secrets = SecretResolver::new([SecretProvider::Environment], "/no-file-secrets")
        .expect("the status client secret resolver");
    let base = server.uri();
    let status: registry_booking::config::TaskGrantStatusConfig = serde_json::from_value(json!({
        "sourceIssuer": "https://authority.test",
        "baseUrl": base,
        "tokenEndpoint": format!("{base}/token"),
        "clientAssertionAudience": base,
        "clientId": "booking-status",
        "privateKeyRef": format!("secret:env/{secret_name}"),
        "statusResource": "urn:casework:test"
    }))
    .expect("the status authority configuration");
    let registry = TaskGrantStatusRegistry::activate(
        &[TaskGrantStatusEndpoint::from(&status)],
        AUDIENCE,
        &secrets,
        registry_platform_httputil::PeerPolicy::RefuseDevelopmentPeer,
    )
    .expect("activate the task-grant status registry");
    (server, Arc::new(registry))
}

async fn fixture_with_task_status(status: Arc<TaskGrantStatusRegistry>) -> Fixture {
    fixture_publishing_with_hook_and_status(
        &database_url(),
        read_policy(POLICY).expect("the booking test policy"),
        &["north-counter".into(), "two-counter".into()],
        "http://127.0.0.1:9/booking-hooks",
        Some(status),
        registry_platform_config::Posture::Production,
        1,
    )
    .await
}

fn authenticator() -> BookingAuthenticator {
    authenticator_with_busy_profiles(BTreeMap::new())
}

fn authenticator_with_busy_profiles(
    busy_import_profiles: BTreeMap<String, BusyImportProfileConfig>,
) -> BookingAuthenticator {
    authenticator_declaring(busy_import_profiles, DeclaredKinds::None)
}

/// The test authenticator whose first issuer entry declares `main_kinds`.
fn authenticator_declaring(
    busy_import_profiles: BTreeMap<String, BusyImportProfileConfig>,
    main_kinds: DeclaredKinds,
) -> BookingAuthenticator {
    let operational_profile = |scope: &str, attendance: bool| OperationalReadProfileConfig {
        scope: scope.to_owned(),
        maximum_past_days: 30,
        maximum_future_days: 90,
        maximum_span_days: 62,
        permissions: vec![OperationalReadPermissionConfig {
            service: "registry-update".to_owned(),
            location: "north-counter".to_owned(),
            resources: OperationalResourceScope::Exact {
                ids: vec!["station-1".to_owned(), "station-2".to_owned()],
            },
        }],
        projection: OperationalProjectionConfig {
            fields: vec![
                OperationalProjectionField::OccupiedInterval,
                OperationalProjectionField::Resource,
                OperationalProjectionField::Units,
                OperationalProjectionField::PartyCounts,
                OperationalProjectionField::Allocations,
            ]
            .into_iter()
            .chain(attendance.then_some(OperationalProjectionField::Attendance))
            .collect(),
            external_reference_products: vec!["registry-casework".to_owned()],
        },
        default: false,
    };
    let profiles = AuthorizationProfiles {
        reads_scope: "booking-read".to_owned(),
        availability_scope: None,
        explain_scope: "booking-explain".to_owned(),
        appointment_read_profiles: BTreeMap::from([
            (
                "desk".to_owned(),
                operational_profile("booking-appointments-desk", false),
            ),
            (
                "supervisor".to_owned(),
                operational_profile("booking-appointments-supervisor", true),
            ),
        ]),
        busy_import_profiles,
    };
    authenticator_with_profiles(profiles, main_kinds)
}

fn authenticator_with_profiles(
    profiles: AuthorizationProfiles,
    main_kinds: DeclaredKinds,
) -> BookingAuthenticator {
    let source = |id: &str, issuer: &str, client: &str, secret: &[u8], kinds: DeclaredKinds| {
        IssuerSource::new(
            id,
            TokenVerifierConfig::access_token_profile(
                issuer,
                vec![AUDIENCE.to_owned()],
                vec![Algorithm::HS256],
                vec!["at+jwt".to_owned()],
            )
            .with_scope_claim("registry_scopes")
            .with_allowed_clients(vec![client.to_owned()]),
            Arc::new(JwksFetcher::new_static(
                serde_json::from_value(json!({"keys": [{
                    "kty": "oct",
                    "kid": "test",
                    "alg": "HS256",
                    "use": "sig",
                    "k": URL_SAFE_NO_PAD.encode(secret),
                }]}))
                .expect("the test signing keys"),
                JwksFetcherConfig::defaults(),
            )),
            kinds,
            AUDIENCE,
        )
    };
    BookingAuthenticator::new(
        profiles,
        vec![
            source("main", ISSUER, CLIENT, SECRET, main_kinds),
            source(
                "second",
                SECOND_ISSUER,
                SECOND_CLIENT,
                SECOND_SECRET,
                DeclaredKinds::None,
            ),
        ],
    )
    .expect("the test issuers name distinct issuers")
}

/// Resolve the owned exact-time supply pieces a direct store commitment can
/// borrow. The HTTP service performs the same resolution before it opens the
/// capacity transaction.
fn exact_supply_parts(
    policy: &BookingPolicy,
    facts: &BookingFacts,
    offering: &OfferingPolicy,
) -> (
    Vec<PoolMember>,
    Vec<registry_platform_calendar::CalendarInterval>,
    Vec<registry_platform_calendar::CalendarInterval>,
) {
    let exact = offering
        .exact_time
        .as_ref()
        .expect("the test offering is exact-time");
    let members = facts
        .pool(&exact.pool)
        .expect("the seeded pool")
        .members
        .clone();
    let timezone = facts
        .location(&offering.location)
        .expect("the seeded location")
        .timezone
        .clone();
    let exceptions: Vec<_> = facts
        .exceptions
        .iter()
        .filter(|exception| exception.location == offering.location)
        .map(|exception| exception.borrowed())
        .collect();
    let open = location_open_intervals(policy, &offering.location, &timezone, &exceptions)
        .expect("resolve the openings");
    let closures = location_closure_intervals(facts, &offering.location, &timezone)
        .expect("resolve the closures");
    (members, open, closures)
}

/// The one primary line an exact-time commitment places, as the service
/// resolves it: a direct create names no resource, and a confirmation names
/// the member its hold already occupies, read back from the ledger.
fn primary_line<'p>(
    offering: &'p OfferingPolicy,
    (members, open, closures): &'p (
        Vec<PoolMember>,
        Vec<registry_platform_calendar::CalendarInterval>,
        Vec<registry_platform_calendar::CalendarInterval>,
    ),
    resource: Option<&'p str>,
) -> BundleSupplyLine<'p> {
    BundleSupplyLine {
        requirement_id: "primary".to_owned(),
        offering,
        exact: offering
            .exact_time
            .as_ref()
            .expect("the test offering is exact-time"),
        members,
        open,
        closures,
        resource,
        stored_resource: resource.is_some(),
        units: 1,
    }
}

/// The instant every fixture pins the deployment's clock at: tomorrow at
/// 10:00 UTC. The time of day is fixed, so every slot, window, availability
/// range, cutoff, closure, and expiry a test derives from it falls at the same
/// place against the test opening's 00:00-23:30 day, whenever the suite runs.
/// The date is tomorrow's so the instant always lies ahead of the wall clock:
/// the task grant's expiry is stamped from this instant, and the edge's
/// credential check judges it, with the token's own `iat` and `exp`, against
/// the system clock, so a grant that outlives the pinned instant outlives the
/// real one too. One process pins one instant, so every test agrees on it.
fn pinned_now() -> DateTime<Utc> {
    static PINNED: std::sync::OnceLock<DateTime<Utc>> = std::sync::OnceLock::new();
    *PINNED.get_or_init(|| {
        let today = Utc::now().date_naive();
        today
            .succ_opt()
            .and_then(|tomorrow| tomorrow.and_hms_opt(10, 0, 0))
            .expect("tomorrow at ten o'clock")
            .and_utc()
    })
}

/// Issue #1527: an instant derived from the wall clock against the test
/// opening's fixed daily closing is a latent time-of-day flake. Every slot,
/// window, availability range, closure, and expiry this suite builds starts
/// from the pinned instant instead. The wall clock is read in two places
/// only: where the pinned instant is chosen, and for the access token's own
/// `iat` and `exp`, which the OIDC verifier judges against the system clock.
#[test]
fn the_suite_reads_the_wall_clock_only_to_pin_it_and_to_sign_tokens() {
    let source = include_str!("postgres_commitments.rs");
    let reader = concat!("Utc", "::", "now()");
    let allowed = [
        concat!("let today = ", "Utc", "::", "now().date_naive();"),
        concat!("let now = ", "Utc", "::", "now().timestamp();"),
    ];
    let unexpected: Vec<_> = source
        .lines()
        .enumerate()
        .filter(|(_, line)| line.contains(reader))
        .filter(|(_, line)| !allowed.contains(&line.trim()))
        .map(|(index, line)| format!("line {}: {}", index + 1, line.trim()))
        .collect();
    assert!(
        unexpected.is_empty(),
        "these lines build instants from the wall clock instead of the pinned instant: {unexpected:#?}"
    );
}

/// Sign an access token, filling in the claims a real token always carries.
fn token(mut claims: Value) -> String {
    let now = Utc::now().timestamp();
    let object = claims.as_object_mut().unwrap();
    object.entry("iss").or_insert(json!(ISSUER));
    object.entry("aud").or_insert(json!(AUDIENCE));
    object.entry("iat").or_insert(json!(now));
    object
        .entry("exp")
        .or_insert(json!(pinned_now().timestamp() + 300));
    let mut header = Header::new(Algorithm::HS256);
    header.kid = Some("test".to_owned());
    header.typ = Some("at+jwt".to_owned());
    jsonwebtoken::encode(&header, &claims, &EncodingKey::from_secret(SECRET)).unwrap()
}

#[tokio::test]
async fn catalogue_fault_controls_name_the_claim_or_setting_to_change() {
    use tracing::instrument::WithSubscriber as _;
    let fixture = fixture().await;
    let app = fixture.http_declared(registry_platform_config::Posture::Development);
    for (field, value, status, check, guidance) in [
        (
            "aud",
            json!("urn:other"),
            401,
            "token-audience",
            "aud claim",
        ),
        ("exp", json!(1), 401, "token-time", "exp claim"),
        (
            "registry_scopes",
            json!("unrelated"),
            403,
            "scope",
            "booking-read",
        ),
    ] {
        let mut claims = json!({
            "sub": "principal-read",
            "azp": CLIENT,
            "registry_scopes": "booking-read",
            "registry_actor_kind": "service",
        });
        claims[field] = value;
        let logs = registry_platform_testing::CapturedDiagnosticLogs::default();
        let (actual, body) = send(
            app.clone(),
            "GET".into(),
            "/v1/locations".into(),
            token(claims),
            None,
            None,
        )
        .with_subscriber(logs.subscriber())
        .await;
        assert_eq!(actual.as_u16(), status, "{field}");
        assert_eq!(body["failedCheck"], check, "{field}");
        let text = logs.text();
        let records: Vec<Value> = text
            .lines()
            .filter_map(|line| serde_json::from_str::<Value>(line).ok())
            .filter(|record| record["fields"]["decision"] == "refused")
            .collect();
        assert_eq!(records.len(), 1, "{field}");
        let fields = &records[0]["fields"];
        assert_eq!(fields["trace_id"], body["traceId"], "{field}");
        assert_eq!(fields["failed_check"], check, "{field}");
        if check == "scope" {
            assert_eq!(fields["required_scope"], guidance);
        } else {
            assert!(fields["remedy"]
                .as_str()
                .is_some_and(|remedy| remedy.contains(guidance)));
        }
    }
}

fn reader_token() -> String {
    token(json!({
        "sub": "principal-read",
        "azp": CLIENT,
        "registry_scopes": "booking-read",
        "registry_actor_kind": "service",
    }))
}

fn operational_token(subject: &str, scopes: &str) -> String {
    token(json!({
        "sub": subject,
        "azp": CLIENT,
        "registry_scopes": scopes,
        "registry_actor_kind": "service",
    }))
}

/// The task grant the booking agent carries: every action over the test
/// policy's services and location.
fn grant_claims() -> Value {
    json!({
        "registry_actor_kind": "agent",
        "registry_purpose": "registry-update",
        "registry_grant_id": "11111111-1111-4111-8111-111111111111",
        "registry_grant_source_issuer": "https://authority.test",
        "registry_grant_client": CLIENT,
        "registry_grant_resource": AUDIENCE,
        "registry_grant_exp": pinned_now().timestamp() + 600,
        "registry_grant_bounds": {
            "type": "booking",
            "permissions": [{
                "service": "registry-update",
                "location": "north-counter",
                "actions": [
                    "hold.create",
                    "hold.release",
                    "appointment.create",
                    "appointment.reschedule",
                    "appointment.cancel",
                ],
            }, {
                "service": "registry-review",
                "location": "north-counter",
                "actions": ["appointment.create"],
            }],
        },
        "identity": {"subject_reference": "synthetic-subject"},
        "registry_approver": "approver-1",
    })
}

fn agent_token() -> String {
    agent_token_for("principal-agent")
}

fn agent_token_with_grant_exp(grant_exp: i64) -> String {
    let mut claims = json!({
        "sub": "principal-agent",
        "azp": CLIENT,
        "registry_scopes": "booking-read booking-explain",
        "registry_actor_kind": "service",
    });
    let mut grant = grant_claims();
    grant["registry_grant_exp"] = json!(grant_exp);
    claims
        .as_object_mut()
        .expect("claims are an object")
        .extend(
            grant
                .as_object()
                .expect("grant claims are an object")
                .iter()
                .map(|(key, value)| (key.clone(), value.clone())),
        );
    token(claims)
}

fn agent_token_without_status_binding() -> String {
    let mut grant = grant_claims();
    grant["registry_grant_id"] = json!("grant-1");
    grant
        .as_object_mut()
        .expect("grant claims are an object")
        .remove("identity");
    let mut claims = json!({
        "sub": "principal-agent",
        "azp": CLIENT,
        "registry_scopes": "booking-read booking-explain",
        "registry_actor_kind": "service",
    });
    claims
        .as_object_mut()
        .expect("claims are an object")
        .extend(
            grant
                .as_object()
                .expect("grant claims are an object")
                .iter()
                .map(|(key, value)| (key.clone(), value.clone())),
        );
    token(claims)
}

/// A second booking agent, identical in scope and grant and different only in
/// subject, so what it may see is decided by ownership alone.
fn agent_token_for(subject: &str) -> String {
    let mut claims = json!({
        "sub": subject,
        "azp": CLIENT,
        "registry_scopes": "booking-read booking-explain",
        "registry_actor_kind": "service",
    });
    let object = claims.as_object_mut().unwrap();
    object.extend(
        grant_claims()
            .as_object()
            .unwrap()
            .iter()
            .map(|(key, value)| (key.clone(), value.clone())),
    );
    token(claims)
}

fn agent_token_for_service(service: &str) -> String {
    let mut grant = grant_claims();
    grant["registry_grant_bounds"]["permissions"] = json!([{
        "service": service,
        "location": "north-counter",
        "actions": ["appointment.create"],
    }]);
    let mut claims = json!({
        "sub": format!("principal-{service}"),
        "azp": CLIENT,
        "registry_scopes": "booking-read",
        "registry_actor_kind": "service",
    });
    claims
        .as_object_mut()
        .expect("the claims are an object")
        .extend(
            grant
                .as_object()
                .expect("the grant claims are an object")
                .iter()
                .map(|(key, value)| (key.clone(), value.clone())),
        );
    token(claims)
}

/// A complete admission request for `offering` at `slot`. The wire shape
/// carries no `rescheduleOf`: the exclusion is the runtime's to supply from
/// inside the reschedule transaction, and a caller who sends one is refused
/// as a malformed request.
fn admission(fx: &Fixture, offering: &str, slot: DateTime<Utc>) -> Value {
    json!({
        "offering": offering,
        "start": stamp(slot),
        "party": {"recipients": 1, "attendees": 1},
        "channel": null,
        "duplicateKey": null,
        "policyRevision": fx.revision,
        "windowRevision": null,
        "capabilities": [],
        "prerequisites": [],
    })
}

async fn selectable_interval_fixture() -> Fixture {
    let policy = POLICY.replacen(
        "durationMinutes: 30\n      bufferBeforeMinutes: 0\n      bufferAfterMinutes: 0",
        "durationMinutes: 30\n      durationSelection: {minimumMinutes: 30, maximumMinutes: 120, incrementMinutes: 30}\n      allowResourceSelection: true\n      openingCoverage: occupied-interval\n      bufferBeforeMinutes: 15\n      bufferAfterMinutes: 15",
        1,
    );
    let fx = fixture_publishing(
        &policy,
        &["north-counter".to_owned(), "two-counter".to_owned()],
    )
    .await;
    begin_current_test_writer(&fx.admin).await;
    fx.admin
        .execute(
            "INSERT INTO scheduling_pool_members(resource_id, pool_id, available) \
             VALUES('station-3','north-counter',true)",
            &[],
        )
        .await
        .expect("a second independently reservable member");
    commit_current_test_writer(&fx.admin).await;
    fx
}

#[tokio::test]
async fn selected_availability_binds_duration_resource_and_cursor() {
    let fx = selectable_interval_fixture().await;
    let (status, catalogue) = fx.get("/v1/offerings", &fx.reader).await;
    assert_eq!(status, StatusCode::OK, "{catalogue}");
    let offering = catalogue["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|offering| offering["id"] == OFFERING)
        .unwrap();
    assert_eq!(offering["durationSelection"]["maximumMinutes"], 120);
    assert_eq!(offering["allowResourceSelection"], true);
    assert_eq!(offering["pool"], "north-counter");
    assert_eq!(offering["openingCoverage"], "occupied-interval");
    let fixed = catalogue["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|offering| offering["id"] == SECOND_OFFERING)
        .unwrap();
    assert!(
        fixed.get("pool").is_none(),
        "a non-selectable offering does not expose its internal pool"
    );
    let uri = format!(
        "{}&durationMinutes=90&resource=station-3&limit=2",
        availability_uri(OFFERING, 300, 700)
    );
    let (status, first) = fx.get(&uri, &fx.reader).await;
    assert_eq!(status, StatusCode::OK, "{first}");
    let items = first["items"].as_array().expect("availability items");
    assert_eq!(items.len(), 2);
    for entry in items {
        assert_eq!(
            moment(entry, "end") - moment(entry, "start"),
            TimeDelta::minutes(90)
        );
        assert_eq!(entry["free"], 1, "only the selected member is counted");
    }
    let cursor = first["nextCursor"].as_str().expect("a continuation");
    let (status, second) = fx.get(&format!("{uri}&cursor={cursor}"), &fx.reader).await;
    assert_eq!(status, StatusCode::OK, "{second}");
    assert!(moment(&second["items"][0], "start") > moment(&items[1], "start"));
    for altered in [
        uri.replace("durationMinutes=90", "durationMinutes=60"),
        uri.replace("station-3", "station-1"),
    ] {
        let (status, _) = fx
            .get(&format!("{altered}&cursor={cursor}"), &fx.reader)
            .await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "selection changes cannot reuse a cursor"
        );
    }
    let (status, invalid) = fx
        .get(
            &format!(
                "{}&durationMinutes=45",
                availability_uri(OFFERING, 300, 700)
            ),
            &fx.reader,
        )
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{invalid}");
    let (status, strict) = fx
        .get(
            &format!(
                "{}&durationMinutes=30&resource=station-3",
                availability_uri(OFFERING, 750, 810)
            ),
            &fx.reader,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{strict}");
    assert_eq!(
        strict["items"].as_array().unwrap().len(),
        1,
        "cleanup must fit the strict opening"
    );
}

#[tokio::test]
async fn named_interval_commitments_are_atomic_and_replay_the_exact_choices() {
    let fx = selectable_interval_fixture().await;
    let start = first_slot(&fx, OFFERING, 300, 700).await;
    let mut request = admission(&fx, OFFERING, start);
    request["durationMinutes"] = json!(90);
    request["resource"] = json!("station-3");
    let body = json!({"admission": request});
    let (first, second) = tokio::join!(
        fx.post(
            "/v1/appointments",
            &fx.agent,
            "selected-first",
            body.clone()
        ),
        fx.post(
            "/v1/appointments",
            &fx.agent,
            "selected-second",
            body.clone()
        ),
    );
    let (success, success_key, refused) = if first.0 == StatusCode::CREATED {
        (first, "selected-first", second)
    } else {
        (second, "selected-second", first)
    };
    assert_eq!(success.0, StatusCode::CREATED, "{:?}", success.1);
    assert_eq!(refused.0, StatusCode::CONFLICT, "{:?}", refused.1);
    assert_eq!(refused.1["code"], "capacity.exhausted");
    assert_eq!(success.1["resource"], "station-3");
    assert_eq!(
        moment(&success.1, "end") - moment(&success.1, "start"),
        TimeDelta::minutes(90)
    );
    let replay = fx
        .post("/v1/appointments", &fx.agent, success_key, body.clone())
        .await;
    assert_eq!(replay, success, "same command retains its original outcome");
    let mut changed = body.clone();
    changed["admission"]["durationMinutes"] = json!(60);
    let (status, refusal) = fx
        .post("/v1/appointments", &fx.agent, success_key, changed)
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{refusal}");
    assert_eq!(refusal["code"], "idempotency.key-reused");
    let (status, explanation) = fx.get(
        &format!("/v1/availability/explain?offering={OFFERING}&start={}&durationMinutes=90&resource=station-3", stamp(start)),
        &fx.agent,
    ).await;
    assert_eq!(status, StatusCode::OK, "{explanation}");
    assert_eq!(
        explanation["publicCode"], "capacity.exhausted",
        "explain must evaluate the chosen member"
    );
    let mut independent = body;
    independent["admission"]["resource"] = json!("station-1");
    let (status, other) = fx
        .post(
            "/v1/appointments",
            &fx.agent,
            "selected-independent",
            independent,
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{other}");
    assert_eq!(other["resource"], "station-1");
}

fn stamp(moment: DateTime<Utc>) -> String {
    moment.to_rfc3339_opts(SecondsFormat::Secs, true)
}

fn moment(value: &Value, field: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(value[field].as_str().expect("an RFC 3339 field"))
        .expect("a parseable RFC 3339 field")
        .with_timezone(&Utc)
}

/// Every history event one claim recorded, in revision order, as its kind
/// and its detail document.
async fn history_details(fx: &Fixture, claim_id: &str) -> Vec<(String, Value)> {
    fx.admin
        .query(
            "SELECT kind, detail FROM scheduling_history WHERE claim_id=$1 ORDER BY revision",
            &[&Uuid::parse_str(claim_id).expect("a claim id")],
        )
        .await
        .expect("read the claim history")
        .iter()
        .map(|row| (row.get::<_, String>(0), row.get::<_, Value>(1)))
        .collect()
}

/// The field names of one history detail document, in sorted order.
fn detail_keys(detail: &Value) -> Vec<&str> {
    let mut keys = detail
        .as_object()
        .expect("a history detail object")
        .keys()
        .map(String::as_str)
        .collect::<Vec<_>>();
    keys.sort_unstable();
    keys
}

fn availability_uri(offering: &str, from_minutes: i64, to_minutes: i64) -> String {
    let now = pinned_now();
    format!(
        "/v1/availability?offering={offering}&start={}&end={}",
        stamp(now + TimeDelta::minutes(from_minutes)),
        stamp(now + TimeDelta::minutes(to_minutes)),
    )
}

/// The earliest bookable slot the offering lists in `[now + from, now + to]`.
/// The test policy's grid steps every 30 minutes around the clock, so every
/// window these tests use, all at least 110 minutes wide, always carries one.
async fn first_slot(
    fx: &Fixture,
    offering: &str,
    from_minutes: i64,
    to_minutes: i64,
) -> DateTime<Utc> {
    let (status, page) = fx
        .get(
            &availability_uri(offering, from_minutes, to_minutes),
            &fx.reader,
        )
        .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "availability answers over the window"
    );
    let start = page["items"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|entry| entry["kind"] == "slot")
        .and_then(|entry| entry["start"].as_str())
        .unwrap_or_else(|| panic!("a bookable slot inside [{from_minutes}, {to_minutes}] minutes"));
    DateTime::parse_from_rfc3339(start)
        .expect("a parseable slot start")
        .with_timezone(&Utc)
}

async fn slot_offered(
    fx: &Fixture,
    offering: &str,
    from_minutes: i64,
    to_minutes: i64,
    slot: DateTime<Utc>,
) -> bool {
    let (_, page) = fx
        .get(
            &availability_uri(offering, from_minutes, to_minutes),
            &fx.reader,
        )
        .await;
    page["items"].as_array().is_some_and(|items| {
        items.iter().any(|entry| {
            entry["kind"] == "slot"
                && DateTime::parse_from_rfc3339(entry["start"].as_str().unwrap_or_default())
                    .is_ok_and(|start| start.with_timezone(&Utc) == slot)
        })
    })
}

/// The first published start of `offering` whose next start is published too.
/// Both are inside one opening, so an appointment on the first can move onto
/// the second, and for an offering serving longer than its start increment
/// the two intervals overlap.
async fn first_overlapping_pair(
    fx: &Fixture,
    offering: &str,
    from_minutes: i64,
    to_minutes: i64,
) -> (DateTime<Utc>, DateTime<Utc>) {
    let (status, page) = fx
        .get(
            &availability_uri(offering, from_minutes, to_minutes),
            &fx.reader,
        )
        .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "availability answers over the window"
    );
    let starts: Vec<DateTime<Utc>> = page["items"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|entry| entry["kind"] == "slot")
        .filter_map(|entry| entry["start"].as_str())
        .filter_map(|start| DateTime::parse_from_rfc3339(start).ok())
        .map(|start| start.with_timezone(&Utc))
        .collect();
    starts
        .iter()
        .find_map(|start| {
            let next = *start + TimeDelta::minutes(30);
            starts.contains(&next).then_some((*start, next))
        })
        .unwrap_or_else(|| {
            panic!("two consecutive bookable starts inside [{from_minutes}, {to_minutes}] minutes")
        })
}

/// Book directly on a fresh slot of the default offering and return the
/// appointment.
async fn booked(fx: &Fixture, from_minutes: i64, to_minutes: i64, key: &str) -> (String, u64) {
    let slot = first_slot(fx, OFFERING, from_minutes, to_minutes).await;
    let (status, appointment) = fx
        .post(
            "/v1/appointments",
            &fx.agent,
            key,
            json!({"hold": null, "admission": admission(fx, OFFERING, slot)}),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "the direct create commits");
    (
        appointment["appointmentId"].as_str().unwrap().to_owned(),
        appointment["revision"].as_u64().unwrap(),
    )
}

fn case_reference(identifier: &str) -> Value {
    json!({
        "product": "registry-casework",
        "recordType": "case",
        "identifier": identifier,
    })
}

fn appointments_by_reference_uri(identifier: &str, limit: usize, cursor: Option<&str>) -> String {
    let mut uri = format!(
        "/v1/appointments?externalReferenceProduct=registry-casework&externalReferenceRecordType=case&externalReferenceIdentifier={identifier}&limit={limit}"
    );
    if let Some(cursor) = cursor {
        uri.push_str("&cursor=");
        uri.push_str(cursor);
    }
    uri
}

#[tokio::test]
async fn external_references_survive_the_lifecycle_and_filter_only_owned_appointments() {
    let fx = fixture().await;
    let reference = case_reference("case-1764");

    let held_slot = first_slot(&fx, OFFERING, 300, 440).await;
    let mut hold_admission = admission(&fx, OFFERING, held_slot);
    hold_admission["externalReferences"] = json!([reference.clone()]);
    let (status, hold) = fx
        .post("/v1/holds", &fx.agent, "referenced-hold", hold_admission)
        .await;
    assert_eq!(status, StatusCode::CREATED, "{hold}");
    assert_eq!(hold["externalReferences"], json!([reference.clone()]));
    let hold_id = hold["holdId"].as_str().expect("a hold identifier");

    let (status, confirmed) = fx
        .post(
            "/v1/appointments",
            &fx.agent,
            "referenced-confirmation",
            json!({"hold": hold_id, "admission": null}),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{confirmed}");
    assert_eq!(confirmed["externalReferences"], json!([reference.clone()]));
    let confirmed_id = confirmed["appointmentId"]
        .as_str()
        .expect("an appointment identifier")
        .to_owned();

    let moved_slot = first_slot(&fx, OFFERING, 480, 620).await;
    let (status, moved) = fx
        .post(
            &format!("/v1/appointments/{confirmed_id}/reschedule"),
            &fx.agent,
            "referenced-reschedule",
            json!({
                "observedRevision": confirmed["revision"],
                "admission": admission(&fx, OFFERING, moved_slot),
            }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{moved}");
    assert_eq!(moved["externalReferences"], json!([reference.clone()]));

    let mut relink_admission = admission(&fx, OFFERING, moved_slot);
    relink_admission["externalReferences"] = json!([case_reference("case-relinked")]);
    let (status, relink_refusal) = fx
        .post(
            &format!("/v1/appointments/{confirmed_id}/reschedule"),
            &fx.agent,
            "referenced-reschedule-relink",
            json!({
                "observedRevision": moved["revision"],
                "admission": relink_admission,
            }),
        )
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{relink_refusal}");
    assert_eq!(relink_refusal["code"], "request.unprocessable");

    let direct_slot = first_slot(&fx, OFFERING, 660, 800).await;
    let mut direct_admission = admission(&fx, OFFERING, direct_slot);
    direct_admission["externalReferences"] = json!([reference.clone()]);
    let direct_body = json!({"hold": null, "admission": direct_admission});
    let (status, direct) = fx
        .post(
            "/v1/appointments",
            &fx.agent,
            "referenced-direct",
            direct_body.clone(),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{direct}");
    assert_eq!(direct["externalReferences"], json!([reference.clone()]));
    let direct_id = direct["appointmentId"]
        .as_str()
        .expect("an appointment identifier")
        .to_owned();

    let (status, replayed) = fx
        .post(
            "/v1/appointments",
            &fx.agent,
            "referenced-direct",
            direct_body.clone(),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{replayed}");
    assert_eq!(replayed, direct, "an exact retry retains the references");
    let mut relinked = direct_body;
    relinked["admission"]["externalReferences"] = json!([case_reference("case-other")]);
    let (status, reused) = fx
        .post("/v1/appointments", &fx.agent, "referenced-direct", relinked)
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{reused}");
    assert_eq!(reused["code"], "idempotency.key-reused");

    let (status, cancelled) = fx
        .post(
            &format!("/v1/appointments/{direct_id}/cancel"),
            &fx.agent,
            "referenced-cancel",
            json!({"observedRevision": direct["revision"], "reason": null}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{cancelled}");
    assert_eq!(cancelled["state"], "cancelled");
    assert_eq!(cancelled["externalReferences"], json!([reference.clone()]));

    let first_uri = appointments_by_reference_uri("case-1764", 1, None);
    let (status, first_page) = fx.get(&first_uri, &fx.agent).await;
    assert_eq!(status, StatusCode::OK, "{first_page}");
    assert_eq!(first_page["items"].as_array().map(Vec::len), Some(1));
    let cursor = first_page["nextCursor"]
        .as_str()
        .expect("two matching appointments mint a continuation");
    let (status, second_page) = fx
        .get(
            &appointments_by_reference_uri("case-1764", 1, Some(cursor)),
            &fx.agent,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{second_page}");
    assert!(second_page["nextCursor"].is_null());
    let mut listed = vec![
        first_page["items"][0]["appointmentId"].as_str().unwrap(),
        second_page["items"][0]["appointmentId"].as_str().unwrap(),
    ];
    listed.sort_unstable();
    let mut expected = vec![confirmed_id.as_str(), direct_id.as_str()];
    expected.sort_unstable();
    assert_eq!(listed, expected);
    for appointment in [&first_page["items"][0], &second_page["items"][0]] {
        assert_eq!(
            appointment["externalReferences"],
            json!([reference.clone()])
        );
    }

    let other_actor = agent_token_for("principal-other");
    let (status, hidden) = fx.get(&first_uri, &other_actor).await;
    assert_eq!(status, StatusCode::OK, "{hidden}");
    assert_eq!(
        hidden["items"],
        json!([]),
        "owner scope hides both appointments"
    );
    let (status, foreign_cursor) = fx
        .get(
            &appointments_by_reference_uri("case-1764", 1, Some(cursor)),
            &other_actor,
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{foreign_cursor}");
    assert_eq!(foreign_cursor["code"], "cursor.invalid");
    let (status, foreign_filter) = fx
        .get(
            &appointments_by_reference_uri("case-other", 1, Some(cursor)),
            &fx.agent,
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{foreign_filter}");
    assert_eq!(foreign_filter["code"], "cursor.invalid");

    let no_read_scope = token(json!({
        "sub": "principal-no-read",
        "azp": CLIENT,
        "registry_scopes": "booking-explain",
        "registry_actor_kind": "service",
    }));
    let (status, blocked) = fx.get(&first_uri, &no_read_scope).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{blocked}");
    assert_eq!(blocked["code"], "profile.not-authorized");
}

/// Issue #1914. An orchestrator that booked under a task grant learns the
/// outcome after the grant has expired by reading, not by replaying: the
/// expired grant is refused at the door on every `/v1` route, a grantless
/// read token for the same issuer and subject finds the appointment by its
/// external reference, and another principal sees nothing.
#[tokio::test]
async fn a_booking_stays_observable_by_reference_after_its_grant_expires() {
    let fx = fixture().await;
    let reference = case_reference("case-1914");
    let reference_uri = appointments_by_reference_uri("case-1914", 10, None);

    let slot = first_slot(&fx, OFFERING, 300, 440).await;
    let mut referenced = admission(&fx, OFFERING, slot);
    referenced["externalReferences"] = json!([reference.clone()]);
    let body = json!({"hold": null, "admission": referenced});
    let (status, booked) = fx
        .post(
            "/v1/appointments",
            &fx.agent,
            "orchestrated-booking",
            body.clone(),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{booked}");
    let appointment_id = booked["appointmentId"]
        .as_str()
        .expect("an appointment identifier")
        .to_owned();

    // The grant's expiry is simulated, not waited for: the same principal
    // presents a token whose grant deadline lies two days before the pinned
    // instant (tomorrow at ten), so the edge, which judges the deadline
    // against the system clock, refuses it as lapsed. No capacity clock is
    // involved: the lapsed token is refused before any transaction opens,
    // and the reads that follow consult no clock.
    let mut lapsed_claims = grant_claims();
    lapsed_claims["registry_grant_exp"] = json!(pinned_now().timestamp() - 2 * 86_400);
    let lapsed_object = lapsed_claims
        .as_object_mut()
        .expect("the grant claims are an object");
    lapsed_object.insert("sub".to_owned(), json!("principal-agent"));
    lapsed_object.insert("azp".to_owned(), json!(CLIENT));
    lapsed_object.insert(
        "registry_scopes".to_owned(),
        json!("booking-read booking-explain"),
    );
    let lapsed = token(lapsed_claims);

    let (status, problem) = fx
        .post("/v1/appointments", &lapsed, "orchestrated-booking", body)
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{problem}");
    assert_eq!(
        problem["code"], "profile.not-authorized",
        "a replay needs a live grant"
    );
    let (status, problem) = fx.get(&reference_uri, &lapsed).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{problem}");
    assert_eq!(
        problem["code"], "profile.not-authorized",
        "an expired grant refuses the whole token, its read scope included"
    );
    let (status, problem) = fx
        .get(&format!("/v1/appointments/{appointment_id}"), &lapsed)
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{problem}");
    assert_eq!(
        problem["code"], "profile.not-authorized",
        "an expired grant refuses a read by identifier too"
    );

    let same_principal = token(json!({
        "sub": "principal-agent",
        "azp": CLIENT,
        "registry_scopes": "booking-read",
        "registry_actor_kind": "service",
    }));
    let (status, page) = fx.get(&reference_uri, &same_principal).await;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert!(page["nextCursor"].is_null(), "{page}");
    let items = page["items"].as_array().expect("a page of appointments");
    assert_eq!(items.len(), 1, "{page}");
    assert_eq!(items[0]["appointmentId"], json!(appointment_id));
    assert_eq!(items[0]["state"], "confirmed");
    assert_eq!(items[0]["externalReferences"], json!([reference.clone()]));
    let (status, read) = fx
        .get(
            &format!("/v1/appointments/{appointment_id}"),
            &same_principal,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{read}");
    assert_eq!(read["appointmentId"], json!(appointment_id));
    assert_eq!(read["externalReferences"], json!([reference]));

    let (status, hidden) = fx.get(&reference_uri, &fx.reader).await;
    assert_eq!(status, StatusCode::OK, "{hidden}");
    assert_eq!(
        hidden["items"],
        json!([]),
        "listing is scoped to the principal that booked"
    );
    let (status, refused) = fx
        .get(&format!("/v1/appointments/{appointment_id}"), &fx.reader)
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{refused}");
    assert_eq!(refused["code"], "operation.not-authorized");
}

/// The owner of a hold or an appointment is the verified issuer and subject
/// that booked it, not the pseudonym `audit.hashKeyRef` keys over them. This
/// pins what the operator and recovery documentation promise: an edge serving
/// the same deployment under a rotated audit key still recognises the caller
/// that booked. Its listing by external reference, a cursor it was handed
/// before the rotation, a read by identifier, a reschedule, a cancel, a hold
/// release, and its hold ceiling all still find its claims, and another
/// principal is refused exactly as before the rotation.
#[tokio::test]
async fn rotating_the_audit_key_keeps_existing_claims_with_their_owner() {
    let fx = fixture().await;
    let reference = case_reference("case-rotation");
    let reference_uri = appointments_by_reference_uri("case-rotation", 10, None);

    let mut booked = Vec::new();
    for (start, key) in [(300, "rotation-booking"), (450, "rotation-second")] {
        let slot = first_slot(&fx, OFFERING, start, start + 140).await;
        let mut referenced = admission(&fx, OFFERING, slot);
        referenced["externalReferences"] = json!([reference.clone()]);
        let (status, appointment) = fx
            .post(
                "/v1/appointments",
                &fx.agent,
                key,
                json!({"hold": null, "admission": referenced}),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{appointment}");
        booked.push(appointment);
    }
    let appointment_id = booked[0]["appointmentId"]
        .as_str()
        .expect("an appointment identifier")
        .to_owned();
    let revision = booked[0]["revision"].as_u64().expect("a revision");
    let second_id = booked[1]["appointmentId"]
        .as_str()
        .expect("an appointment identifier")
        .to_owned();
    let hold_slot = first_slot(&fx, OFFERING, 600, 740).await;
    let (status, hold) = fx
        .post(
            "/v1/holds",
            &fx.agent,
            "rotation-hold",
            admission(&fx, OFFERING, hold_slot),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{hold}");
    let hold_id = hold["holdId"]
        .as_str()
        .expect("a hold identifier")
        .to_owned();
    let reschedule_slot = first_slot(&fx, OFFERING, 900, 1040).await;

    let same_principal = token(json!({
        "sub": "principal-agent",
        "azp": CLIENT,
        "registry_scopes": "booking-read",
        "registry_actor_kind": "service",
    }));
    let (status, first_page) = fx
        .get(
            &appointments_by_reference_uri("case-rotation", 1, None),
            &same_principal,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{first_page}");
    let cursor = first_page["nextCursor"]
        .as_str()
        .expect("a second page under the key it booked with")
        .to_owned();
    let first_listed = first_page["items"][0]["appointmentId"].clone();

    // The same store, policy, revision, and audit destination, served under
    // another audit hash key: an operator's `audit.hashKeyRef` rotation.
    let policy = read_policy(POLICY).expect("the booking test policy");
    let digest = policy.policy_digest();
    let rotated_key = AuditHashSecret::new(vec![0x24; 32]).expect("the rotated audit hash secret");
    let rotated = router(HttpState {
        posture: registry_platform_config::PostureReport::new(
            registry_booking::config::DEFAULT_POSTURE,
        ),
        service: Arc::new(
            BookingService::new(
                fx.store.clone(),
                policy,
                PROJECT_ID.to_owned(),
                i64::try_from(fx.revision).expect("a bounded policy revision"),
                digest,
                AuditKeyHasher::Keyed(rotated_key),
                fx.audit.clone(),
                7,
                &authenticator(),
            )
            .with_hooks(fx.hooks.clone()),
        ),
        authenticator: Arc::new(authenticator()),
    });
    let through_rotated = |method: &str, uri: String, token: &str, key: Option<&str>, body| {
        send(
            rotated.clone(),
            method.to_owned(),
            uri,
            token.to_owned(),
            key.map(str::to_owned),
            body,
        )
    };

    // Another principal is refused under the rotated key exactly as it was
    // under the original one, and changes nothing.
    let other = agent_token_for("principal-other");
    let (status, page) = through_rotated("GET", reference_uri.clone(), &other, None, None).await;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert_eq!(page["items"], json!([]), "another principal sees nothing");
    let (status, refused) = through_rotated(
        "GET",
        appointments_by_reference_uri("case-rotation", 1, Some(&cursor)),
        &other,
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{refused}");
    assert_eq!(refused["code"], "cursor.invalid");
    let (status, refused) = through_rotated(
        "GET",
        format!("/v1/appointments/{appointment_id}"),
        &other,
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{refused}");
    assert_eq!(refused["code"], "operation.not-authorized");
    let (status, refused) = through_rotated(
        "POST",
        format!("/v1/appointments/{appointment_id}/reschedule"),
        &other,
        Some("rotation-foreign-reschedule"),
        Some(json!({
            "observedRevision": revision,
            "admission": admission(&fx, OFFERING, reschedule_slot),
        })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{refused}");
    assert_eq!(refused["code"], "operation.not-authorized");
    let (status, refused) = through_rotated(
        "POST",
        format!("/v1/appointments/{appointment_id}/cancel"),
        &other,
        Some("rotation-foreign-cancel"),
        Some(json!({"observedRevision": revision, "reason": null})),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{refused}");
    assert_eq!(refused["code"], "operation.not-authorized");
    let (status, refused) =
        through_rotated("DELETE", format!("/v1/holds/{hold_id}"), &other, None, None).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{refused}");
    assert_eq!(refused["code"], "operation.not-authorized");
    for claim_id in [&appointment_id, &hold_id] {
        let state = fx
            .admin
            .query_one(
                "SELECT state FROM scheduling_claims WHERE claim_id = $1::text::uuid",
                &[claim_id],
            )
            .await
            .expect("read the claim's state");
        assert_eq!(state.get::<_, String>(0), "active", "{claim_id}");
    }

    // The caller that booked still lists, pages, and reads its claims.
    let (status, page) =
        through_rotated("GET", reference_uri.clone(), &same_principal, None, None).await;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert_eq!(
        page["items"].as_array().map(Vec::len),
        Some(2),
        "after the rotation the caller that booked still finds both bookings: {page}"
    );
    let (status, second_page) = through_rotated(
        "GET",
        appointments_by_reference_uri("case-rotation", 1, Some(&cursor)),
        &same_principal,
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{second_page}");
    let mut listed = vec![
        first_listed,
        second_page["items"][0]["appointmentId"].clone(),
    ];
    listed.sort_by_key(ToString::to_string);
    let mut expected = vec![json!(appointment_id), json!(second_id)];
    expected.sort_by_key(ToString::to_string);
    assert_eq!(
        listed, expected,
        "the cursor handed out before the rotation still pages"
    );
    let (status, read) = through_rotated(
        "GET",
        format!("/v1/appointments/{appointment_id}"),
        &same_principal,
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{read}");
    assert_eq!(read["appointmentId"], json!(appointment_id));

    // Its hold made before the rotation still counts against its ceiling of
    // two: one more hold is admitted, and the next is refused.
    let (status, admitted) = through_rotated(
        "POST",
        "/v1/holds".to_owned(),
        &fx.agent,
        Some("rotation-ceiling-second"),
        Some(admission(
            &fx,
            OFFERING,
            first_slot(&fx, OFFERING, 1100, 1240).await,
        )),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{admitted}");
    let (status, refused) = through_rotated(
        "POST",
        "/v1/holds".to_owned(),
        &fx.agent,
        Some("rotation-ceiling-third"),
        Some(admission(
            &fx,
            OFFERING,
            first_slot(&fx, OFFERING, 1300, 1440).await,
        )),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{refused}");
    assert_eq!(refused["code"], "capacity.exhausted");

    // And it still acts on them.
    let (status, rescheduled) = through_rotated(
        "POST",
        format!("/v1/appointments/{appointment_id}/reschedule"),
        &fx.agent,
        Some("rotation-reschedule"),
        Some(json!({
            "observedRevision": revision,
            "admission": admission(&fx, OFFERING, reschedule_slot),
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{rescheduled}");
    let rescheduled_revision = rescheduled["revision"].as_u64().expect("a revision");
    assert_eq!(rescheduled_revision, revision + 1);
    let (status, cancelled) = through_rotated(
        "POST",
        format!("/v1/appointments/{appointment_id}/cancel"),
        &fx.agent,
        Some("rotation-cancel"),
        Some(json!({"observedRevision": rescheduled_revision, "reason": null})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{cancelled}");
    assert_eq!(cancelled["state"], "cancelled");
    let (status, released) = through_rotated(
        "DELETE",
        format!("/v1/holds/{hold_id}"),
        &fx.agent,
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{released}");
}

async fn hook_fixture() -> Fixture {
    hook_fixture_at("http://127.0.0.1:9/booking-hooks").await
}

/// A deployment publishing the observer policy, with the activation record
/// naming the package its hook worker serves, as `bookingctl apply`
/// records it, since the worker checks that record in every transaction.
async fn hook_fixture_at(hook_url: &str) -> Fixture {
    use registry_platform_config::Posture;
    hook_fixture_postures(hook_url, Posture::Production, Posture::Production, 1).await
}

async fn hook_fixture_postures(
    hook_url: &str,
    recorded: registry_platform_config::Posture,
    worker: registry_platform_config::Posture,
    maximum_attempts: u8,
) -> Fixture {
    let policy = read_policy(&observer_policy()).expect("the booking hook policy");
    let fx = fixture_publishing_with_hook_and_status(
        &database_url(),
        policy,
        &["north-counter".to_owned(), "two-counter".to_owned()],
        hook_url,
        None,
        worker,
        maximum_attempts,
    )
    .await;
    registry_platform_activation::append_activation(
        &fx.admin,
        &activation_layout(),
        &registry_platform_activation::NewActivation {
            activation_id: Uuid::new_v4(),
            package_digest: PACKAGE_DIGEST,
            database_id: DATABASE_ID,
            operator_reference_hash: None,
            backup_references: &[],
            role_mode: RoleMode::Single,
            runtime_role: Some("booking_test"),
            posture: recorded,
        },
    )
    .await
    .expect("record the fixture activation");
    fx
}

async fn captured_hook_envelopes(
    fx: &Fixture,
) -> Vec<(String, String, String, i64, HookEnvelope, Vec<u8>)> {
    fx.admin
        .query(
            "SELECT event_type, trigger, record_reference, record_revision, payload
               FROM registry_outbox ORDER BY outbox_id",
            &[],
        )
        .await
        .expect("read the captured hook outbox")
        .into_iter()
        .map(|row| {
            let payload = row.get::<_, Vec<u8>>(4);
            let envelope = HookEnvelope::from_canonical_bytes(
                &payload,
                &EnvelopeLimits::tightened_to(16 * 1024),
            )
            .expect("the stored hook envelope is canonical");
            (
                row.get(0),
                row.get(1),
                row.get(2),
                row.get(3),
                envelope,
                payload,
            )
        })
        .collect()
}

#[tokio::test]
async fn appointment_hooks_capture_matching_lifecycle_rows_with_bounded_projection() {
    let fx = hook_fixture().await;
    let first = first_slot(&fx, OFFERING, 300, 440).await;
    let mut create = admission(&fx, OFFERING, first);
    create["duplicateKey"] = json!("HOOK_DUPLICATE_CANARY");
    create["externalReferences"] = json!([case_reference("HOOK_REFERENCE_CANARY")]);
    let (status, confirmed) = fx
        .post(
            "/v1/appointments",
            &fx.agent,
            "hook-confirmed",
            json!({"hold": null, "admission": create}),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "confirmation commits");
    let appointment_id = confirmed["appointmentId"]
        .as_str()
        .expect("an appointment id")
        .to_owned();
    let first_revision = confirmed["revision"].as_u64().expect("a revision");

    let second = first_slot(&fx, OFFERING, 480, 620).await;
    let (status, rescheduled) = fx
        .post(
            &format!("/v1/appointments/{appointment_id}/reschedule"),
            &fx.agent,
            "hook-rescheduled",
            json!({
                "observedRevision": first_revision,
                "admission": admission(&fx, OFFERING, second),
            }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "reschedule commits");
    let second_revision = rescheduled["revision"].as_u64().expect("a revision");

    let (status, cancelled) = fx
        .post(
            &format!("/v1/appointments/{appointment_id}/cancel"),
            &fx.agent,
            "hook-cancelled",
            json!({
                "observedRevision": second_revision,
                "reason": "HOOK_REASON_CANARY",
            }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "cancellation commits");

    let captured = captured_hook_envelopes(&fx).await;
    assert_eq!(captured.len(), 3, "one event per matching lifecycle hook");
    let expected = [
        (
            "confirmed-observer",
            "appointment.confirmed",
            &confirmed,
            json!({
                "appointmentId": appointment_id,
                "offering": OFFERING,
                "start": confirmed["start"],
                "end": confirmed["end"],
                "revision": confirmed["revision"],
                "policyRevision": confirmed["policyRevision"],
                "state": "confirmed",
            }),
        ),
        (
            "rescheduled-observer",
            "appointment.rescheduled",
            &rescheduled,
            json!({
                "appointmentId": appointment_id,
                "offering": OFFERING,
                "start": rescheduled["start"],
                "end": rescheduled["end"],
                "revision": rescheduled["revision"],
                "policyRevision": rescheduled["policyRevision"],
                "state": "confirmed",
            }),
        ),
        (
            "cancelled-observer",
            "appointment.cancelled",
            &cancelled,
            json!({
                "appointmentId": appointment_id,
                "revision": cancelled["revision"],
                "state": "cancelled",
            }),
        ),
    ];

    for ((event_type, trigger, reference, revision, envelope, payload), expected) in
        captured.iter().zip(expected)
    {
        let (expected_type, expected_trigger, response, expected_data) = expected;
        assert_eq!(event_type, expected_type);
        assert_eq!(trigger, expected_trigger);
        assert_eq!(envelope.event_type, expected_type);
        assert_eq!(reference, &format!("/v1/appointments/{appointment_id}"));
        assert_eq!(envelope.subject.reference(), *reference);
        assert_eq!(envelope.subject.revision(), *revision);
        assert!(matches!(
            envelope.subject,
            registry_platform_hooks::EventSubject::Record { .. }
        ));
        assert_eq!(json!(*revision), response["revision"]);
        assert_eq!(envelope.data, expected_data);
        assert_eq!(
            envelope.source,
            format!("urn:registrystack:booking:{PROJECT_ID}")
        );
        assert!(envelope
            .dataschema
            .starts_with("urn:registrystack:booking:hook-data:sha256:"));
        assert_eq!(envelope.causation.root, envelope.id);
        assert_eq!(envelope.causation.parent, None);
        assert_eq!(envelope.causation.hop, 0);

        let spelled = std::str::from_utf8(payload).expect("the envelope is UTF-8 JSON");
        for canary in [
            "HOOK_DUPLICATE_CANARY",
            "HOOK_REASON_CANARY",
            "HOOK_REFERENCE_CANARY",
            "principal-agent",
            "registry_grant_id",
        ] {
            assert!(!spelled.contains(canary), "payload leaked {canary}");
        }
        for excluded in [
            "actor",
            "reason",
            "duplicateKey",
            "externalReferences",
            "resource",
            "channel",
        ] {
            assert!(
                envelope.data.get(excluded).is_none(),
                "projection exposed {excluded}"
            );
        }
    }

    let delivery_count: i64 = fx
        .admin
        .query_one("SELECT count(*) FROM registry_webhook_deliveries", &[])
        .await
        .expect("read captured platform delivery rows")
        .get(0);
    assert_eq!(delivery_count, 3, "every envelope has one delivery row");
}

#[tokio::test]
async fn a_hook_capture_failure_rolls_back_the_whole_appointment_transaction() {
    let fx = hook_fixture().await;
    fx.admin
        .batch_execute(
            "ALTER TABLE registry_outbox
             ADD CONSTRAINT test_refuse_hook_capture
             CHECK (event_type <> 'confirmed-observer')",
        )
        .await
        .expect("install the hook capture failure seam");

    let slot = first_slot(&fx, OFFERING, 300, 440).await;
    let (status, problem) = fx
        .post(
            "/v1/appointments",
            &fx.agent,
            "hook-rollback",
            json!({"hold": null, "admission": admission(&fx, OFFERING, slot)}),
        )
        .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(problem["code"], "service.unavailable");

    let row = fx
        .admin
        .query_one(
            "SELECT
                 (SELECT count(*) FROM scheduling_claims),
                 (SELECT count(*) FROM scheduling_history),
                 (SELECT count(*) FROM scheduling_attempts),
                 (SELECT count(*) FROM registry_outbox),
                 (SELECT count(*) FROM registry_webhook_deliveries)",
            &[],
        )
        .await
        .expect("read the rolled-back commitment tables");
    let counts = (0..5)
        .map(|index| row.get::<_, i64>(index))
        .collect::<Vec<_>>();
    assert_eq!(counts, vec![0, 0, 0, 0, 0]);
    assert!(
        slot_offered(&fx, OFFERING, 300, 440, slot).await,
        "the failed hook capture did not consume capacity"
    );
}

#[tokio::test]
async fn hook_delivery_requires_the_workers_posture_to_match() {
    use registry_platform_config::Posture;

    let destination = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/booking-hooks"))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&destination)
        .await;
    let url = format!("{}/booking-hooks", destination.uri());
    for worker in [Posture::Development, Posture::Production] {
        let mut fx = hook_fixture_postures(&url, Posture::Development, worker, 1).await;
        let transaction = fx.admin.transaction().await.unwrap();
        let verified = registry_platform_hooks::delivery::verify_active_package(
            &transaction,
            &activation_layout(),
            DATABASE_ID,
            PACKAGE_DIGEST,
            worker,
            1000,
        )
        .await;
        transaction.rollback().await.unwrap();
        if worker == Posture::Development {
            verified.unwrap();
        } else {
            assert!(matches!(
                verified,
                Err(registry_platform_hooks::delivery::DeliveryError::Unavailable)
            ));
        }
        booked(&fx, 300, 440, "hook-posture").await;
        let result = fx
            .hooks
            .delivery_service(fx.store.clone(), fx.audit.clone())
            .deliver_once()
            .await;
        if worker == Posture::Development {
            assert_eq!(result.unwrap(), DeliveryOutcome::Delivered);
        } else {
            assert!(matches!(
                result,
                Err(registry_platform_hooks::delivery::DeliveryError::Unavailable)
            ));
        }
    }

    let requests = destination.received_requests().await.unwrap();
    assert_eq!(requests.len(), 1);
    let request = &requests[0];
    // The shared assertion checks the complete header set, excluding HTTP framing.
    let content = signed_webhook_content(&request.headers, &request.body);
    verify(
        &webhook_keys(b"0123456789abcdef0123456789abcdef"),
        content,
        std::time::SystemTime::now(),
        DELIVERY_TOLERANCE,
    )
    .expect("the loopback request has a valid signature and only protocol headers");
}

#[tokio::test]
async fn observer_hook_response_posture_is_enforced_by_the_activated_worker() {
    use registry_platform_config::Posture;

    for (posture, outcome, state, reason) in [
        (
            Posture::Production,
            DeliveryOutcome::DeadLettered,
            "dead-lettered",
            Some("destination-policy-refused"),
        ),
        (
            Posture::Development,
            DeliveryOutcome::Delivered,
            "delivered",
            None,
        ),
    ] {
        let receiver = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/booking-hooks"))
            .respond_with(
                ResponseTemplate::new(204).append_header("registry-posture", "development"),
            )
            .expect(1)
            .mount(&receiver)
            .await;
        let fx = hook_fixture_postures(
            &format!("{}/booking-hooks", receiver.uri()),
            posture,
            posture,
            1,
        )
        .await;
        let (_, revision) = booked(&fx, 300, 440, "hook-peer-posture").await;
        assert_eq!(revision, 1);
        let captured = captured_hook_envelopes(&fx).await;
        let (_, _, _, _, envelope, payload) = &captured[0];
        let delivery = fx
            .hooks
            .delivery_service(fx.store.clone(), fx.audit.clone());
        assert_eq!(delivery.deliver_once().await.unwrap(), outcome);
        let row = fx
            .admin
            .query_one(
                "SELECT s.state, s.attempt, s.dead_letter_reason, d.operator_replay
               FROM registry_webhook_delivery_state s JOIN registry_webhook_deliveries d
                 USING (event_id, compiled_delivery_id)",
                &[],
            )
            .await
            .unwrap();
        assert_eq!(row.get::<_, String>(0), state);
        assert_eq!(row.get::<_, i16>(1), 1);
        assert_eq!(row.get::<_, Option<String>>(2).as_deref(), reason);
        assert!(!row.get::<_, bool>(3));
        let audit = hook_delivery_entries(&fx);
        assert_eq!(audit[1]["record"]["outcome"], reason.unwrap_or("delivered"));
        let requests = receiver.received_requests().await.unwrap();
        assert_eq!(requests.len(), 1);
        let request = &requests[0];
        assert_eq!(&request.body, payload);
        let content = signed_webhook_content(&request.headers, &request.body);
        assert_eq!(content.id, envelope.id);
        verify(
            &webhook_keys(b"0123456789abcdef0123456789abcdef"),
            content,
            std::time::SystemTime::now(),
            DELIVERY_TOLERANCE,
        )
        .unwrap();
    }
}

// The v0.62.0 appointment.confirmed projection in observer_policy(), with its
// original registry.scheduling-hook-data/v1 digest. The delivery row stores
// the schema independently of the outbox payload.
const PREDECESSOR_OBSERVER_SCHEMA: &str =
    "urn:registrystack:scheduling:hook-data:sha256:ce35fa9613b9d1fb37da5a29061044e32e3cac1e3d2847fddb9625c7c790de9d";
const PREDECESSOR_OBSERVER_SOURCE: &str = "urn:registrystack:scheduling:commitments-test";

/// Construct a retained row using the fixture owner. Recompute the digest
/// even for the negative cases so a digest mismatch cannot mask a bad source.
async fn seed_observer_envelope(
    fx: &Fixture,
    source: &str,
    body_schema: &str,
    retained_schema: &str,
) -> (String, Vec<u8>) {
    booked(fx, 300, 440, "hook-retained").await;
    let (_, _, _, _, mut envelope, _) = captured_hook_envelopes(fx).await.pop().unwrap();
    assert_eq!(
        envelope.source,
        format!("urn:registrystack:booking:{PROJECT_ID}")
    );
    assert!(envelope
        .dataschema
        .starts_with("urn:registrystack:booking:hook-data:"));
    envelope.source = source.to_owned();
    envelope.dataschema = body_schema.to_owned();
    let bytes = envelope
        .to_canonical_bytes(&EnvelopeLimits::tightened_to(16 * 1024))
        .unwrap();
    assert_eq!(
        fx.admin
            .execute(
                "WITH changed AS (
                 UPDATE registry_outbox SET payload = $1 RETURNING event_id, payload
             )
             UPDATE registry_webhook_deliveries d
                SET data_schema = $2, payload_digest = sha256(changed.payload)
               FROM changed WHERE d.event_id = changed.event_id",
                &[&bytes, &retained_schema],
            )
            .await
            .unwrap(),
        1
    );
    (envelope.id, bytes)
}

#[tokio::test]
async fn retained_observer_hook_retries_the_original_signed_body_after_restart() {
    use registry_platform_config::Posture;

    let receiver = MockServer::start().await;
    for (priority, status) in [(1, 503), (2, 204)] {
        Mock::given(method("POST"))
            .and(path("/booking-hooks"))
            .respond_with(ResponseTemplate::new(status))
            .with_priority(priority)
            .up_to_n_times(1)
            .expect(1)
            .mount(&receiver)
            .await;
    }
    let fx = hook_fixture_postures(
        &format!("{}/booking-hooks", receiver.uri()),
        Posture::Production,
        Posture::Production,
        2,
    )
    .await;
    let (id, bytes) = seed_observer_envelope(
        &fx,
        PREDECESSOR_OBSERVER_SOURCE,
        PREDECESSOR_OBSERVER_SCHEMA,
        PREDECESSOR_OBSERVER_SCHEMA,
    )
    .await;
    let worker = || {
        fx.hooks
            .delivery_service(fx.store.clone(), fx.audit.clone())
    };
    assert_eq!(
        worker().deliver_once().await.unwrap(),
        DeliveryOutcome::RetryScheduled
    );
    assert_eq!(receiver.received_requests().await.unwrap().len(), 1);
    assert_eq!(
        fx.admin.execute(
            "UPDATE registry_webhook_delivery_state SET next_attempt_at = transaction_timestamp()
              WHERE state = 'pending' AND attempt = 1", &[],
        ).await.unwrap(), 1
    );
    assert_eq!(
        worker().deliver_once().await.unwrap(),
        DeliveryOutcome::Delivered
    );
    assert_eq!(
        worker().deliver_once().await.unwrap(),
        DeliveryOutcome::Idle
    );
    let requests = receiver.received_requests().await.unwrap();
    assert_eq!(requests.len(), 2);
    for request in requests {
        assert_eq!(request.body, bytes);
        let content = signed_webhook_content(&request.headers, &request.body);
        assert_eq!(content.id, id);
        verify(
            &webhook_keys(b"0123456789abcdef0123456789abcdef"),
            content,
            std::time::SystemTime::now(),
            DELIVERY_TOLERANCE,
        )
        .unwrap();
    }
}

#[tokio::test]
async fn retained_observer_hook_refuses_unbound_sources_before_http() {
    let receiver = MockServer::start().await;
    let url = format!("{}/booking-hooks", receiver.uri());
    let old = PREDECESSOR_OBSERVER_SCHEMA;
    let current = "urn:registrystack:booking:hook-data:sha256:742801b0fdfbaade8f8505d2fbc84b70589973c6faa25611739b4ac17beadf9a";
    let malformed = "urn:registrystack:scheduling:hook-data:sha256:abc";
    for (source, body_schema, stored_schema) in [
        ("urn:registrystack:scheduling:other-project", old, old),
        ("urn:registrystack:booking:commitments-test", old, old),
        (PREDECESSOR_OBSERVER_SOURCE, current, current),
        (PREDECESSOR_OBSERVER_SOURCE, old, current),
        (PREDECESSOR_OBSERVER_SOURCE, malformed, malformed),
    ] {
        let fx = hook_fixture_at(&url).await;
        seed_observer_envelope(&fx, source, body_schema, stored_schema).await;
        let worker = fx
            .hooks
            .delivery_service(fx.store.clone(), fx.audit.clone());
        assert_eq!(
            worker.deliver_once().await.unwrap(),
            DeliveryOutcome::DeadLettered,
            "{source} / {stored_schema}"
        );
        assert_eq!(
            hook_delivery_entries(&fx)[1]["record"]["outcome"],
            "payload-refused"
        );
        assert!(receiver.received_requests().await.unwrap().is_empty());
    }
}

#[tokio::test]
async fn production_observer_hook_retries_a_development_response_after_backoff() {
    use registry_platform_config::Posture;

    let receiver = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/booking-hooks"))
        .respond_with(ResponseTemplate::new(204).append_header("registry-posture", "development"))
        .with_priority(1)
        .up_to_n_times(1)
        .expect(1)
        .mount(&receiver)
        .await;
    Mock::given(method("POST"))
        .and(path("/booking-hooks"))
        .respond_with(ResponseTemplate::new(204))
        .with_priority(2)
        .expect(1)
        .mount(&receiver)
        .await;
    let fx = hook_fixture_postures(
        &format!("{}/booking-hooks", receiver.uri()),
        Posture::Production,
        Posture::Production,
        2,
    )
    .await;
    let (appointment_id, revision) = booked(&fx, 300, 440, "hook-peer-posture-retry").await;
    let claim_id = Uuid::parse_str(&appointment_id).expect("an appointment UUID");
    let appointment_state = || async {
        let row = fx
            .admin
            .query_one(
                "SELECT c.revision,
                        (SELECT count(*) FROM scheduling_history WHERE claim_id = c.claim_id),
                        (SELECT count(*) FROM scheduling_attempts
                          WHERE receipt->'claim'->>'claimId' = c.claim_id::text)
                   FROM scheduling_claims c WHERE c.claim_id = $1",
                &[&claim_id],
            )
            .await
            .expect("read the booked appointment revision and scoped history and receipt counts");
        (
            row.get::<_, i64>(0),
            row.get::<_, i64>(1),
            row.get::<_, i64>(2),
        )
    };
    let before = appointment_state().await;
    assert_eq!(before, (i64::try_from(revision).unwrap(), 1, 1));
    let captured = captured_hook_envelopes(&fx).await;
    assert_eq!(captured.len(), 1);
    let (_, _, _, _, envelope, payload) = &captured[0];
    let event_id = Uuid::parse_str(&envelope.id).expect("a hook event UUID");
    let delivery = fx
        .hooks
        .delivery_service(fx.store.clone(), fx.audit.clone());

    assert_eq!(
        delivery.deliver_once().await.unwrap(),
        DeliveryOutcome::RetryScheduled
    );
    let pending = fx
        .admin
        .query_one(
            "SELECT s.state, s.attempt,
                    s.next_attempt_at = s.updated_at + interval '30 seconds',
                    s.dead_letter_reason, d.operator_replay,
                    s.handler_message IS NULL AND s.handler_message_digest IS NULL,
                    s.proposal_disposition IS NULL AND s.proposal_resulting_revision IS NULL
                        AND s.proposal_code IS NULL AND s.proposal_summary IS NULL
               FROM registry_webhook_delivery_state s JOIN registry_webhook_deliveries d
                 USING (event_id, compiled_delivery_id)
              WHERE s.event_id = $1",
            &[&event_id],
        )
        .await
        .unwrap();
    assert_eq!(pending.get::<_, String>(0), "pending");
    assert_eq!(pending.get::<_, i16>(1), 1);
    assert!(pending.get::<_, bool>(2));
    assert!(pending.get::<_, Option<String>>(3).is_none());
    assert!(!pending.get::<_, bool>(4));
    assert!(
        pending.get::<_, bool>(5),
        "no handler message or digest was stored"
    );
    assert!(pending.get::<_, bool>(6), "no Proposal state was stored");
    assert_eq!(
        appointment_state().await,
        before,
        "the refused reply preserves the appointment revision, history and receipts"
    );
    assert_eq!(
        delivery.deliver_once().await.unwrap(),
        DeliveryOutcome::Idle
    );
    assert_eq!(receiver.received_requests().await.unwrap().len(), 1);

    assert_eq!(
        fx.admin
            .execute(
                "UPDATE registry_webhook_delivery_state
                    SET next_attempt_at = transaction_timestamp()
                  WHERE state = 'pending' AND attempt = 1",
                &[],
            )
            .await
            .unwrap(),
        1
    );
    assert_eq!(
        delivery.deliver_once().await.unwrap(),
        DeliveryOutcome::Delivered
    );
    let delivered = fx
        .admin
        .query_one(
            "SELECT state, attempt, next_attempt_at IS NULL
               FROM registry_webhook_delivery_state",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(delivered.get::<_, String>(0), "delivered");
    assert_eq!(delivered.get::<_, i16>(1), 2);
    assert!(delivered.get::<_, bool>(2));

    let audit = hook_delivery_entries(&fx);
    assert_eq!(audit.len(), 4);
    assert_eq!(audit[1]["record"]["outcome"], "destination-policy-refused");
    assert_eq!(audit[1]["record"]["disposition"], "retry-pending");
    assert_eq!(audit[3]["record"]["outcome"], "delivered");
    assert_eq!(audit[3]["record"]["disposition"], "delivered");
    let requests = receiver.received_requests().await.unwrap();
    assert_eq!(requests.len(), 2);
    let keys = webhook_keys(b"0123456789abcdef0123456789abcdef");
    for request in requests {
        assert_eq!(&request.body, payload);
        let content = signed_webhook_content(&request.headers, &request.body);
        assert_eq!(content.id, envelope.id);
        verify(
            &keys,
            content,
            std::time::SystemTime::now(),
            DELIVERY_TOLERANCE,
        )
        .unwrap();
    }
}

#[tokio::test]
async fn hook_delivery_sends_the_canonical_event_audits_egress_and_refuses_proposals() {
    // The receiver answers each request only when the test releases it.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let (captured_request, mut requests) = tokio::sync::mpsc::unbounded_channel();
    let receiver = Router::new().route(
        "/booking-hooks",
        axum::routing::post(
            move |headers: axum::http::HeaderMap, body: axum::body::Bytes| async move {
                let (respond, release) = tokio::sync::oneshot::channel::<()>();
                captured_request.send((headers, body, respond)).unwrap();
                release.await.unwrap();
                (
                    [("content-type", "application/json")],
                    r#"{"answer":"proposal","document":{"operation":"cancel"}}"#,
                )
            },
        ),
    );
    let server = tokio::spawn(async move { axum::serve(listener, receiver).await.unwrap() });
    let fx = hook_fixture_at(&format!("{origin}/booking-hooks")).await;
    let (appointment_id, revision) = booked(&fx, 300, 440, "hook-delivery").await;
    assert_eq!(revision, 1);
    let captured = captured_hook_envelopes(&fx).await;
    assert_eq!(captured.len(), 1);
    let (_, _, _, _, envelope, payload) = &captured[0];

    let delivery = fx
        .hooks
        .delivery_service(fx.store.clone(), fx.audit.clone());
    assert_eq!(
        delivery
            .blocked_destinations()
            .await
            .expect("the retained deliveries are readable"),
        [],
        "the retained destination binding is exact"
    );
    let running = tokio::spawn(async move { delivery.deliver_once().await });

    let (headers, body, respond) = tokio::time::timeout(Duration::from_secs(30), requests.recv())
        .await
        .expect("the hook request reaches the receiver")
        .unwrap();

    // The receiver has not answered yet. The attempt's request entry
    // therefore had to be accepted before egress, while no terminal response
    // entry can exist yet.
    let pre_answer_audit = hook_delivery_entries(&fx);
    assert_eq!(pre_answer_audit.len(), 1);
    assert_eq!(pre_answer_audit[0]["phase"], "request");
    assert_eq!(pre_answer_audit[0]["schema"], BOOKING_AUDIT_SCHEMA);
    let attempted = &pre_answer_audit[0]["record"];
    assert_eq!(attempted["phase"], "attempt");
    assert_eq!(attempted["outcome"], "attempt-started");
    assert_eq!(attempted["disposition"], "leased");
    respond.send(()).unwrap();

    let outcome = running
        .await
        .expect("the hook worker task completes")
        .expect("the hook delivery completes");
    assert_eq!(outcome, DeliveryOutcome::Delivered);

    assert!(requests.try_recv().is_err(), "one request is sent");
    server.abort();
    assert_eq!(body, *payload, "the stored canonical bytes are sent");
    let content = signed_webhook_content(&headers, &body);
    assert_eq!(content.id, envelope.id);
    verify(
        &webhook_keys(b"0123456789abcdef0123456789abcdef"),
        content,
        std::time::SystemTime::now(),
        DELIVERY_TOLERANCE,
    )
    .expect("the captured hook delivery verifies");

    let state = fx
        .admin
        .query_one(
            "SELECT state, attempt, proposal_disposition, proposal_resulting_revision,
                    proposal_code, proposal_summary
               FROM registry_webhook_delivery_state",
            &[],
        )
        .await
        .expect("read the settled hook delivery");
    assert_eq!(state.get::<_, String>(0), "delivered");
    assert_eq!(state.get::<_, i16>(1), 1);
    assert_eq!(
        state.get::<_, Option<String>>(2).as_deref(),
        Some("refused")
    );
    assert_eq!(state.get::<_, Option<i64>>(3), None);
    assert_eq!(
        state.get::<_, Option<String>>(4).as_deref(),
        Some("booking.hook.proposal-unsupported")
    );
    assert_eq!(
        state.get::<_, Option<String>>(5).as_deref(),
        Some("Booking appointment observer hooks cannot propose changes")
    );

    let audit = hook_delivery_entries(&fx);
    assert_eq!(audit.len(), 2);
    assert_eq!(audit[1]["phase"], "response");
    assert_eq!(
        audit[1]["correlation"], audit[0]["correlation"],
        "an attempt's terminal entry answers its request entry"
    );
    let terminal = &audit[1]["record"];
    assert_eq!(terminal["phase"], "terminal");
    assert_eq!(terminal["outcome"], "delivered");
    assert_eq!(terminal["disposition"], "delivered");

    let (status, unchanged) = fx
        .get(&format!("/v1/appointments/{appointment_id}"), &fx.agent)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(unchanged["state"], "confirmed");
    assert_eq!(unchanged["revision"], 1);
    let history_count: i64 = fx
        .admin
        .query_one(
            "SELECT count(*) FROM scheduling_history WHERE claim_id=$1",
            &[&Uuid::parse_str(&appointment_id).expect("an appointment UUID")],
        )
        .await
        .expect("read unchanged appointment history")
        .get(0);
    assert_eq!(
        history_count, 1,
        "the proposal changed no appointment state"
    );
}

/// Every hook delivery entry the audit destination accepted, in write order.
fn hook_delivery_entries(fx: &Fixture) -> Vec<Value> {
    fx.capture
        .entries()
        .into_iter()
        .filter(|entry| entry["record"]["event"] == "booking.hook-delivery")
        .collect()
}

#[tokio::test]
async fn hook_delivery_audit_failure_prevents_egress() {
    let destination = MockServer::start().await;
    let fx = hook_fixture_at(&format!("{}/booking-hooks", destination.uri())).await;
    let _ = booked(&fx, 300, 440, "hook-audit-failure").await;
    // The audit destination refuses the next line: the attempt's request
    // entry is the first one delivery writes.
    fx.capture.refuse_after(fx.capture.entries().len());

    let delivery = fx
        .hooks
        .delivery_service(fx.store.clone(), fx.audit.clone());
    assert!(delivery.deliver_once().await.is_err());
    assert!(
        destination
            .received_requests()
            .await
            .expect("read hook requests")
            .is_empty(),
        "a failed pre-egress audit prevents the send"
    );
    assert!(
        hook_delivery_entries(&fx).is_empty(),
        "the refused attempt entry is not on record"
    );
    let state = fx
        .admin
        .query_one(
            "SELECT state, attempt FROM registry_webhook_delivery_state",
            &[],
        )
        .await
        .expect("read the rolled-back claim state");
    assert_eq!(state.get::<_, String>(0), "pending");
    assert_eq!(state.get::<_, i16>(1), 0);
}

/// Run one delivery pass that the activation identity check must refuse, and
/// prove the captured delivery was not claimed, not sent, and not audited.
async fn assert_delivery_refused_before_claim(fx: &Fixture, destination: &MockServer, why: &str) {
    let delivery = fx
        .hooks
        .delivery_service(fx.store.clone(), fx.audit.clone());
    assert!(delivery.deliver_once().await.is_err(), "{why}");
    assert!(
        destination
            .received_requests()
            .await
            .expect("read hook requests")
            .is_empty(),
        "{why}: nothing is sent"
    );
    assert!(
        hook_delivery_entries(fx).is_empty(),
        "{why}: no attempt is audited"
    );
    let state = fx
        .admin
        .query_one(
            "SELECT state, attempt, lease_token FROM registry_webhook_delivery_state",
            &[],
        )
        .await
        .expect("read the untouched claim state");
    assert_eq!(state.get::<_, String>(0), "pending", "{why}");
    assert_eq!(state.get::<_, i16>(1), 0, "{why}");
    assert_eq!(state.get::<_, Option<Uuid>>(2), None, "{why}: not claimed");
}

#[tokio::test]
async fn hook_delivery_is_refused_when_the_activation_record_names_another_database() {
    let destination = MockServer::start().await;
    let fx = hook_fixture_at(&format!("{}/booking-hooks", destination.uri())).await;
    let _ = booked(&fx, 300, 440, "hook-swapped-database").await;
    // A later activation names the same package for a different database,
    // as when a backup of another deployment is restored over this one.
    registry_platform_activation::append_activation(
        &fx.admin,
        &activation_layout(),
        &registry_platform_activation::NewActivation {
            activation_id: Uuid::new_v4(),
            package_digest: PACKAGE_DIGEST,
            database_id: "another-booking-database",
            operator_reference_hash: None,
            backup_references: &[],
            role_mode: RoleMode::Single,
            runtime_role: Some("booking_test"),
            posture: registry_platform_config::Posture::Production,
        },
    )
    .await
    .expect("record an activation naming another database");

    assert_delivery_refused_before_claim(
        &fx,
        &destination,
        "a worker whose database id the activation record does not name",
    )
    .await;
}

#[tokio::test]
async fn hook_delivery_is_refused_without_an_activation_record() {
    let destination = MockServer::start().await;
    let policy = read_policy(&observer_policy()).expect("the booking hook policy");
    let fx = fixture_publishing_with_hook_url(
        policy,
        &["north-counter".to_owned(), "two-counter".to_owned()],
        &format!("{}/booking-hooks", destination.uri()),
    )
    .await;
    let _ = booked(&fx, 300, 440, "hook-no-activation").await;

    assert_delivery_refused_before_claim(
        &fx,
        &destination,
        "a worker with no activation record to check",
    )
    .await;
}

#[tokio::test]
async fn hook_delivery_stops_once_the_activation_record_names_another_package() {
    let destination = MockServer::start().await;
    let fx = hook_fixture_at(&format!("{}/booking-hooks", destination.uri())).await;
    let _ = booked(&fx, 300, 440, "hook-superseded-package").await;
    // A later activation names a different package for the same database;
    // the worker started under the fixture's package must not serve it.
    registry_platform_activation::append_activation(
        &fx.admin,
        &activation_layout(),
        &registry_platform_activation::NewActivation {
            activation_id: Uuid::new_v4(),
            package_digest:
                "sha256:0000000000000000000000000000000000000000000000000000000000000002",
            database_id: DATABASE_ID,
            operator_reference_hash: None,
            backup_references: &[],
            role_mode: RoleMode::Single,
            runtime_role: Some("booking_test"),
            posture: registry_platform_config::Posture::Production,
        },
    )
    .await
    .expect("record a superseding activation");

    let delivery = fx
        .hooks
        .delivery_service(fx.store.clone(), fx.audit.clone());
    assert!(delivery.deliver_once().await.is_err());
    assert!(
        destination
            .received_requests()
            .await
            .expect("read hook requests")
            .is_empty(),
        "a worker serving a superseded package sends nothing"
    );
    assert!(
        hook_delivery_entries(&fx).is_empty(),
        "no attempt is audited under a superseded package"
    );
    let state = fx
        .admin
        .query_one(
            "SELECT state, attempt FROM registry_webhook_delivery_state",
            &[],
        )
        .await
        .expect("read the untouched claim state");
    assert_eq!(state.get::<_, String>(0), "pending");
    assert_eq!(state.get::<_, i16>(1), 0);
}

/// The fixture's hooks activated again as a restart does, with the
/// destination at `url` under another delivery budget.
fn restarted_hooks(
    fx: &Fixture,
    url: &str,
    attempt_timeout_milliseconds: u32,
    maximum_attempts: u8,
) -> ActivatedHooks {
    let policy = read_policy(&observer_policy()).expect("the booking hook policy");
    let secrets = SecretResolver::new([SecretProvider::Environment], "/no-file-secrets")
        .expect("the booking hook secret resolver");
    let destinations = BTreeMap::from([(
        "appointment-events".to_owned(),
        UrlHookDestinationConfig {
            url: Url::new(url).expect("the hook URL"),
            transport: None,
            allowed_private_cidrs: registry_platform_config::PrivateRanges::default(),
            hmac_sha256_key_ref: SecretReference::parse(fx.hook_secret_ref.clone())
                .expect("the test hook key reference"),
            previous_hmac_sha256_key_ref: None,
            attempt_timeout_milliseconds,
            maximum_attempts,
        },
    )]);
    ActivatedHooks::activate(
        &policy.hook_declarations(),
        &destinations,
        &secrets,
        HookRuntimeIdentity {
            posture: registry_platform_config::Posture::Production,
            database_id: DATABASE_ID.to_owned(),
            package_digest: PACKAGE_DIGEST.to_owned(),
            project_id: PROJECT_ID.to_owned(),
            policy_revision: i64::try_from(fx.revision).expect("a bounded policy revision"),
            policy_digest: policy.policy_digest(),
        },
        fx.schema.clone(),
        Duration::from_secs(7 * 24 * 60 * 60),
    )
    .expect("activate the restarted destination")
}

async fn accepting_hook_receiver() -> MockServer {
    let receiver = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(204))
        .mount(&receiver)
        .await;
    receiver
}

#[tokio::test]
async fn a_changed_hook_destination_blocks_retained_deliveries_and_sends_them_nowhere() {
    let fx = hook_fixture().await;
    let _ = booked(&fx, 300, 440, "hook-binding-change").await;
    let moved = accepting_hook_receiver().await;
    let changed = restarted_hooks(&fx, &format!("{}/booking-hooks", moved.uri()), 5_000, 1);
    let delivery = changed.delivery_service(fx.store.clone(), fx.audit.clone());

    let blocked = delivery
        .blocked_destinations()
        .await
        .expect("a changed recipient is reported, not refused");
    assert_eq!(blocked.len(), 1, "{blocked:?}");
    assert_eq!(blocked[0].reason.as_str(), "destination-binding-refused");
    assert_eq!(
        blocked[0].logical_destination_id.as_deref(),
        Some("appointment-events")
    );
    assert_eq!((blocked[0].unfinished, blocked[0].dead_lettered), (1, 0));

    assert_eq!(delivery.deliver_once().await, Ok(DeliveryOutcome::Idle));
    let state = fx
        .admin
        .query_one(
            "SELECT state, attempt FROM registry_webhook_delivery_state",
            &[],
        )
        .await
        .expect("read the blocked delivery");
    assert_eq!(state.get::<_, String>(0), "pending");
    assert_eq!(state.get::<_, i16>(1), 0);
    assert!(
        moved
            .received_requests()
            .await
            .expect("read received hook requests")
            .is_empty(),
        "retained work cannot be retargeted under the same logical id"
    );
}

#[tokio::test]
async fn a_changed_hook_delivery_budget_still_sends_what_was_captured_before_it() {
    let receiver = accepting_hook_receiver().await;
    let url = format!("{}/booking-hooks", receiver.uri());
    let fx = hook_fixture_at(&url).await;
    let _ = booked(&fx, 300, 440, "hook-budget-change").await;
    let delivery =
        restarted_hooks(&fx, &url, 2_500, 5).delivery_service(fx.store.clone(), fx.audit.clone());

    assert_eq!(
        delivery
            .blocked_destinations()
            .await
            .expect("the retained deliveries are readable"),
        []
    );
    assert_eq!(
        delivery.deliver_once().await,
        Ok(DeliveryOutcome::Delivered)
    );
    assert_eq!(
        receiver
            .received_requests()
            .await
            .expect("read received hook requests")
            .len(),
        1
    );
}

#[tokio::test]
async fn a_hold_confirms_into_an_appointment_with_attributable_history() {
    let fx = hook_fixture().await;
    let slot = first_slot(&fx, OFFERING, 90, 200).await;
    let (status, hold) = fx
        .post(
            "/v1/holds",
            &fx.agent,
            "hold-1",
            admission(&fx, OFFERING, slot),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    let hold_id = hold["holdId"].as_str().unwrap().to_owned();
    assert_eq!(hold["offering"], OFFERING);
    assert_eq!(hold["resource"], "station-1");
    assert_eq!(hold["policyRevision"], fx.revision);
    assert_eq!(moment(&hold, "start"), slot);
    assert_eq!(
        moment(&hold, "expiresAt"),
        pinned_now() + TimeDelta::minutes(10),
        "the hold expires at the authored ten minutes"
    );

    // A retried create with the same key answers as it first did.
    let (status, replayed) = fx
        .post(
            "/v1/holds",
            &fx.agent,
            "hold-1",
            admission(&fx, OFFERING, slot),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(replayed["holdId"], hold_id);

    // The held slot is not availability while the hold stands.
    assert!(!slot_offered(&fx, OFFERING, 90, 200, slot).await);

    let (status, appointment) = fx
        .post(
            "/v1/appointments",
            &fx.agent,
            "confirm-1",
            json!({"hold": hold_id, "admission": null}),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(appointment["state"], "confirmed");
    assert_eq!(appointment["resource"], "station-1");
    assert_eq!(moment(&appointment, "start"), slot);
    let appointment_id = appointment["appointmentId"].as_str().unwrap().to_owned();

    let (status, history) = fx
        .get(
            &format!("/v1/appointments/{appointment_id}/history"),
            &fx.agent,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let items = history["items"].as_array().unwrap();
    // Confirming mints the appointment as its own claim: one attributable
    // event, the confirmation itself. The hold's own "held" and "consumed"
    // events stay on the hold's history.
    assert_eq!(items.len(), 1, "a confirmed hold books one appointment");
    assert_eq!(items[0]["kind"], "confirmed");
    assert_eq!(items[0]["revision"], 1);
    assert!(items[0]["eventId"].is_string());
    assert!(items[0]["occurredAt"].is_string());
    assert!(items[0]["actor"].is_string());

    let (status, fetched) = fx
        .get(&format!("/v1/appointments/{appointment_id}"), &fx.agent)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(fetched["appointmentId"], appointment_id);

    let captured = captured_hook_envelopes(&fx).await;
    assert_eq!(
        captured.len(),
        1,
        "hold confirmation captures one observer event"
    );
    assert_eq!(captured[0].0, "confirmed-observer");
    assert_eq!(captured[0].1, "appointment.confirmed");
    assert_eq!(captured[0].4.data["appointmentId"], appointment_id);
}

#[tokio::test]
async fn a_direct_create_books_without_a_hold_and_exhausts_capacity() {
    let fx = fixture().await;
    let slot = first_slot(&fx, OFFERING, 300, 440).await;
    let (status, appointment) = fx
        .post(
            "/v1/appointments",
            &fx.agent,
            "direct-1",
            json!({"hold": null, "admission": admission(&fx, OFFERING, slot)}),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(appointment["state"], "confirmed");
    assert_eq!(moment(&appointment, "start"), slot);

    // One member serves one booking: the same start is no longer offered and
    // a second direct create is a capacity refusal.
    assert!(!slot_offered(&fx, OFFERING, 300, 440, slot).await);
    let (status, problem) = fx
        .post(
            "/v1/appointments",
            &fx.agent,
            "direct-2",
            json!({"hold": null, "admission": admission(&fx, OFFERING, slot)}),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(problem["code"], "capacity.exhausted");
}

#[tokio::test]
async fn exact_time_commitments_include_buffers_outside_the_opening_range() {
    let buffered = POLICY
        .replacen("endTime: \"23:30\"", "endTime: \"23:59\"", 1)
        .replacen("bufferBeforeMinutes: 0", "bufferBeforeMinutes: 30", 1)
        .replacen("durationMinutes: 60", "durationMinutes: 45", 1);
    let fx = fixture_publishing(
        &buffered,
        &["north-counter".to_owned(), "two-counter".to_owned()],
    )
    .await;
    let day = (pinned_now() + TimeDelta::days(2)).date_naive();
    let midnight = DateTime::<Utc>::from_naive_utc_and_offset(
        day.and_hms_opt(0, 0, 0).expect("midnight"),
        Utc,
    );
    let earlier = midnight - TimeDelta::hours(1);
    let (status, first) = fx
        .post(
            "/v1/appointments",
            &fx.agent,
            "buffer-boundary-first",
            json!({
                "hold": null,
                "admission": admission(&fx, OVERLAPPING_OFFERING, earlier),
            }),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{first}");

    let (status, problem) = fx
        .post(
            "/v1/appointments",
            &fx.agent,
            "buffer-boundary-second",
            json!({"hold": null, "admission": admission(&fx, OFFERING, midnight)}),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{problem}");
    assert_eq!(problem["code"], "capacity.exhausted");
}

#[tokio::test]
async fn duplicate_active_keys_are_scoped_to_the_offering() {
    let keyed = POLICY.replacen(
        "    cancellationCutoffMinutes: 240",
        "    duplicateActiveKey: subject\n    cancellationCutoffMinutes: 240",
        2,
    );
    let fx = fixture_publishing(
        &keyed,
        &["north-counter".to_owned(), "two-counter".to_owned()],
    )
    .await;
    let first = first_slot(&fx, OFFERING, 300, 440).await;
    let second = first_slot(&fx, OVERLAPPING_OFFERING, 480, 620).await;
    let mut first_admission = admission(&fx, OFFERING, first);
    first_admission["duplicateKey"] = json!("subject:shared");
    let (status, appointment) = fx
        .post(
            "/v1/appointments",
            &fx.agent,
            "duplicate-offering-first",
            json!({"hold": null, "admission": first_admission}),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{appointment}");

    let mut second_admission = admission(&fx, OVERLAPPING_OFFERING, second);
    second_admission["duplicateKey"] = json!("subject:shared");
    let (status, appointment) = fx
        .post(
            "/v1/appointments",
            &fx.agent,
            "duplicate-offering-second",
            json!({"hold": null, "admission": second_admission}),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{appointment}");
}

/// The duplicate guard exists so one party holds one live booking per offering
/// at a time. A booking whose time has passed is not live, and counting it
/// would refuse that party forever: the product publishes no completion
/// transition, and cancellation closes at the cutoff before the appointment
/// even starts, so nothing the party can do would ever release the key.
#[tokio::test]
async fn an_elapsed_booking_no_longer_holds_the_partys_duplicate_key() {
    let keyed = POLICY.replacen(
        "    cancellationCutoffMinutes: 240",
        "    duplicateActiveKey: subject\n    cancellationCutoffMinutes: 240",
        2,
    );
    let fx = fixture_publishing(
        &keyed,
        &["north-counter".to_owned(), "two-counter".to_owned()],
    )
    .await;

    let first = first_slot(&fx, OFFERING, 300, 440).await;
    let mut first_admission = admission(&fx, OFFERING, first);
    first_admission["duplicateKey"] = json!("subject:elapsed");
    let (status, appointment) = fx
        .post(
            "/v1/appointments",
            &fx.agent,
            "duplicate-elapsed-first",
            json!({"hold": null, "admission": first_admission}),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{appointment}");

    let second = first_slot(&fx, OFFERING, 600, 740).await;
    let mut second_admission = admission(&fx, OFFERING, second);
    second_admission["duplicateKey"] = json!("subject:elapsed");
    let (status, problem) = fx
        .post(
            "/v1/appointments",
            &fx.agent,
            "duplicate-elapsed-live",
            json!({"hold": null, "admission": second_admission.clone()}),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{problem}");
    assert_eq!(
        problem["code"], "booking.duplicate-active",
        "a live booking holds the key"
    );

    // What the passage of time does to that booking, with no sweeper and no
    // transition the party could have reached.
    begin_current_test_writer(&fx.admin).await;
    fx.admin
        .execute(
            "UPDATE scheduling_claims SET \
             displayed_start = $2::timestamptz - interval '2 hours', \
             displayed_end = $2::timestamptz - interval '1 hour', \
             occupied_start = $2::timestamptz - interval '2 hours', \
             occupied_end = $2::timestamptz - interval '1 hour' \
             WHERE duplicate_key = $1",
            &[&"subject:elapsed", &pinned_now()],
        )
        .await
        .expect("the standing booking elapses");
    fx.admin
        .execute(
            "UPDATE scheduling_claim_allocations AS a SET \
             occupied_start = $2::timestamptz - interval '2 hours', \
             occupied_end = $2::timestamptz - interval '1 hour' \
             FROM scheduling_claims AS c \
             WHERE a.claim_id = c.claim_id AND c.duplicate_key = $1",
            &[&"subject:elapsed", &pinned_now()],
        )
        .await
        .expect("every physical allocation of the standing booking elapses");
    commit_current_test_writer(&fx.admin).await;

    let (status, appointment) = fx
        .post(
            "/v1/appointments",
            &fx.agent,
            "duplicate-elapsed-after",
            json!({"hold": null, "admission": second_admission}),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "an elapsed booking no longer holds the key: {appointment}"
    );
}

/// The guard above reads every claim that carries one party's key, and a
/// booking stays `active` once its time has passed, so the set it filters
/// accumulates for the life of the deployment. Hold the schema to an index
/// that answers the whole predicate: on the key alone the offering and the
/// elapsed bookings fall to a recheck over that accumulating history.
#[tokio::test]
async fn the_duplicate_guard_is_indexed_on_the_whole_predicate_it_filters() {
    let fx = fixture().await;

    let definitions: Vec<String> = fx
        .admin
        .query(
            "SELECT indexdef FROM pg_indexes \
             WHERE schemaname=current_schema() AND tablename='scheduling_claims' \
               AND indexdef LIKE '%duplicate_key%'",
            &[],
        )
        .await
        .expect("read the claim ledger indexes")
        .iter()
        .map(|row| row.get(0))
        .collect();

    assert_eq!(
        definitions.len(),
        1,
        "one index answers the duplicate guard: {definitions:?}"
    );
    let definition = &definitions[0];
    assert!(
        definition.contains("(duplicate_key, offering, occupied_end)"),
        "the index carries every column the guard filters on: {definition}"
    );
    assert!(
        definition.contains("state = 'active'") && definition.contains("duplicate_key IS NOT NULL"),
        "the index stays partial to the live keyed claims: {definition}"
    );
}

/// A policy may move an exact-time offering's opening dates while retaining
/// its offering and pool. The standing appointment then falls outside the new
/// opening span, but its offering-scoped duplicate key remains active and must
/// still prevent a second booking.
#[tokio::test]
async fn a_duplicate_active_key_survives_an_opening_shift_on_the_same_pool() {
    let keyed = POLICY.replacen(
        "    cancellationCutoffMinutes: 240",
        "    duplicateActiveKey: subject\n    cancellationCutoffMinutes: 240",
        1,
    );
    let mut fx = fixture_publishing(
        &keyed,
        &["north-counter".to_owned(), "two-counter".to_owned()],
    )
    .await;
    let first = first_slot(&fx, OFFERING, 300, 440).await;
    let mut first_admission = admission(&fx, OFFERING, first);
    first_admission["duplicateKey"] = json!("subject:opening-shift");
    let (status, appointment) = fx
        .post(
            "/v1/appointments",
            &fx.agent,
            "duplicate-before-opening-shift",
            json!({"hold": null, "admission": first_admission}),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{appointment}");

    let next_date = first
        .date_naive()
        .succ_opt()
        .expect("the next opening date is representable");
    let mut replacement = read_policy(&keyed).expect("the replacement policy");
    replacement.project.version = "2".to_owned();
    replacement.openings[0].effective_from = next_date.format("%Y-%m-%d").to_string();
    let replacement_digest = replacement.policy_digest();
    let revision = fx
        .owner
        .apply_policy(
            PROJECT_ID,
            &replacement_digest,
            &["north-counter".to_owned(), "two-counter".to_owned()],
            &replacement,
        )
        .await
        .expect("shift the opening while retaining the offering and pool");

    let keying = AuditHashSecret::new(vec![0x42; 32]).expect("the test audit hash secret");
    let service = Arc::new(BookingService::new(
        fx.store.clone(),
        replacement,
        PROJECT_ID.to_owned(),
        revision,
        replacement_digest,
        AuditKeyHasher::Keyed(keying),
        fx.audit.clone(),
        7,
        &authenticator(),
    ));
    fx.http = router(HttpState {
        posture: registry_platform_config::PostureReport::new(
            registry_booking::config::DEFAULT_POSTURE,
        ),
        service,
        authenticator: Arc::new(authenticator()),
    });
    fx.revision = u64::try_from(revision).expect("a bounded policy revision");

    let second = DateTime::<Utc>::from_naive_utc_and_offset(
        next_date.and_hms_opt(2, 0, 0).expect("a morning slot"),
        Utc,
    );
    let mut second_admission = admission(&fx, OFFERING, second);
    second_admission["duplicateKey"] = json!("subject:opening-shift");
    let (status, refusal) = fx
        .post(
            "/v1/appointments",
            &fx.agent,
            "duplicate-after-opening-shift",
            json!({"hold": null, "admission": second_admission}),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{refusal}");
    assert_eq!(refusal["code"], "booking.duplicate-active");

    let active = fx
        .admin
        .query_one(
            "SELECT count(*) FROM scheduling_claims \
             WHERE offering=$1 AND kind='booking' AND state='active'",
            &[&OFFERING],
        )
        .await
        .expect("count active bookings after the refusal");
    assert_eq!(
        active.get::<_, i64>(0),
        1,
        "the duplicate refusal leaves the first booking as the only active one"
    );
}

#[tokio::test]
async fn a_reschedule_moves_under_the_observed_revision_and_refuses_stale_ones() {
    let fx = fixture().await;
    let from = first_slot(&fx, OFFERING, 300, 440).await;
    let (status, appointment) = fx
        .post(
            "/v1/appointments",
            &fx.agent,
            "resched-create",
            json!({"hold": null, "admission": admission(&fx, OFFERING, from)}),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    let appointment_id = appointment["appointmentId"].as_str().unwrap().to_owned();
    let observed = appointment["revision"].as_u64().unwrap();

    let other = first_slot(&fx, OFFERING, 480, 620).await;
    let (status, moved) = fx
        .post(
            &format!("/v1/appointments/{appointment_id}/reschedule"),
            &fx.agent,
            "resched-1",
            json!({"observedRevision": observed, "admission": admission(&fx, OFFERING, other)}),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(moved["revision"], json!(observed + 1));
    assert_eq!(moment(&moved, "start"), other);
    assert!(
        !slot_offered(&fx, OFFERING, 480, 620, other).await,
        "the new start is committed"
    );
    assert!(
        slot_offered(&fx, OFFERING, 300, 440, from).await,
        "the replaced start is bookable again"
    );

    let (status, problem) = fx
        .post(
            &format!("/v1/appointments/{appointment_id}/reschedule"),
            &fx.agent,
            "resched-2",
            json!({"observedRevision": observed, "admission": admission(&fx, OFFERING, other)}),
        )
        .await;
    assert_eq!(status, StatusCode::PRECONDITION_FAILED);
    assert_eq!(problem["code"], "revision.mismatch");
}

#[tokio::test]
async fn a_foreign_actor_does_not_learn_the_current_revision() {
    let fx = fixture().await;
    let (appointment_id, _) = booked(&fx, 300, 440, "owner-revision-create").await;
    let stranger = agent_token_for("principal-stranger");
    let other = first_slot(&fx, OFFERING, 480, 620).await;

    let (status, problem) = fx
        .post(
            &format!("/v1/appointments/{appointment_id}/reschedule"),
            &stranger,
            "foreign-reschedule-revision",
            json!({
                "observedRevision": 0,
                "admission": admission(&fx, OFFERING, other),
            }),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{problem}");
    assert_eq!(problem["code"], "operation.not-authorized");

    let (status, problem) = fx
        .post(
            &format!("/v1/appointments/{appointment_id}/cancel"),
            &stranger,
            "foreign-cancel-revision",
            json!({"observedRevision": 0, "reason": null}),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{problem}");
    assert_eq!(problem["code"], "operation.not-authorized");
}

#[tokio::test]
async fn a_reschedule_refuses_an_admission_for_another_offering() {
    let fx = fixture().await;
    let from = first_slot(&fx, OFFERING, 300, 440).await;
    let (status, appointment) = fx
        .post(
            "/v1/appointments",
            &fx.agent,
            "resched-offering-create",
            json!({"hold": null, "admission": admission(&fx, OFFERING, from)}),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{appointment}");
    let appointment_id = appointment["appointmentId"].as_str().unwrap();
    let observed = appointment["revision"].as_u64().unwrap();
    let other = first_slot(&fx, SECOND_OFFERING, 480, 620).await;

    let (status, problem) = fx
        .post(
            &format!("/v1/appointments/{appointment_id}/reschedule"),
            &fx.agent,
            "resched-offering-mismatch",
            json!({
                "observedRevision": observed,
                "admission": admission(&fx, SECOND_OFFERING, other),
            }),
        )
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{problem}");
    assert_eq!(problem["code"], "request.unprocessable");
}

/// COR-1. A reschedule must never compete with the appointment it is moving.
/// The runtime supplies the appointment's own allocation as the exclusion
/// from inside the commitment transaction, so a move that overlaps the
/// interval the appointment already holds is admitted rather than answered
/// `capacity.exhausted`.
#[tokio::test]
async fn a_reschedule_moves_inside_the_interval_the_appointment_already_holds() {
    let fx = fixture().await;
    let (from, onto) = first_overlapping_pair(&fx, OVERLAPPING_OFFERING, 300, 900).await;
    let (status, appointment) = fx
        .post(
            "/v1/appointments",
            &fx.agent,
            "self-overlap-create",
            json!({"hold": null, "admission": admission(&fx, OVERLAPPING_OFFERING, from)}),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    let appointment_id = appointment["appointmentId"].as_str().unwrap().to_owned();
    let observed = appointment["revision"].as_u64().unwrap();

    // The new interval starts inside the one the appointment already holds.
    // The only claim standing in its way is its own.
    let (status, moved) = fx
        .post(
            &format!("/v1/appointments/{appointment_id}/reschedule"),
            &fx.agent,
            "self-overlap-move",
            json!({
                "observedRevision": observed,
                "admission": admission(&fx, OVERLAPPING_OFFERING, onto),
            }),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "a reschedule excludes its own allocation: {moved}"
    );
    assert_eq!(moment(&moved, "start"), onto);

    // The degenerate case: a move onto the start the appointment already
    // holds, entirely inside its own occupied interval.
    let (status, again) = fx
        .post(
            &format!("/v1/appointments/{appointment_id}/reschedule"),
            &fx.agent,
            "self-overlap-restate",
            json!({
                "observedRevision": observed + 1,
                "admission": admission(&fx, OVERLAPPING_OFFERING, onto),
            }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "a move onto its own start: {again}");
    assert_eq!(moment(&again, "start"), onto);
    assert_eq!(again["revision"], json!(observed + 2));
}

/// BL-1. The exclusion belongs to the runtime, never to the caller. A create
/// path handed a live claim's id is refused at the edge, so no caller can
/// name another party's allocation out of the capacity check.
#[tokio::test]
async fn a_create_cannot_name_a_live_claim_to_leave_out_of_the_capacity_check() {
    let fx = fixture().await;
    let slot = first_slot(&fx, OFFERING, 300, 440).await;
    let (status, appointment) = fx
        .post(
            "/v1/appointments",
            &fx.agent,
            "bypass-standing",
            json!({"hold": null, "admission": admission(&fx, OFFERING, slot)}),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    let standing = appointment["appointmentId"].as_str().unwrap().to_owned();

    let mut named = admission(&fx, OFFERING, slot);
    named["rescheduleOf"] = json!(standing);
    let (status, problem) = fx
        .post(
            "/v1/appointments",
            &fx.agent,
            "bypass-create",
            json!({"hold": null, "admission": named.clone()}),
        )
        .await;
    // The wire shape no longer declares the field, so a body carrying it is
    // refused as unprocessable by the strict request parsing every create
    // route already answers through.
    assert_eq!(
        status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "the create path refuses a caller-named exclusion: {problem}"
    );
    assert_eq!(problem["code"], "request.unprocessable");

    let (status, problem) = fx.post("/v1/holds", &fx.agent, "bypass-hold", named).await;
    assert_eq!(
        status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "the hold path refuses it too: {problem}"
    );
    assert_eq!(problem["code"], "request.unprocessable");

    // The same second caller without the field meets the standing
    // appointment, which is the whole capacity of this pool.
    let (status, problem) = fx
        .post(
            "/v1/appointments",
            &fx.agent,
            "bypass-plain",
            json!({"hold": null, "admission": admission(&fx, OFFERING, slot)}),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(problem["code"], "capacity.exhausted");
    assert!(
        !slot_offered(&fx, OFFERING, 300, 440, slot).await,
        "the slot the standing appointment {standing} holds is not availability"
    );
}

#[tokio::test]
async fn cancellation_respects_the_cutoff_and_replays_its_verdict() {
    let fx = fixture().await;
    // Near: inside the four-hour cutoff. Far: clear of it.
    let (near_id, near_revision) = booked(&fx, 90, 200, "cancel-near").await;
    let (status, refused) = fx
        .post(
            &format!("/v1/appointments/{near_id}/cancel"),
            &fx.agent,
            "cancel-near-key",
            json!({"observedRevision": near_revision, "reason": "caller cancelled"}),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(refused["code"], "cancellation.cutoff-passed");
    // The refused verdict replays under the same key.
    let (status, replayed) = fx
        .post(
            &format!("/v1/appointments/{near_id}/cancel"),
            &fx.agent,
            "cancel-near-key",
            json!({"observedRevision": near_revision, "reason": "caller cancelled"}),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(replayed["code"], "cancellation.cutoff-passed");
    let (status, untouched) = fx
        .get(&format!("/v1/appointments/{near_id}"), &fx.agent)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        untouched["state"], "confirmed",
        "a refused cancel changes nothing"
    );

    let (far_id, far_revision) = booked(&fx, 300, 440, "cancel-far").await;
    let far_slot = moment(
        &fx.get(&format!("/v1/appointments/{far_id}"), &fx.agent)
            .await
            .1,
        "start",
    );
    // A minute passes before the caller cancels. History pages newest first
    // by the instant each event occurred, so two events stamped with one
    // pinned instant would tie, and their order would be left to their
    // random event identifiers.
    let later = pinned_now() + TimeDelta::minutes(1);
    fx.store.pin_clock(Arc::new(move || later));
    let (status, cancelled) = fx
        .post(
            &format!("/v1/appointments/{far_id}/cancel"),
            &fx.agent,
            "cancel-far-key",
            json!({"observedRevision": far_revision, "reason": "caller cancelled"}),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(cancelled["state"], "cancelled");
    assert!(cancelled["cancelledAt"].is_string());
    assert!(
        slot_offered(&fx, OFFERING, 300, 440, far_slot).await,
        "a cancelled appointment's capacity is bookable again"
    );
    // The cancelled appointment's history walks newest first: the
    // cancellation over the confirmation it cancelled.
    let (status, history) = fx
        .get(&format!("/v1/appointments/{far_id}/history"), &fx.agent)
        .await;
    assert_eq!(status, StatusCode::OK);
    let items = history["items"].as_array().unwrap();
    let kinds: Vec<&str> = items
        .iter()
        .filter_map(|entry| entry["kind"].as_str())
        .collect();
    assert_eq!(kinds, ["cancelled", "confirmed"]);
    let revisions: Vec<u64> = items
        .iter()
        .map(|entry| entry["revision"].as_u64().expect("a bounded revision"))
        .collect();
    assert_eq!(revisions, [2, 1], "history walks newest first");
    let (status, again) = fx
        .post(
            &format!("/v1/appointments/{far_id}/cancel"),
            &fx.agent,
            "cancel-far-key",
            json!({"observedRevision": far_revision, "reason": "caller cancelled"}),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(again["state"], "cancelled");
}

#[tokio::test]
async fn a_release_returns_capacity_answers_replay_and_blocks_confirmation() {
    let fx = fixture().await;
    let slot = first_slot(&fx, OFFERING, 300, 440).await;
    let (status, hold) = fx
        .post(
            "/v1/holds",
            &fx.agent,
            "hold-r",
            admission(&fx, OFFERING, slot),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    let hold_id = hold["holdId"].as_str().unwrap().to_owned();
    assert!(!slot_offered(&fx, OFFERING, 300, 440, slot).await);

    let (status, _) = fx.delete(&format!("/v1/holds/{hold_id}"), &fx.agent).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert!(
        slot_offered(&fx, OFFERING, 300, 440, slot).await,
        "the release returns capacity"
    );

    // The release carries the hold's own id as its idempotency key: a retried
    // release answers with the same empty 204.
    let (status, _) = fx.delete(&format!("/v1/holds/{hold_id}"), &fx.agent).await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    // A released hold can no longer be confirmed.
    let (status, problem) = fx
        .post(
            "/v1/appointments",
            &fx.agent,
            "confirm-r",
            json!({"hold": hold_id, "admission": null}),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(problem["code"], "hold.released");
}

#[tokio::test]
async fn an_expired_hold_returns_capacity_and_refuses_confirmation() {
    let fx = fixture().await;
    let slot = first_slot(&fx, OFFERING, 90, 200).await;
    let (status, hold) = fx
        .post(
            "/v1/holds",
            &fx.agent,
            "hold-x",
            admission(&fx, OFFERING, slot),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    let hold_id = hold["holdId"].as_str().unwrap().to_owned();
    assert!(!slot_offered(&fx, OFFERING, 90, 200, slot).await);

    // The hold-expiry worker's pass, run past the hold's due moment.
    let expired = fx
        .store
        .expire_due_holds(pinned_now() + TimeDelta::minutes(11), 100)
        .await
        .expect("the hold expiry pass");
    assert_eq!(expired, 1);
    assert!(
        slot_offered(&fx, OFFERING, 90, 200, slot).await,
        "capacity reappears"
    );

    // Once the sweeper has closed the hold, confirmation meets a claim in no
    // longer active state and answers hold.released; the distinct hold.expired
    // refusal belongs to the window between lapse and sweep, which this suite
    // cannot reach without sleeping past the TTL.
    let (status, problem) = fx
        .post(
            "/v1/appointments",
            &fx.agent,
            "confirm-x",
            json!({"hold": hold_id, "admission": null}),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(problem["code"], "hold.released");
}

/// A hold's time to live starts when its capacity transaction decides, after
/// every lock wait, not when the request arrived. A create that queued behind
/// another transaction on the supply anchor still hands its caller the whole
/// authored ten minutes. The store's clock is pinned later while the create
/// waits, so the wait shows as a clock difference and the test sleeps on no
/// timing assumption.
#[tokio::test]
async fn a_hold_that_waited_for_the_supply_lock_keeps_its_whole_ttl() {
    let fx = fixture().await;
    let slot = first_slot(&fx, OFFERING, 90, 200).await;
    let body = admission(&fx, OFFERING, slot);
    // This success case keeps both the access token and grant live after the
    // five-minute lock wait. The fixture's default token expires at that exact
    // boundary and belongs to the separate credential-expiry refusal tests.
    let mut claims = grant_claims();
    claims["sub"] = json!("principal-agent");
    claims["azp"] = json!(CLIENT);
    claims["registry_scopes"] = json!("booking-read booking-explain");
    claims["exp"] = json!(pinned_now().timestamp() + 600);
    let (http, agent, store) = (fx.http.clone(), token(claims), fx.store.clone());
    let mut admin = fx.admin;

    // Stand in for a commitment mid-evaluation on the same pool.
    let holder = admin
        .transaction()
        .await
        .expect("the stand-in capacity transaction opens");
    holder
        .execute(
            "SELECT supply_id FROM scheduling_supply WHERE supply_id='north-counter' FOR UPDATE",
            &[],
        )
        .await
        .expect("the stand-in holds the pool anchor");
    let holder_pid: i32 = holder
        .query_one("SELECT pg_backend_pid()", &[])
        .await
        .expect("the stand-in's backend")
        .get(0);

    let entered = pinned_now();
    let create = tokio::spawn(send(
        http,
        "POST".to_owned(),
        "/v1/holds".to_owned(),
        agent,
        Some("hold-after-wait".to_owned()),
        Some(body),
    ));
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        let waiting: i64 = holder
            .query_one(
                "SELECT count(DISTINCT pid) FROM pg_locks WHERE $1=ANY(pg_blocking_pids(pid))",
                &[&holder_pid],
            )
            .await
            .expect("read the waiting hold")
            .get(0);
        if waiting > 0 {
            break;
        }
        assert!(
            !create.is_finished(),
            "the hold finished before reaching the supply lock"
        );
        assert!(
            std::time::Instant::now() < deadline,
            "the hold never waited on the supply lock"
        );
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }

    // Five minutes pass on the store's clock while the create waits: half
    // the authored TTL, and still inside both authority deadlines.
    let decided = DateTime::from_timestamp(entered.timestamp() + 300, 0).expect("an instant");
    store.pin_clock(Arc::new(move || decided));
    holder.commit().await.expect("the stand-in commits");

    let (status, hold) = create.await.expect("the hold task answers");
    assert_eq!(status, StatusCode::CREATED, "{hold}");
    let expected = decided + TimeDelta::minutes(10);
    assert_eq!(
        moment(&hold, "expiresAt"),
        expected,
        "the receipt's TTL starts after the lock wait"
    );
    let hold_id = Uuid::parse_str(hold["holdId"].as_str().expect("a hold id")).expect("a UUID");
    let stored = admin
        .query_one(
            "SELECT c.hold_expires_at, h.detail->>'expiresAt' \
             FROM scheduling_claims AS c \
             JOIN scheduling_history AS h ON h.claim_id = c.claim_id AND h.kind = 'held' \
             WHERE c.claim_id = $1",
            &[&hold_id],
        )
        .await
        .expect("read the stored hold");
    assert_eq!(
        stored.get::<_, DateTime<Utc>>(0),
        expected,
        "the ledger expires the hold when its receipt says"
    );
    let recorded = DateTime::parse_from_rfc3339(&stored.get::<_, String>(1))
        .expect("an RFC 3339 history expiry")
        .with_timezone(&Utc);
    assert_eq!(recorded, expected, "the held event records the same expiry");
}

/// A caller without a task grant learns nothing about whether a hold id
/// names something by releasing it: a nonexistent id and an existing hold
/// the caller has no grant for both answer the same way.
#[tokio::test]
async fn release_hold_refuses_indistinguishably_for_missing_and_unauthorized_holds() {
    let fx = fixture().await;
    let slot = first_slot(&fx, OFFERING, 300, 440).await;
    let (status, hold) = fx
        .post(
            "/v1/holds",
            &fx.agent,
            "hold-leak",
            admission(&fx, OFFERING, slot),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    let hold_id = hold["holdId"].as_str().unwrap().to_owned();

    let missing_id = Uuid::new_v4();
    let (missing_status, missing_problem) = fx
        .delete(&format!("/v1/holds/{missing_id}"), &fx.reader)
        .await;
    let (existing_status, existing_problem) =
        fx.delete(&format!("/v1/holds/{hold_id}"), &fx.reader).await;

    assert_eq!(missing_status, existing_status);
    assert_eq!(missing_problem["code"], existing_problem["code"]);
    assert_eq!(existing_status, StatusCode::FORBIDDEN);
    assert_eq!(existing_problem["code"], "operation.not-authorized");
}

/// The same indistinguishability holds for confirming a hold into an
/// appointment: a caller with no grant cannot tell a missing hold id from
/// one that exists but that its grant does not reach.
#[tokio::test]
async fn confirm_appointment_refuses_indistinguishably_for_missing_and_unauthorized_holds() {
    let fx = fixture().await;
    let slot = first_slot(&fx, OFFERING, 300, 440).await;
    let (status, hold) = fx
        .post(
            "/v1/holds",
            &fx.agent,
            "hold-leak-confirm",
            admission(&fx, OFFERING, slot),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    let hold_id = hold["holdId"].as_str().unwrap().to_owned();

    let missing_id = Uuid::new_v4();
    let (missing_status, missing_problem) = fx
        .post(
            "/v1/appointments",
            &fx.reader,
            "confirm-leak-missing",
            json!({"hold": missing_id.to_string(), "admission": null}),
        )
        .await;
    let (existing_status, existing_problem) = fx
        .post(
            "/v1/appointments",
            &fx.reader,
            "confirm-leak-existing",
            json!({"hold": hold_id, "admission": null}),
        )
        .await;

    assert_eq!(missing_status, existing_status);
    assert_eq!(missing_problem["code"], existing_problem["code"]);
    assert_eq!(existing_status, StatusCode::FORBIDDEN);
    assert_eq!(existing_problem["code"], "operation.not-authorized");
}

/// A caller whose grant covers the offering but who does not own a hold is
/// refused as not authorized whatever state the hold is in: Booking checks
/// the caller owns a hold before it reads the hold's state. The owner meets
/// the state the hold is in.
#[tokio::test]
async fn a_grant_covered_non_owner_is_refused_before_the_hold_state_is_read() {
    let fx = fixture().await;
    let other = agent_token_for("principal-other");
    let hold_for = |key: &'static str, from: i64, to: i64| {
        let fx = &fx;
        async move {
            let slot = first_slot(fx, OFFERING, from, to).await;
            let (status, hold) = fx
                .post("/v1/holds", &fx.agent, key, admission(fx, OFFERING, slot))
                .await;
            assert_eq!(status, StatusCode::CREATED, "{hold}");
            hold["holdId"].as_str().unwrap().to_owned()
        }
    };
    let confirm = |hold_id: &str| json!({"hold": hold_id, "admission": null});
    let assert_not_authorized = |label: &str, (status, problem): (StatusCode, Value)| {
        assert_eq!(status, StatusCode::FORBIDDEN, "{label}: {problem}");
        assert_eq!(problem["code"], "operation.not-authorized", "{label}");
    };

    // A live hold is the control: not owning it is refused.
    let live = hold_for("non-owner-live", 90, 200).await;
    assert_not_authorized(
        "confirm a live hold",
        fx.post(
            "/v1/appointments",
            &other,
            "non-owner-confirm-live",
            confirm(&live),
        )
        .await,
    );
    assert_not_authorized(
        "release a live hold",
        fx.delete(&format!("/v1/holds/{live}"), &other).await,
    );

    // A hold past its expiry that the sweeper has not yet closed is one the
    // owner is told expired.
    let expired = hold_for("non-owner-expired", 300, 440).await;
    begin_current_test_writer(&fx.admin).await;
    fx.admin
        .execute(
            "UPDATE scheduling_claims SET hold_expires_at=$1 WHERE claim_id=$2::text::uuid",
            &[&(pinned_now() - TimeDelta::minutes(1)), &expired],
        )
        .await
        .expect("lapse the hold");
    commit_current_test_writer(&fx.admin).await;
    assert_not_authorized(
        "confirm an expired hold",
        fx.post(
            "/v1/appointments",
            &other,
            "non-owner-confirm-expired",
            confirm(&expired),
        )
        .await,
    );
    assert_not_authorized(
        "release an expired hold",
        fx.delete(&format!("/v1/holds/{expired}"), &other).await,
    );
    let (status, problem) = fx
        .post(
            "/v1/appointments",
            &fx.agent,
            "owner-confirm-expired",
            confirm(&expired),
        )
        .await;
    assert_eq!(status, StatusCode::GONE, "{problem}");
    assert_eq!(problem["code"], "hold.expired");

    // A released hold is closed. The owner is told so.
    let released = hold_for("non-owner-released", 500, 640).await;
    let (status, _) = fx.delete(&format!("/v1/holds/{released}"), &fx.agent).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_not_authorized(
        "confirm a released hold",
        fx.post(
            "/v1/appointments",
            &other,
            "non-owner-confirm-released",
            confirm(&released),
        )
        .await,
    );
    assert_not_authorized(
        "release a released hold",
        fx.delete(&format!("/v1/holds/{released}"), &other).await,
    );
    let (status, problem) = fx
        .post(
            "/v1/appointments",
            &fx.agent,
            "owner-confirm-released",
            confirm(&released),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{problem}");
    assert_eq!(problem["code"], "hold.released");

    // A hold met by a process that does not serve the current policy is one
    // the owner is told to retry. This case runs last: it moves the policy
    // under the fixture.
    let stale = hold_for("non-owner-stale", 700, 840).await;
    let mut replacement = read_policy(POLICY).expect("the replacement policy");
    replacement.project.version = "2".to_owned();
    let replacement_digest = replacement.policy_digest();
    fx.owner
        .apply_policy(
            PROJECT_ID,
            &replacement_digest,
            &["north-counter".to_owned(), "two-counter".to_owned()],
            &replacement,
        )
        .await
        .expect("publish a second policy revision");
    assert_not_authorized(
        "confirm a hold under a stale policy",
        fx.post(
            "/v1/appointments",
            &other,
            "non-owner-confirm-stale",
            confirm(&stale),
        )
        .await,
    );
    assert_not_authorized(
        "release a hold under a stale policy",
        fx.delete(&format!("/v1/holds/{stale}"), &other).await,
    );
    let (status, problem) = fx
        .post(
            "/v1/appointments",
            &fx.agent,
            "owner-confirm-stale",
            confirm(&stale),
        )
        .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{problem}");
    assert_eq!(problem["code"], "service.unavailable");
}

/// A booking agent of the second issuer: the same scopes and grant as the
/// first issuer's agent, its own client, and the subject given.
fn second_issuer_agent_token(subject: &str) -> String {
    let mut claims = json!({
        "iss": SECOND_ISSUER,
        "sub": subject,
        "azp": SECOND_CLIENT,
        "registry_scopes": "booking-read booking-explain",
        "registry_actor_kind": "service",
    });
    let mut grant = grant_claims();
    grant["registry_grant_client"] = json!(SECOND_CLIENT);
    claims.as_object_mut().unwrap().extend(
        grant
            .as_object()
            .unwrap()
            .iter()
            .map(|(key, value)| (key.clone(), value.clone())),
    );
    let now = Utc::now().timestamp();
    let object = claims.as_object_mut().unwrap();
    object.entry("aud").or_insert(json!(AUDIENCE));
    object.entry("iat").or_insert(json!(now));
    object
        .entry("exp")
        .or_insert(json!(pinned_now().timestamp() + 300));
    let mut header = Header::new(Algorithm::HS256);
    header.kid = Some("test".to_owned());
    header.typ = Some("at+jwt".to_owned());
    jsonwebtoken::encode(&header, &claims, &EncodingKey::from_secret(SECOND_SECRET)).unwrap()
}

/// One principal namespace per issuer: the same subject from a second issuer
/// does not own a hold the first issuer's subject holds.
#[tokio::test]
async fn a_subject_from_one_issuer_does_not_own_a_hold_of_the_same_subject_from_another() {
    let fx = fixture().await;
    let slot = first_slot(&fx, OFFERING, 90, 200).await;
    let (status, hold) = fx
        .post(
            "/v1/holds",
            &fx.agent,
            "namesake-hold",
            admission(&fx, OFFERING, slot),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{hold}");
    let hold_id = hold["holdId"].as_str().unwrap().to_owned();

    // The same `sub` the owner carries, signed by the second issuer.
    let namesake = second_issuer_agent_token("principal-agent");
    let (status, problem) = fx
        .post(
            "/v1/appointments",
            &namesake,
            "namesake-confirm",
            json!({"hold": hold_id, "admission": null}),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{problem}");
    assert_eq!(problem["code"], "operation.not-authorized");
    let (status, problem) = fx.delete(&format!("/v1/holds/{hold_id}"), &namesake).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{problem}");
    assert_eq!(problem["code"], "operation.not-authorized");

    // The owner still holds it.
    let (status, _) = fx.delete(&format!("/v1/holds/{hold_id}"), &fx.agent).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
}

/// A booking agent whose token carries a task grant and claims its kind but
/// asks for no scope: identity-only, so the issuer set admits it only where
/// the entry declares the client's kind.
fn scopeless_grant_token(subject: &str) -> String {
    let mut claims = json!({
        "sub": subject,
        "azp": CLIENT,
        "registry_scopes": "",
        "registry_actor_kind": "agent",
    });
    claims.as_object_mut().unwrap().extend(
        grant_claims()
            .as_object()
            .unwrap()
            .iter()
            .map(|(key, value)| (key.clone(), value.clone())),
    );
    token(claims)
}

/// The narrowing the identity-only rule made: a grant with no scope and a
/// merely claimed kind no longer commits.
#[tokio::test]
async fn a_grant_token_with_no_scope_and_a_claimed_kind_is_refused_at_a_commitment() {
    let fx = fixture().await;
    let start = first_slot(&fx, OFFERING, 90, 200).await;
    let http = fx.http_authenticating(authenticator());
    let response = send(
        http,
        "POST".to_owned(),
        "/v1/holds".to_owned(),
        scopeless_grant_token("scopeless-agent"),
        Some("scopeless-hold".to_owned()),
        Some(admission(&fx, OFFERING, start)),
    )
    .await;
    assert_eq!(response.0, StatusCode::FORBIDDEN, "{}", response.1);
    assert_eq!(
        response.1["code"], "profile.not-authorized",
        "{}",
        response.1
    );
    assert_eq!(response.1["failedCheck"], "actor-kind", "{}", response.1);
}

/// A grant with only OpenID Connect scopes is as identity-only as one with
/// none.
#[tokio::test]
async fn a_grant_token_with_only_openid_scopes_and_a_claimed_kind_is_refused_at_a_commitment() {
    let fx = fixture().await;
    let start = first_slot(&fx, OFFERING, 90, 200).await;
    let http = fx.http_authenticating(authenticator());
    let mut claims = json!({
        "sub": "openid-agent",
        "azp": CLIENT,
        "registry_scopes": "openid profile",
        "registry_actor_kind": "agent",
    });
    claims.as_object_mut().unwrap().extend(
        grant_claims()
            .as_object()
            .unwrap()
            .iter()
            .map(|(key, value)| (key.clone(), value.clone())),
    );
    let response = send(
        http,
        "POST".to_owned(),
        "/v1/holds".to_owned(),
        token(claims),
        Some("openid-hold".to_owned()),
        Some(admission(&fx, OFFERING, start)),
    )
    .await;
    assert_eq!(response.0, StatusCode::FORBIDDEN, "{}", response.1);
    assert_eq!(
        response.1["code"], "profile.not-authorized",
        "{}",
        response.1
    );
    assert_eq!(response.1["failedCheck"], "actor-kind", "{}", response.1);
}

/// The migration the changelog gives: the entry declares the client's kind,
/// and the same token commits.
#[tokio::test]
async fn the_same_token_commits_once_the_entry_declares_the_client_kind() {
    let fx = fixture().await;
    let start = first_slot(&fx, OFFERING, 90, 200).await;
    let http = fx.http_authenticating(authenticator_declaring(
        BTreeMap::new(),
        DeclaredKinds::Clients(BTreeMap::from([(
            CLIENT.to_owned(),
            registry_platform_oidc::ActorKind::Agent,
        )])),
    ));
    let response = send(
        http,
        "POST".to_owned(),
        "/v1/holds".to_owned(),
        scopeless_grant_token("scopeless-agent"),
        Some("declared-hold".to_owned()),
        Some(admission(&fx, OFFERING, start)),
    )
    .await;
    assert_eq!(response.0, StatusCode::CREATED, "{}", response.1);
}

/// With two issuer entries the principal an audit row of a commitment names
/// covers the verifying issuer as well as the subject, as every ownership
/// decision does: one subject from two issuers is two principals in the audit.
#[tokio::test]
async fn the_audit_principal_is_the_pair_of_issuer_and_subject() {
    let fx = fixture().await;
    let first_start = first_slot(&fx, OFFERING, 90, 200).await;
    let (status, hold) = fx
        .post(
            "/v1/holds",
            &fx.agent,
            "audit-principal-first",
            admission(&fx, OFFERING, first_start),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{hold}");
    let second_start = first_slot(&fx, OFFERING, 300, 440).await;
    let (status, hold) = fx
        .post(
            "/v1/holds",
            &second_issuer_agent_token("principal-agent"),
            "audit-principal-second",
            admission(&fx, OFFERING, second_start),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{hold}");

    let principals: Vec<String> = fx
        .capture
        .records("response")
        .into_iter()
        .filter(|record| {
            record["operation"] == "hold.create" && record["reason"] == "authorization.allowed"
        })
        .map(|record| {
            record["principalPseudonym"]
                .as_str()
                .expect("a granted row names its principal")
                .to_owned()
        })
        .collect();
    assert_eq!(principals.len(), 2, "{principals:?}");
    assert_ne!(
        principals[0], principals[1],
        "one subject from two issuers is two principals"
    );
}

/// The problem document of a response, without its per-request trace.
async fn problem_members(response: axum::response::Response) -> serde_json::Map<String, Value> {
    let bytes = to_bytes(response.into_body(), 1 << 20)
        .await
        .expect("a bounded test body");
    let mut members = serde_json::from_slice::<Value>(&bytes)
        .expect("a JSON problem")
        .as_object()
        .expect("a problem object")
        .clone();
    assert!(members.remove("traceId").is_some());
    members
}

async fn get_as(http: Router, uri: &str, token: &str) -> axum::response::Response {
    http.oneshot(
        Request::builder()
            .method("GET")
            .uri(uri)
            .header("authorization", format!("Bearer {token}"))
            .body(Body::empty())
            .expect("a well-formed test request"),
    )
    .await
    .expect("an in-process request always answers")
}

#[tokio::test]
async fn the_development_body_names_the_failed_check_and_production_does_not() {
    let fx = fixture().await;
    // A token signed with a key no issuer published.
    let mut forged_claims = json!({
        "sub": "principal-read",
        "azp": CLIENT,
        "registry_scopes": "booking-read",
        "registry_actor_kind": "service",
    });
    let now = Utc::now().timestamp();
    let object = forged_claims.as_object_mut().unwrap();
    object.insert("iss".to_owned(), json!(ISSUER));
    object.insert("aud".to_owned(), json!(AUDIENCE));
    object.insert("iat".to_owned(), json!(now));
    object.insert("exp".to_owned(), json!(pinned_now().timestamp() + 300));
    let mut header = Header::new(Algorithm::HS256);
    header.kid = Some("test".to_owned());
    header.typ = Some("at+jwt".to_owned());
    let forged = jsonwebtoken::encode(
        &header,
        &forged_claims,
        &EncodingKey::from_secret(b"another-secret-another-secret-another!"),
    )
    .unwrap();

    let mut answers = Vec::new();
    for posture in [
        registry_platform_config::Posture::Production,
        registry_platform_config::Posture::Development,
    ] {
        let response = get_as(fx.http_declared(posture), "/v1/services", &forged).await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{posture:?}");
        answers.push(problem_members(response).await);
    }
    let [production, mut development] = <[_; 2]>::try_from(answers).unwrap();
    assert!(!production.contains_key("failedCheck"), "{production:?}");
    assert_eq!(
        development.remove("failedCheck"),
        Some(json!(
            registry_platform_authcommon::FailedCheck::TokenSignature.as_str()
        ))
    );
    assert_eq!(
        development, production,
        "the development body adds failedCheck and nothing else"
    );
}

#[tokio::test]
async fn the_same_token_reaches_the_same_profile_in_both_postures() {
    let fx = fixture().await;
    let mut answers = Vec::new();
    for posture in [
        registry_platform_config::Posture::Production,
        registry_platform_config::Posture::Development,
    ] {
        let response = get_as(fx.http_declared(posture), "/v1/services", &fx.reader).await;
        assert_eq!(response.status(), StatusCode::OK, "{posture:?}");
        answers.push(to_bytes(response.into_body(), 1 << 20).await.unwrap());
    }
    assert_eq!(answers[0], answers[1]);

    // A token without the reads scope is refused the same way in both
    // postures, and development alone says which check refused it.
    let no_scope = operational_token("principal-read", "booking-other");
    let mut refusals = Vec::new();
    for posture in [
        registry_platform_config::Posture::Production,
        registry_platform_config::Posture::Development,
    ] {
        let response = get_as(fx.http_declared(posture), "/v1/services", &no_scope).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "{posture:?}");
        refusals.push(problem_members(response).await);
    }
    let [production, mut development] = <[_; 2]>::try_from(refusals).unwrap();
    assert_eq!(
        development.remove("failedCheck"),
        Some(json!(
            registry_platform_authcommon::FailedCheck::Scope.as_str()
        ))
    );
    assert_eq!(development, production);
}

/// Every closing writer advances the claim's revision, so the history event
/// that closes a claim is distinguishable from the one that opened it. The
/// expiry sweeper closes a hold exactly as release and cancellation do, and
/// must leave the same trace behind it.
#[tokio::test]
async fn hold_expiry_advances_the_claim_revision_like_every_other_close() {
    let fx = fixture().await;
    let slot = first_slot(&fx, OFFERING, 90, 200).await;
    let (status, hold) = fx
        .post(
            "/v1/holds",
            &fx.agent,
            "hold-revision",
            admission(&fx, OFFERING, slot),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    let hold_id = Uuid::parse_str(hold["holdId"].as_str().unwrap()).expect("a hold UUID");

    let expired = fx
        .store
        .expire_due_holds(pinned_now() + TimeDelta::minutes(11), 100)
        .await
        .expect("the hold expiry pass");
    assert_eq!(expired, 1);

    let history = fx
        .store
        .claim_history(hold_id, None, 10)
        .await
        .expect("the hold history");
    let revision_of = |kind: &str| {
        history
            .iter()
            .find(|event| event["kind"] == kind)
            .and_then(|event| event["revision"].as_i64())
    };
    assert_eq!(revision_of("held"), Some(1));
    assert_eq!(
        revision_of("expired"),
        Some(2),
        "the expiry event carries the revision its own close minted"
    );

    let claim = fx
        .store
        .claim(hold_id)
        .await
        .expect("the claim read")
        .expect("the expired hold row");
    assert_eq!(claim.revision, 2);
}

/// SEC-01 and SEC-11 at their shared transaction boundary. A confirmation may
/// enter while its hold is live and pause before it reaches the supply anchor.
/// Once the hold expires, a later transaction may reclaim and book that
/// capacity. The delayed confirmation must observe expiry after it takes the
/// anchor; transferring under its older request time would leave two active
/// bookings on one member.
#[tokio::test]
async fn a_delayed_confirmation_cannot_transfer_rebooked_capacity_after_expiry() {
    let fx = fixture().await;
    let slot = first_slot(&fx, OFFERING, 300, 440).await;
    let (status, hold) = fx
        .post(
            "/v1/holds",
            &fx.agent,
            "expiry-race-hold",
            admission(&fx, OFFERING, slot),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "the setup hold commits: {hold}"
    );
    let hold_id =
        Uuid::parse_str(hold["holdId"].as_str().expect("a hold id")).expect("a hold UUID");
    let expires_at = moment(&hold, "expiresAt");
    let confirmation_started_at = expires_at - TimeDelta::seconds(1);
    let after_expiry = expires_at + TimeDelta::seconds(1);
    let held = fx
        .store
        .claim(hold_id)
        .await
        .expect("read the held claim")
        .expect("the hold stands");
    let hold_actor = held.actor.clone();
    // The confirmation request the service rebuilds from the hold's own
    // allocation: its interval, and the member it already occupies.
    let mut confirmation: AdmissionRequest =
        serde_json::from_value(admission(&fx, OFFERING, slot)).expect("the admission request");
    confirmation.duration_minutes = Some(
        u32::try_from(
            held.displayed_end
                .signed_duration_since(held.displayed_start)
                .num_minutes(),
        )
        .expect("a bounded hold interval"),
    );
    confirmation.resource = Some(
        held.allocations
            .first()
            .expect("an exact-time hold carries its allocation")
            .resource
            .clone(),
    );

    // Capture the confirmation's request clock and resolved supply while the
    // hold is live, then stop it before the capacity transaction opens. This
    // is the same gap as authentication and supply resolution in the service.
    let delayed_store = fx.store.clone();
    let delayed_revision = fx.revision;
    let (started_tx, started_rx) = tokio::sync::oneshot::channel();
    let (resume_tx, resume_rx) = tokio::sync::oneshot::channel();
    let delayed = tokio::spawn(async move {
        let policy = read_policy(POLICY).expect("the booking test policy");
        let offering = policy.offering(OFFERING).expect("the test offering");
        let (facts, facts_revision) = delayed_store
            .facts()
            .await
            .expect("resolve supply before the stall");
        let parts = exact_supply_parts(&policy, &facts, offering);
        let lines = [primary_line(
            offering,
            &parts,
            confirmation.resource.as_deref(),
        )];
        let commitment = Commitment {
            now: confirmation_started_at,
            policy_revision: i64::try_from(delayed_revision).expect("a bounded revision"),
            facts_revision,
            actor: &hold_actor,
            actor_issuer: ISSUER,
            actor_subject: "principal-agent",
            source_manager: None,
            idempotency_key: "expiry-race-confirm",
            request_hash: "sha256:expiry-race-confirm",
            attempt_expires_at: confirmation_started_at + TimeDelta::days(7),
            grant_exp_unix: None,
            hooks: None,
        };
        started_tx
            .send(())
            .expect("the test is waiting for the captured confirmation");
        resume_rx.await.expect("resume the delayed confirmation");
        delayed_store
            .confirm_hold(
                hold_id,
                &CommitSupply::Bundle(&lines),
                Some(&confirmation),
                commitment,
            )
            .await
    });
    started_rx
        .await
        .expect("the confirmation captured its live-hold context");

    // A later request sees the hold as expired and legitimately books the
    // released capacity before the older confirmation reaches its anchor.
    let policy = read_policy(POLICY).expect("the booking test policy");
    let offering = policy.offering(OFFERING).expect("the test offering");
    let (facts, facts_revision) = fx.store.facts().await.expect("resolve current supply");
    let parts = exact_supply_parts(&policy, &facts, offering);
    let lines = [primary_line(offering, &parts, None)];
    let request: AdmissionRequest =
        serde_json::from_value(admission(&fx, OFFERING, slot)).expect("the admission request");
    let competing = fx
        .store
        .create_appointment(
            &CommitSupply::Bundle(&lines),
            &request,
            Commitment {
                now: after_expiry,
                policy_revision: i64::try_from(fx.revision).expect("a bounded revision"),
                facts_revision,
                actor: "competing-actor",
                actor_issuer: ISSUER,
                actor_subject: "competing-principal",
                source_manager: None,
                idempotency_key: "expiry-race-booking",
                request_hash: "sha256:expiry-race-booking",
                attempt_expires_at: after_expiry + TimeDelta::days(7),
                grant_exp_unix: None,
                hooks: None,
            },
        )
        .await
        .expect("the expired hold releases capacity to the competing booking");
    assert!(matches!(competing, CommitOutcome::Booking(_)));

    // The delayed confirmation now reaches the anchor under a clock after the
    // hold's expiry. It must refuse instead of transferring already-booked
    // capacity under its older request observation.
    fx.store.pin_clock(Arc::new(move || after_expiry));
    resume_tx
        .send(())
        .expect("the delayed confirmation is still waiting");
    let confirmation = delayed.await.expect("the confirmation task answers");
    assert!(
        matches!(
            confirmation,
            Err(CommitError::Refused(AdmissionRefusal::HoldExpired))
        ),
        "the delayed confirmation is refused as expired: {confirmation:?}"
    );

    let counts = fx
        .admin
        .query_one(
            "SELECT \
                 (SELECT count(*) FROM scheduling_claims \
                  WHERE kind='booking' AND state='active' AND displayed_start=$1), \
                 (SELECT state FROM scheduling_claims WHERE claim_id=$2)",
            &[&slot, &hold_id],
        )
        .await
        .expect("read the capacity decision");
    assert_eq!(
        counts.get::<_, i64>(0),
        1,
        "the expired hold never creates a second active booking"
    );
    assert_eq!(
        counts.get::<_, String>(1),
        "active",
        "the refused confirmation rolls back without consuming the hold row"
    );
}

/// Plant a hold the ledger carries without allocation rows on the exact-time
/// test offering, owned by the agent caller: the shape a window hold leaves
/// when it ended before its offering was republished as exact time.
async fn unallocated_hold(fx: &Fixture, state: &str, expires_at: DateTime<Utc>) -> Uuid {
    let hold_id = Uuid::new_v4();
    let start = pinned_now() + TimeDelta::hours(2);
    let end = start + TimeDelta::minutes(30);
    let policy_revision = i64::try_from(fx.revision).expect("a bounded revision");
    begin_current_test_writer(&fx.admin).await;
    fx.admin
        .execute(
            "INSERT INTO scheduling_claims(claim_id, kind, state, offering, \
             operational_service, operational_location, operational_mode, supply_id, \
             displayed_start, displayed_end, occupied_start, occupied_end, units, \
             hold_expires_at, revision, policy_revision, actor, owner_issuer, owner_subject) \
             VALUES($1,'hold',$2,$3,'registry-update','north-counter','arrival-window', \
             'retired-window',$4,$5,$4,$5,1,$6,1,$7,'actor-pseudonym',$8,'principal-agent')",
            &[
                &hold_id,
                &state,
                &OFFERING,
                &start,
                &end,
                &expires_at,
                &policy_revision,
                &ISSUER,
            ],
        )
        .await
        .expect("plant the unallocated hold");
    commit_current_test_writer(&fx.admin).await;
    hold_id
}

/// A hold without allocation rows on an exact-time offering has nothing to
/// place. Its confirmation answers the stored attempt or the refusal the
/// hold's state earns, and a live one is an inconsistent ledger that writes
/// nothing, whether the service or the store meets it.
#[tokio::test]
async fn an_unallocated_exact_time_hold_answers_only_a_replay_or_a_refusal() {
    let fx = fixture().await;
    let later = pinned_now() + TimeDelta::minutes(5);
    let earlier = pinned_now() - TimeDelta::minutes(5);

    let released = unallocated_hold(&fx, "released", later).await;
    let (status, problem) = fx
        .post(
            "/v1/appointments",
            &fx.agent,
            "unallocated-released",
            json!({"hold": released, "admission": null}),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{problem}");
    assert_eq!(problem["code"], "hold.released");

    // An expired hold is refused as expired, and that refusal's receipt
    // answers a retry of the key even after the hold's state moves on.
    let expired = unallocated_hold(&fx, "active", earlier).await;
    let confirm = json!({"hold": expired, "admission": null});
    let (status, problem) = fx
        .post(
            "/v1/appointments",
            &fx.agent,
            "unallocated-expired",
            confirm.clone(),
        )
        .await;
    assert_eq!(status, StatusCode::GONE, "{problem}");
    assert_eq!(problem["code"], "hold.expired");
    begin_current_test_writer(&fx.admin).await;
    fx.admin
        .execute(
            "UPDATE scheduling_claims SET state='released' WHERE claim_id=$1",
            &[&expired],
        )
        .await
        .expect("close the expired hold");
    commit_current_test_writer(&fx.admin).await;
    let (status, problem) = fx
        .post(
            "/v1/appointments",
            &fx.agent,
            "unallocated-expired",
            confirm,
        )
        .await;
    assert_eq!(
        status,
        StatusCode::GONE,
        "the stored refusal answers the retry: {problem}"
    );
    assert_eq!(problem["code"], "hold.expired");

    // A live hold without its rows never reaches a capacity transaction, and
    // the store refuses one it is handed directly without writing.
    let live = unallocated_hold(&fx, "active", later).await;
    let (status, problem) = fx
        .post(
            "/v1/appointments",
            &fx.agent,
            "unallocated-live",
            json!({"hold": live, "admission": null}),
        )
        .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{problem}");
    let (_, facts_revision) = fx.store.facts().await.expect("the records revision");
    let direct = fx
        .store
        .confirm_unallocated_hold(
            live,
            Commitment {
                now: pinned_now(),
                policy_revision: i64::try_from(fx.revision).expect("a bounded revision"),
                facts_revision,
                actor: "actor-pseudonym",
                actor_issuer: ISSUER,
                actor_subject: "principal-agent",
                source_manager: None,
                idempotency_key: "unallocated-live-direct",
                request_hash: "sha256:unallocated-live-direct",
                attempt_expires_at: pinned_now() + TimeDelta::days(7),
                grant_exp_unix: None,
                hooks: None,
            },
        )
        .await;
    assert!(
        matches!(direct, Err(CommitError::Store(StoreError::Corrupt))),
        "a live unallocated hold is an inconsistent ledger: {direct:?}"
    );
    let ledger = fx
        .admin
        .query_one(
            "SELECT \
                 (SELECT count(*) FROM scheduling_claims WHERE kind='booking'), \
                 (SELECT state FROM scheduling_claims WHERE claim_id=$1)",
            &[&live],
        )
        .await
        .expect("read the claim ledger");
    assert_eq!(
        ledger.get::<_, i64>(0),
        0,
        "no confirmation wrote a booking"
    );
    assert_eq!(
        ledger.get::<_, String>(1),
        "active",
        "the live hold is left for release or expiry"
    );
}

#[tokio::test]
async fn cursors_page_their_own_listing_and_refuse_foreign_contexts() {
    let fx = fixture().await;
    let (status, first) = fx.get("/v1/services?limit=1", &fx.reader).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(first["items"].as_array().unwrap().len(), 1);
    let cursor = first["nextCursor"].as_str().unwrap().to_owned();
    let first_id = first["items"][0]["id"].as_str().unwrap().to_owned();

    let (status, second) = fx
        .get(&format!("/v1/services?limit=1&cursor={cursor}"), &fx.reader)
        .await;
    assert_eq!(status, StatusCode::OK);
    let items = second["items"].as_array().unwrap();
    assert_eq!(items.len(), 1);
    assert_ne!(items[0]["id"], first_id, "the page after the cursor is new");
    assert!(
        second["nextCursor"].is_null(),
        "two services fit in two pages"
    );

    // A cursor answers only the listing that minted it.
    let (status, problem) = fx
        .get(
            &format!("/v1/offerings?limit=1&cursor={cursor}"),
            &fx.reader,
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(problem["code"], "cursor.invalid");

    // Availability cursors bind to the exact window they paged.
    let (status, window) = fx
        .get(
            &format!("{}&limit=1", availability_uri(OFFERING, 90, 200)),
            &fx.reader,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let availability_cursor = window["nextCursor"].as_str().unwrap().to_owned();
    let (status, problem) = fx
        .get(
            &format!(
                "{}&limit=1&cursor={availability_cursor}",
                availability_uri(OFFERING, 300, 440),
            ),
            &fx.reader,
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(problem["code"], "cursor.invalid");
}

/// A caller may name a start at the far edge of what the date-time parser
/// admits. The range the service derives from it saturates at the last
/// representable instant instead of panicking the request: availability
/// answers an empty page, and explain answers the refusal a booking there
/// would meet.
#[tokio::test]
async fn a_start_at_the_edge_of_representable_time_answers_instead_of_panicking() {
    let fx = fixture().await;
    let edge = "%2B262142-12-31T00:00:00Z";
    let (status, page) = fx
        .get(
            &format!("/v1/availability?offering={OFFERING}&start={edge}"),
            &fx.reader,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert_eq!(page["items"], json!([]), "nothing is published that late");

    let (status, explained) = fx
        .get(
            &format!("/v1/availability/explain?offering={OFFERING}&start={edge}"),
            &fx.agent,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{explained}");
    assert!(
        explained["publicCode"].is_string(),
        "a start past every opening explains as a refusal: {explained}"
    );
}

fn call_context_keys() -> (CallContextSigner, CallContextVerifier) {
    let key = registry_platform_testing::access_token_test_key(Algorithm::ES256);
    let keys = registry_platform_testing::jwks_from_private_jwk(&key).to_string();
    let signer = CallContextSigner::from_private_jwk("https://session.example.test", key).unwrap();
    let verifier =
        CallContextVerifier::from_jwks_bytes(signer.trust_domain(), keys.as_bytes()).unwrap();
    (signer, verifier)
}

fn person_function_context(
    audience: &str,
    function: &str,
    service_role: &str,
) -> CallContextSigningInput {
    CallContextSigningInput {
        call_id: Uuid::new_v4().simple().to_string(),
        audience: audience.to_owned(),
        call: CallContextCall::PersonFunction {
            person: CallContextPerson {
                sign_in_issuer: ISSUER.to_owned(),
                subject: "portal-person".to_owned(),
                sign_in: "main".to_owned(),
            },
            function: CallContextFunction {
                function: function.to_owned(),
                service: "portal".to_owned(),
                declaration_digest: format!("sha256:{}", "a".repeat(64)),
            },
            service_role: Some(service_role.to_owned()),
            acting_for: None,
        },
    }
}

async fn signed_call_context(
    signer: &CallContextSigner,
    bearer: &str,
    audience: &str,
) -> SignedCallContext {
    let input = person_function_context(audience, "list-services", "reader");
    signer.sign(&input, bearer, 60).await.unwrap()
}

fn services_request(bearer: &str, context: Option<&str>) -> Request<Body> {
    let mut request = Request::builder()
        .uri("/v1/services")
        .header("authorization", format!("Bearer {bearer}"));
    if let Some(context) = context {
        request = request.header(TXN_TOKEN_HEADER, context);
    }
    request.body(Body::empty()).unwrap()
}

#[tokio::test]
async fn invalid_call_context_follows_bearer_verification_and_is_ignored_without_a_key() {
    use tracing::instrument::WithSubscriber as _;

    let fx = fixture().await;
    let request = |bearer: &str| services_request(bearer, Some("malformed-context-canary"));
    let response = fx.http.clone().oneshot(request(&fx.reader)).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    let (_, verifier) = call_context_keys();
    let app = fx.http_authenticating(authenticator().with_call_context_verifier(Some(verifier)));
    let response = app.clone().oneshot(request("invalid")).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        problem_members(response).await["code"],
        "authentication.refused"
    );

    let logs = registry_platform_testing::CapturedDiagnosticLogs::default();
    let response = app
        .oneshot(request(&fx.reader))
        .with_subscriber(logs.subscriber())
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let problem = problem_members(response).await;
    assert_eq!(problem["code"], "call-context.invalid");
    let body = Value::Object(problem).to_string();
    assert!(!body.contains("malformed-context-canary"));
    assert!(!body.contains("malformed-token"));
    let logs = logs.text();
    assert!(logs.contains("malformed-token"));
    assert!(!logs.contains("malformed-context-canary"));
}

#[tokio::test]
async fn signed_call_context_binds_the_service_bearer_and_accepted_audience() {
    let fx = fixture().await;
    let (signer, verifier) = call_context_keys();
    let app = fx.http_authenticating(authenticator().with_call_context_verifier(Some(verifier)));
    let direct = get_as(app.clone(), "/v1/services", &fx.reader).await;
    assert_eq!(direct.status(), StatusCode::OK);

    // The person named by the function differs from the service bearer.
    let signed = signed_call_context(&signer, &fx.reader, AUDIENCE).await;
    let response = app
        .clone()
        .oneshot(services_request(&fx.reader, Some(signed.as_str())))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    let other_audience = signed_call_context(&signer, &fx.reader, "urn:other").await;
    for (case, bearer, context) in [
        ("wrong bearer", &fx.agent, &signed),
        ("wrong audience", &fx.reader, &other_audience),
    ] {
        let request = services_request(bearer, Some(context.as_str()));
        let response = app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{case}");
        assert_eq!(
            problem_members(response).await["code"],
            "call-context.invalid",
            "{case}"
        );
    }
}

#[tokio::test]
async fn audit_records_call_context_with_pseudonyms_only() {
    use registry_platform_audit::{derive_client_pseudonym, derive_principal_pseudonym};
    use registry_platform_oidc::call_context::CallContextService;

    let fx = fixture().await;
    let (signer, verifier) = call_context_keys();
    let app = fx.http_authenticating(authenticator().with_call_context_verifier(Some(verifier)));
    let hasher = fixture_audit_hasher();
    let (first, second) = first_overlapping_pair(&fx, OFFERING, 90, 260).await;
    let book = |slot, context: Option<&SignedCallContext>| {
        let body = json!({"hold": null, "admission": admission(&fx, OFFERING, slot)});
        let mut request = Request::post("/v1/appointments")
            .header("authorization", format!("Bearer {}", fx.agent))
            .header("content-type", "application/json")
            .header("idempotency-key", "context-booking");
        if let Some(context) = context {
            request = request.header(TXN_TOKEN_HEADER, context.as_str());
        }
        app.clone()
            .oneshot(request.body(Body::from(body.to_string())).unwrap())
    };

    let person = person_function_context(AUDIENCE, "book-appointment", "booker");
    let page = signer.sign(&person, &fx.agent, 60).await.unwrap();
    let response = book(first, Some(&page)).await.unwrap();
    assert_eq!(response.status(), StatusCode::CREATED);

    // A changed booking under the same key leaves the commitment unfinished.
    let machine = CallContextSigningInput {
        call_id: Uuid::new_v4().simple().to_string(),
        audience: AUDIENCE.to_owned(),
        call: CallContextCall::ServiceFunction {
            service: CallContextService::Machine {
                client: "booking-client".to_owned(),
                caller_role: Some("partner".to_owned()),
            },
            function: CallContextFunction {
                function: "batch-book".to_owned(),
                service: "portal".to_owned(),
                declaration_digest: format!("sha256:{}", "b".repeat(64)),
            },
            service_role: Some("booker".to_owned()),
        },
    };
    let batch = signer.sign(&machine, &fx.agent, 60).await.unwrap();
    let response = book(second, Some(&batch)).await.unwrap();
    assert_eq!(response.status(), StatusCode::CONFLICT);
    assert_eq!(
        problem_members(response).await["code"],
        "idempotency.key-reused"
    );

    // The same bearer replaying the original booking has no inherited context.
    let response = book(first, None).await.unwrap();
    assert_eq!(response.status(), StatusCode::CREATED);

    let entries = fx.capture.entries();
    assert_eq!(entries.len(), 6);
    for entry in &entries {
        let line = entry.to_string();
        for raw in [
            "portal-person",
            ISSUER,
            "booking-client",
            "principal-agent",
            CLIENT,
            page.as_str(),
            batch.as_str(),
            &fx.agent,
        ] {
            assert!(
                !line.contains(raw),
                "the audit exposed an identity or token"
            );
        }
        assert_eq!(entry["schema"], "registry-booking-audit/v1");
        if entry["phase"] == "response" {
            assert!(entry["record"].get("callContext").is_none());
        }
    }
    let allowed = one_request_and_one_response(&entries[..2]);
    assert_eq!(allowed["operation"], "appointment.create");
    assert_eq!(allowed["outcome"], "allowed");
    one_unfinished_response(&entries[2..4], "idempotency.key-reused");
    one_request_and_one_response(&entries[4..]);
    let mut original = entries[0]["record"].clone();
    assert_eq!(
        original.as_object_mut().unwrap().remove("callContext"),
        Some(json!({
            "callerKind": "person",
            "via": "page",
            "callId": person.call_id,
            "function": "book-appointment",
            "declarationDigest": format!("sha256:{}", "a".repeat(64)),
            "serviceRole": "booker",
            "signIn": "main",
            "principalPseudonym": derive_principal_pseudonym(&hasher, ISSUER, "portal-person").unwrap(),
        }))
    );
    assert_eq!(
        entries[2]["record"]["callContext"],
        json!({
            "callerKind": "service",
            "via": "machine",
            "callId": machine.call_id,
            "function": "batch-book",
            "declarationDigest": format!("sha256:{}", "b".repeat(64)),
            "serviceRole": "booker",
            "callerRole": "partner",
            "clientPseudonym": derive_client_pseudonym(&hasher, "booking-client").unwrap(),
        })
    );

    assert_eq!(entries[4]["record"], original);
}

#[tokio::test]
async fn unsupported_product_refuses_party_header_with_and_without_context_key() {
    let fx = fixture().await;
    let (signer, verifier) = call_context_keys();
    let signed = signed_call_context(&signer, &fx.reader, AUDIENCE).await;
    let configured =
        fx.http_authenticating(authenticator().with_call_context_verifier(Some(verifier)));
    let context = Some(signed.as_str());
    for name in [ACTING_FOR_HEADER, ACTING_FOR_ACTOR_HEADER] {
        // The all-routes test covers bare headers without a key.
        for (app, context) in [
            (&fx.http, context),
            (&configured, context),
            (&configured, None),
        ] {
            let mut request = services_request(&fx.reader, context);
            request
                .headers_mut()
                .insert(name, Uuid::new_v4().to_string().parse().unwrap());
            let response = app.clone().oneshot(request).await.unwrap();
            assert_eq!(response.status(), StatusCode::FORBIDDEN, "{name}");
            assert_eq!(
                problem_members(response).await["code"],
                "acting-for.unsupported",
                "{name}"
            );
        }
    }
}

#[tokio::test]
async fn booking_refuses_a_party_header_on_every_route() {
    let fx = fixture().await;
    let http = source_busy::source_router(&fx, &source_busy::profiles());

    // The guard follows bearer verification. The health and readiness probes
    // are unauthenticated and never enter the product's admission path.
    let party = Uuid::new_v4().to_string();
    let request = Request::builder()
        .uri("/v1/booking")
        .header("authorization", "Bearer invalid")
        .header("Registry-Acting-For", party.as_str())
        .body(Body::empty())
        .unwrap();
    let response = http.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        problem_members(response).await["code"],
        "authentication.refused"
    );

    let agent = &fx.agent;
    let desk = operational_token("desk", "booking-appointments-desk");
    let importer = operational_token("calendar-importer", "booking-busy-write");
    let slot = first_slot(&fx, OFFERING, 300, 440).await;
    let availability = availability_uri(OFFERING, 300, 440);
    let explain = format!(
        "/v1/availability/explain?offering={OFFERING}&start={}",
        stamp(slot)
    );
    let preview = json!({"offering": OFFERING, "start": stamp(slot)});
    let busy = source_busy::reconciliation(0, "fresh", slot, json!([]));
    let busy_preview = "/v1/source-busy/preview?accessProfile=calendar-a";
    let busy_apply = "/v1/source-busy/apply?accessProfile=calendar-a";
    let operations = operational_reads::operational_uri(pinned_now(), slot, "desk");
    let hold = format!("/v1/holds/{}", Uuid::new_v4());
    let appointments = appointments_by_reference_uri("case-one", 1, None);
    let appointment = format!("/v1/appointments/{}", Uuid::new_v4());
    let history = format!("{appointment}/history");
    let reschedule_uri = format!("{appointment}/reschedule");
    let cancel_uri = format!("{appointment}/cancel");
    let attendance_uri = format!("{appointment}/attendance");
    let booking = admission(&fx, OFFERING, slot);
    let create = json!({"admission": booking});
    let reschedule = json!({"observedRevision": 1, "admission": booking});
    let cancel = json!({"observedRevision": 1});
    let attendance = json!({
        "observedAppointmentRevision": 1,
        "observedRevision": 0,
        "state": "arrived",
        "observedAt": stamp(pinned_now()),
    });

    let routes: &[(&str, &str, &str, Option<&Value>)] = &[
        ("GET", "/v1/booking", agent, None),
        ("GET", "/v1/services", agent, None),
        ("GET", "/v1/offerings", agent, None),
        ("GET", "/v1/resources", agent, None),
        ("GET", "/v1/locations", agent, None),
        ("GET", &availability, agent, None),
        ("GET", &explain, agent, None),
        ("POST", "/v1/availability/preview", agent, Some(&preview)),
        ("POST", busy_preview, &importer, Some(&busy)),
        ("POST", busy_apply, &importer, Some(&busy)),
        ("GET", &operations, &desk, None),
        ("POST", "/v1/holds", agent, Some(&booking)),
        ("DELETE", &hold, agent, None),
        ("GET", &appointments, agent, None),
        ("POST", "/v1/appointments", agent, Some(&create)),
        ("POST", "/v1/appointments/receipt", agent, Some(&create)),
        ("GET", &appointment, agent, None),
        ("GET", &history, agent, None),
        ("POST", &reschedule_uri, agent, Some(&reschedule)),
        ("POST", &cancel_uri, agent, Some(&cancel)),
        ("PUT", &attendance_uri, agent, Some(&attendance)),
    ];
    for &(verb, uri, bearer, body) in routes {
        for (header, value) in [
            ("Registry-Acting-For", party.as_str()),
            ("Registry-Acting-For-Actor", "stated-actor"),
        ] {
            let case = format!("{verb} {uri} with {header}");
            let mut request = Request::builder()
                .method(verb)
                .uri(uri)
                .header("authorization", format!("Bearer {bearer}"))
                .header("content-type", "application/json")
                .header(header, value);
            if body.is_some() && (uri == "/v1/holds" || uri.starts_with("/v1/appointments")) {
                request = request.header("idempotency-key", "party-refused");
            }
            let payload = body.map_or_else(Body::empty, |value| Body::from(value.to_string()));
            let request = request.body(payload).unwrap();
            let response = http.clone().oneshot(request).await.unwrap();
            assert_eq!(response.status(), StatusCode::FORBIDDEN, "{case}");
            let problem = problem_members(response).await;
            assert_eq!(problem["code"], "acting-for.unsupported", "{case}");
            assert_eq!(problem["status"], 403, "{case}");
            assert_eq!(
                problem["type"],
                registry_booking_core::type_uri("acting-for.unsupported"),
                "{case}"
            );
        }
    }
    assert_eq!(claims_and_receipts(&fx).await, (0, 0));
}

#[tokio::test]
async fn the_edge_refuses_unauthenticated_callers_and_unauthorized_mutations() {
    let fx = fixture().await;
    let slot = first_slot(&fx, OFFERING, 300, 440).await;

    let (status, problem) = fx.request("GET", "/v1/services", "", None, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(problem["code"], "authentication.refused");

    // The reader holds the reads scope but not the explain scope.
    let (status, problem) = fx
        .get(
            &format!(
                "/v1/availability/explain?offering={OFFERING}&start={}",
                stamp(slot)
            ),
            &fx.reader,
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(problem["code"], "profile.not-authorized");

    // Readable availability is not authority to book: the reader carries no
    // task grant.
    let (status, problem) = fx
        .post(
            "/v1/holds",
            &fx.reader,
            "reader-hold",
            admission(&fx, OFFERING, slot),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(problem["code"], "operation.not-authorized");

    // With the explain scope, a free start explains as admitting, and a
    // committed one explains the public code with the detailed one behind it.
    let (status, free) = fx
        .get(
            &format!(
                "/v1/availability/explain?offering={OFFERING}&start={}",
                stamp(slot)
            ),
            &fx.agent,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        free["publicCode"].is_null(),
        "a free start explains as admitting"
    );

    let other = first_slot(&fx, OFFERING, 480, 620).await;
    let _ = booked(&fx, 480, 620, "explain-booked").await;
    let (status, explained) = fx
        .get(
            &format!(
                "/v1/availability/explain?offering={OFFERING}&start={}",
                stamp(other)
            ),
            &fx.agent,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    // A contended start carries the same public and detailed code; the
    // detailed vocabulary exists for refusals the public projection hides
    // behind the same few words.
    assert_eq!(explained["publicCode"], "capacity.exhausted");
    assert_eq!(explained["detailedCode"], "capacity.exhausted");
}

#[tokio::test]
async fn explain_assumes_the_offerings_declared_inputs_are_present() {
    let authored = POLICY.replacen(
        "    cancellationCutoffMinutes: 240",
        "    prerequisites: [registry-update-permit]\n    cancellationCutoffMinutes: 240",
        1,
    );
    let policy = read_policy(&authored).expect("the policy with a required input");
    let mut pool_ids: Vec<String> = policy
        .offerings
        .iter()
        .filter_map(|offering| offering.exact_time.as_ref().map(|exact| exact.pool.clone()))
        .collect();
    pool_ids.sort();
    pool_ids.dedup();
    let fx = fixture_publishing(&authored, &pool_ids).await;
    let slot = first_slot(&fx, OFFERING, 300, 440).await;

    let (status, explanation) = fx
        .get(
            &format!(
                "/v1/availability/explain?offering={OFFERING}&start={}",
                stamp(slot)
            ),
            &fx.agent,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{explanation}");
    assert!(
        explanation["publicCode"].is_null(),
        "the synthetic probe satisfies declared inputs: {explanation}"
    );
}

#[tokio::test]
async fn a_commitment_against_an_unanchored_pool_refuses_loudly() {
    // Publish the policy with only one of its two pools anchored: reads
    // still answer, while a commitment that must lock the unanchored pool
    // refuses rather than transacting without the anchor it serializes
    // against, and the refusal leaves no stored attempt behind.
    let fx = fixture_anchoring(&["north-counter".to_owned()]).await;
    let slot = first_slot(&fx, SECOND_OFFERING, 300, 440).await;
    let (status, problem) = fx
        .post(
            "/v1/appointments",
            &fx.agent,
            "unanchored-1",
            json!({"hold": null, "admission": admission(&fx, SECOND_OFFERING, slot)}),
        )
        .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(problem["code"], "service.unavailable");

    // Nothing was decided: no attempt was recorded, so a fresh key meets the
    // same refusal.
    let (status, problem) = fx
        .post(
            "/v1/appointments",
            &fx.agent,
            "unanchored-2",
            json!({"hold": null, "admission": admission(&fx, SECOND_OFFERING, slot)}),
        )
        .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(problem["code"], "service.unavailable");
}

#[tokio::test]
async fn an_arrival_offering_without_its_window_record_is_an_operator_gap() {
    let start = window_start();
    let fx = fixture_publishing(
        &policy_with_window(),
        &["north-counter".to_owned(), "two-counter".to_owned()],
    )
    .await;

    let (status, unavailable) = fx
        .get(&availability_uri(WINDOW_OFFERING, 60, 300), &fx.reader)
        .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{unavailable}");
    assert_eq!(unavailable["code"], "service.unavailable");

    let (status, unavailable) = fx
        .post(
            "/v1/appointments",
            &fx.agent,
            "missing-window-record",
            arrival(&fx, start, None),
        )
        .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{unavailable}");
    assert_eq!(unavailable["code"], "service.unavailable");
}

/// Adoption binds one deployment identity: claiming from empty is the
/// fixture's own provisioning line, the same id again is a no-op, and a
/// different id is refused, so two deployments never share one database
/// silently.
#[tokio::test]
async fn adoption_binds_one_identity_and_refuses_a_second() {
    let fx = fixture().await;
    fx.owner
        .adopt(PROJECT_ID)
        .await
        .expect("re-adopting the same id is a no-op");
    assert!(matches!(
        fx.owner.adopt("another-deployment").await,
        Err(registry_booking::store::StoreError::Corrupt)
    ));
    // The refused adopt changed nothing: the deployment still answers under
    // its adopted identity.
    let (status, document) = fx.get("/v1/booking", &fx.reader).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(document["projectId"], PROJECT_ID);
    assert!(document.get("bookingId").is_none());
    assert!(document.get("schedulingId").is_none());
    let (retired, _) = fx.get("/v1/scheduling", &fx.reader).await;
    assert_eq!(retired, StatusCode::NOT_FOUND);
}

/// An idempotency key answers three ways over its life. The same request
/// replays the first answer verbatim. A different request under the same key
/// is refused as reused. A request retried after the receipt's retention
/// period is refused as expired, because the sweep tombstones the receipt
/// instead of deleting it: a deleted receipt would let the retry execute a
/// second time and book a second appointment.
#[tokio::test]
async fn an_idempotency_key_replays_refuses_a_reuse_and_expires_into_a_refusal() {
    let fx = fixture().await;
    let (first, second) = first_overlapping_pair(&fx, OFFERING, 90, 260).await;
    let (status, appointment) = fx
        .post(
            "/v1/appointments",
            &fx.agent,
            "idem-1",
            json!({"hold": null, "admission": admission(&fx, OFFERING, first)}),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    let appointment_id = appointment["appointmentId"].as_str().unwrap().to_owned();

    // The same key with the same payload replays the stored answer.
    let (status, replayed) = fx
        .post(
            "/v1/appointments",
            &fx.agent,
            "idem-1",
            json!({"hold": null, "admission": admission(&fx, OFFERING, first)}),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(replayed["appointmentId"], appointment_id);

    // The same key with a different payload is a reuse, not a replay.
    let (status, problem) = fx
        .post(
            "/v1/appointments",
            &fx.agent,
            "idem-1",
            json!({"hold": null, "admission": admission(&fx, OFFERING, second)}),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(problem["code"], "idempotency.key-reused");

    // The retention sweep passes over the receipt's period.
    let erased = fx
        .store
        .erase_expired_attempts(pinned_now() + TimeDelta::days(8))
        .await
        .expect("the retention sweep runs");
    assert_eq!(erased, 1, "the sweep covers the one stored receipt");

    // The key is spent, not forgotten: the retry is refused, and no second
    // appointment was booked behind it.
    let (status, problem) = fx
        .post(
            "/v1/appointments",
            &fx.agent,
            "idem-1",
            json!({"hold": null, "admission": admission(&fx, OFFERING, first)}),
        )
        .await;
    assert_eq!(status, StatusCode::GONE);
    assert_eq!(problem["code"], "idempotency.expired");

    // A different payload under the spent key is still a reuse: the erased
    // receipt keeps the request it answered, so a conflict outranks expiry.
    let (status, problem) = fx
        .post(
            "/v1/appointments",
            &fx.agent,
            "idem-1",
            json!({"hold": null, "admission": admission(&fx, OFFERING, second)}),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(problem["code"], "idempotency.key-reused");

    // The original appointment stands untouched.
    let (status, fetched) = fx
        .get(&format!("/v1/appointments/{appointment_id}"), &fx.agent)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(fetched["state"], "confirmed");
    assert_eq!(moment(&fetched, "start"), first);
}

/// The raw issuer, subject, and key an attempt row carries live only as long
/// as its receipt. The sweep that drops a receipt clears them too, and the
/// key stays spent under its digest: the same caller's retry is refused as
/// expired, a changed retry as reused, and another caller's identical key is
/// a fresh request, because the digest binds the key to the caller.
#[tokio::test]
async fn a_spent_key_forgets_its_raw_caller_after_the_receipt_horizon_and_stays_spent() {
    let fx = fixture().await;
    let (spent_slot, changed_slot) = first_overlapping_pair(&fx, OFFERING, 90, 260).await;
    let spent_body = json!({"hold": null, "admission": admission(&fx, OFFERING, spent_slot)});
    let (status, spent) = fx
        .post("/v1/appointments", &fx.agent, "spent-1", spent_body.clone())
        .await;
    assert_eq!(status, StatusCode::CREATED, "{spent}");
    let kept_slot = first_slot(&fx, OFFERING, 300, 460).await;
    let kept_body = json!({"hold": null, "admission": admission(&fx, OFFERING, kept_slot)});
    let (status, kept) = fx
        .post("/v1/appointments", &fx.agent, "kept-1", kept_body.clone())
        .await;
    assert_eq!(status, StatusCode::CREATED, "{kept}");

    // Hold one receipt past the sweep's horizon so it stays in force.
    fx.admin
        .execute(
            "UPDATE scheduling_attempts SET expires_at = $1 WHERE idempotency_key = 'kept-1'",
            &[&(pinned_now() + TimeDelta::days(30))],
        )
        .await
        .expect("keep one receipt in force past the sweep");
    let erased = fx
        .store
        .erase_expired_attempts(pinned_now() + TimeDelta::days(8))
        .await
        .expect("the retention sweep runs");
    assert_eq!(
        erased, 1,
        "the sweep reaches only the receipt past its period"
    );

    let spent_reference =
        attempt_key_reference(ISSUER, "principal-agent", "appointment:create", "spent-1");
    let row = fx
        .admin
        .query_one(
            "SELECT actor_issuer, actor_subject, idempotency_key, receipt IS NULL, \
             erased_at IS NOT NULL, scope FROM scheduling_attempts WHERE key_reference = $1",
            &[&spent_reference],
        )
        .await
        .expect("the spent key keeps its row under its digest");
    assert_eq!(
        row.get::<_, Option<String>>(0),
        None,
        "the issuer is cleared"
    );
    assert_eq!(
        row.get::<_, Option<String>>(1),
        None,
        "the subject is cleared"
    );
    assert_eq!(row.get::<_, Option<String>>(2), None, "the key is cleared");
    assert!(row.get::<_, bool>(3), "the receipt is dropped");
    assert!(row.get::<_, bool>(4), "the row is stamped erased");
    assert_eq!(row.get::<_, String>(5), "appointment:create");

    let kept_reference =
        attempt_key_reference(ISSUER, "principal-agent", "appointment:create", "kept-1");
    let row = fx
        .admin
        .query_one(
            "SELECT actor_issuer, actor_subject, idempotency_key, receipt IS NOT NULL, \
             erased_at IS NULL FROM scheduling_attempts WHERE key_reference = $1",
            &[&kept_reference],
        )
        .await
        .expect("the receipt in force keeps its row");
    assert_eq!(row.get::<_, Option<String>>(0).as_deref(), Some(ISSUER));
    assert_eq!(
        row.get::<_, Option<String>>(1).as_deref(),
        Some("principal-agent")
    );
    assert_eq!(row.get::<_, Option<String>>(2).as_deref(), Some("kept-1"));
    assert!(row.get::<_, bool>(3), "the receipt in force is kept");
    assert!(row.get::<_, bool>(4), "the receipt in force is not erased");
    let (status, replayed) = fx
        .post("/v1/appointments", &fx.agent, "kept-1", kept_body)
        .await;
    assert_eq!(status, StatusCode::CREATED, "{replayed}");
    assert_eq!(replayed["appointmentId"], kept["appointmentId"]);

    // The same caller's exact retry finds the spent key and is refused as
    // expired; a changed retry is refused as reused.
    let (status, problem) = fx
        .post("/v1/appointments", &fx.agent, "spent-1", spent_body.clone())
        .await;
    assert_eq!(status, StatusCode::GONE, "{problem}");
    assert_eq!(problem["code"], "idempotency.expired");
    let changed_body = json!({"hold": null, "admission": admission(&fx, OFFERING, changed_slot)});
    let (status, problem) = fx
        .post("/v1/appointments", &fx.agent, "spent-1", changed_body)
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{problem}");
    assert_eq!(problem["code"], "idempotency.key-reused");

    // Another caller's identical key is its own, and commits fresh.
    let other_slot = first_slot(&fx, OFFERING, 500, 660).await;
    let other = agent_token_for("principal-other");
    let (status, fresh) = fx
        .post(
            "/v1/appointments",
            &other,
            "spent-1",
            json!({"hold": null, "admission": admission(&fx, OFFERING, other_slot)}),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{fresh}");
    assert_ne!(fresh["appointmentId"], spent["appointmentId"]);

    // The digest row stays: a later sweep clears only the receipts still in
    // force and deletes nothing, so the key is spent indefinitely.
    let later = pinned_now() + TimeDelta::days(400);
    assert_eq!(
        fx.store
            .erase_expired_attempts(later)
            .await
            .expect("a later sweep runs"),
        2,
        "the later sweep reaches the two receipts still in force"
    );
    let spent_rows: i64 = fx
        .admin
        .query_one(
            "SELECT count(*) FROM scheduling_attempts WHERE key_reference = $1",
            &[&spent_reference],
        )
        .await
        .expect("count the spent key's rows")
        .get(0);
    assert_eq!(spent_rows, 1, "the spent key's digest row is never deleted");
    let (status, problem) = fx
        .post("/v1/appointments", &fx.agent, "spent-1", spent_body)
        .await;
    assert_eq!(status, StatusCode::GONE, "{problem}");
    assert_eq!(problem["code"], "idempotency.expired");
}

/// Two writers reaching the same idempotency key at once: one commits, and
/// the loser is told the key is already spoken for instead of being told the
/// service is unavailable. The loser's whole transaction rolls back, so the
/// slot it was reaching for stays free.
#[tokio::test]
async fn a_concurrent_writer_of_one_idempotency_key_is_refused_not_failed() {
    let fx = fixture().await;
    let (first, second) = first_overlapping_pair(&fx, OFFERING, 90, 260).await;
    let (status, _) = fx
        .post(
            "/v1/appointments",
            &fx.agent,
            "race-1",
            json!({"hold": null, "admission": admission(&fx, OFFERING, first)}),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);

    // Another writer under the caller's own identity claims "race-2" and has
    // not committed yet, so the request below reads no stored attempt and
    // only meets the key at the moment it writes its own.
    let reference =
        attempt_key_reference(ISSUER, "principal-agent", "appointment:create", "race-2");
    fx.admin
        .batch_execute(&format!(
            "BEGIN; \
             INSERT INTO scheduling_attempts(attempt_id, key_reference, actor_issuer, \
             actor_subject, scope, idempotency_key, request_hash, state, status_code, receipt, \
             expires_at) \
             SELECT gen_random_uuid(), '{reference}', actor_issuer, actor_subject, scope, \
             'race-2', 'a-different-request', state, status_code, receipt, expires_at \
             FROM scheduling_attempts WHERE idempotency_key = 'race-1'",
        ))
        .await
        .expect("hold the idempotency key from another writer");

    let contender = tokio::spawn(send(
        fx.http.clone(),
        "POST".to_owned(),
        "/v1/appointments".to_owned(),
        fx.agent.clone(),
        Some("race-2".to_owned()),
        Some(json!({"hold": null, "admission": admission(&fx, OFFERING, second)})),
    ));
    // The contender runs to the point where it writes its attempt and waits
    // there on the key; releasing the other writer decides the race.
    sessions_waiting_behind(&fx.admin, 1).await;
    fx.admin
        .batch_execute("COMMIT")
        .await
        .expect("release the held idempotency key");
    let (status, problem) = contender.await.expect("the contending request answers");
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(problem["code"], "idempotency.key-reused");

    // Losing the key decided nothing: the slot the contender reached for is
    // still offered.
    assert!(slot_offered(&fx, OFFERING, 90, 260, second).await);
}

/// Book once, then race an identical request under a second key against an
/// uncommitted copy of the winner's receipt. The slot is already taken, so
/// the contender's capacity check refuses it and its refused-attempt insert
/// meets the winner's key: the recovery branch replays that receipt. With
/// `refuse_response`, the destination accepts only the contender's request
/// entry. Returns the winner, the contender's answer, and the entries the
/// contender appended.
async fn race_an_exhausted_identical_request(
    fx: &Fixture,
    seed_key: &str,
    key: &str,
    refuse_response: bool,
) -> (Value, (StatusCode, Value), Vec<Value>) {
    let slot = first_slot(fx, OFFERING, 90, 260).await;
    let body = json!({"hold": null, "admission": admission(fx, OFFERING, slot)});
    let (status, appointment) = fx
        .post("/v1/appointments", &fx.agent, seed_key, body.clone())
        .await;
    assert_eq!(status, StatusCode::CREATED, "{appointment}");

    let reference = attempt_key_reference(ISSUER, "principal-agent", "appointment:create", key);
    fx.admin
        .batch_execute(&format!(
            "BEGIN; \
             INSERT INTO scheduling_attempts(attempt_id, key_reference, actor_issuer, \
             actor_subject, scope, idempotency_key, request_hash, state, status_code, receipt, \
             expires_at) \
             SELECT gen_random_uuid(), '{reference}', actor_issuer, actor_subject, scope, \
             '{key}', request_hash, state, status_code, receipt, expires_at \
             FROM scheduling_attempts WHERE idempotency_key = '{seed_key}'"
        ))
        .await
        .expect("hold the winning receipt from another writer");

    let before = fx.capture.entries().len();
    if refuse_response {
        fx.capture.refuse_after(before + 1);
    }
    let contender = tokio::spawn(send(
        fx.http.clone(),
        "POST".to_owned(),
        "/v1/appointments".to_owned(),
        fx.agent.clone(),
        Some(key.to_owned()),
        Some(body),
    ));
    sessions_waiting_behind(&fx.admin, 1).await;
    fx.admin
        .batch_execute("COMMIT")
        .await
        .expect("release the winning receipt");
    let answer = contender.await.expect("the contending request answers");
    let appended = fx.capture.entries().split_off(before);
    (appointment, answer, appended)
}

/// BOOKING-SEC-14: the racing replay is audited like any other. The
/// contender's request entry is answered by exactly one response entry,
/// which records the winning success it releases as allowed.
#[tokio::test]
async fn a_concurrent_identical_request_replays_the_winning_receipt() {
    let fx = fixture().await;
    let (appointment, (status, replayed), appended) =
        race_an_exhausted_identical_request(&fx, "race-same-seed", "race-same", false).await;
    assert_eq!(status, StatusCode::CREATED, "{replayed}");
    assert_eq!(replayed["appointmentId"], appointment["appointmentId"]);
    let response = one_request_and_one_response(&appended);
    assert_eq!(response["operation"], "appointment.create");
    assert_eq!(response["outcome"], "allowed");
    assert_eq!(response["reason"], "authorization.allowed");
}

/// BOOKING-SEC-14: the racing replay holds the winner's receipt, which
/// may be a success. It is not released when the destination refuses its
/// response entry: the caller is told the service is unavailable.
#[tokio::test]
async fn a_racing_replay_is_not_released_when_its_response_entry_is_refused() {
    let fx = fixture().await;
    let (appointment, (status, problem), appended) =
        race_an_exhausted_identical_request(&fx, "race-refused-seed", "race-refused", true).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{problem}");
    assert_eq!(problem["code"], "service.unavailable");
    let appointment_id = appointment["appointmentId"].as_str().unwrap();
    assert!(
        !problem.to_string().contains(appointment_id),
        "the retained receipt is not released"
    );
    assert_eq!(appended.len(), 1, "{appended:?}");
    assert_eq!(appended[0]["phase"], "request");
}

/// A success-side idempotency race differs from the exhausted-capacity race
/// above: the contender still has capacity to admit when it reaches the
/// completed-attempt insert. The winner's uncommitted key is invisible at the
/// initial replay read, then wins the insert conflict. The contender must roll
/// back its tentative claim and replay that receipt.
#[tokio::test]
async fn concurrent_identical_admissible_requests_replay_one_winning_success() {
    let start = window_start();
    let fx = fixture_with_window(start).await;
    let body = arrival(&fx, start, Some("public"));
    let (status, winner) = fx
        .post(
            "/v1/appointments",
            &fx.agent,
            "same-admissible-seed",
            body.clone(),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{winner}");

    // Stage the same completed attempt under the contested key without
    // committing it. The two-unit window still has one unit free, so the
    // contender evaluates successfully and reaches this row conflict.
    let reference = attempt_key_reference(
        ISSUER,
        "principal-agent",
        "appointment:create",
        "same-admissible-request",
    );
    fx.admin
        .batch_execute(&format!(
            "BEGIN; \
             INSERT INTO scheduling_attempts(attempt_id, key_reference, actor_issuer, \
             actor_subject, scope, idempotency_key, request_hash, state, status_code, receipt, \
             expires_at) \
             SELECT gen_random_uuid(), '{reference}', actor_issuer, actor_subject, scope, \
             'same-admissible-request', request_hash, state, status_code, receipt, expires_at \
             FROM scheduling_attempts WHERE idempotency_key = 'same-admissible-seed'",
        ))
        .await
        .expect("hold the winning success from another writer");

    let before = fx.capture.entries().len();
    let contender = tokio::spawn(send(
        fx.http.clone(),
        "POST".to_owned(),
        "/v1/appointments".to_owned(),
        fx.agent.clone(),
        Some("same-admissible-request".to_owned()),
        Some(body),
    ));
    sessions_waiting_behind(&fx.admin, 1).await;
    assert!(
        !contender.is_finished(),
        "the contender waits on the completed-attempt conflict"
    );

    fx.admin
        .batch_execute("COMMIT")
        .await
        .expect("release the winning success");
    let replayed = contender.await.expect("the contender answers");
    assert_eq!(replayed.0, StatusCode::CREATED, "{replayed:?}");
    assert_eq!(
        replayed.1["appointmentId"], winner["appointmentId"],
        "the contender receives the winning receipt"
    );
    let response = one_request_and_one_response(&fx.capture.entries().split_off(before));
    assert_eq!(response["outcome"], "allowed");
    assert_eq!(response["reason"], "authorization.allowed");

    let claims = fx
        .admin
        .query_one(
            "SELECT count(*) FROM scheduling_claims WHERE offering=$1 AND kind='booking'",
            &[&WINDOW_OFFERING],
        )
        .await
        .expect("count committed window claims");
    assert_eq!(
        claims.get::<_, i64>(0),
        1,
        "the losing transaction rolls back its tentative claim"
    );
}

/// The revision a commitment is admitted under is the one the deployment
/// stores, not the one this process read when it started. Operator tooling
/// and a rolling deploy both move the stored revision under a running
/// process, and a caller holding the older number is told the policy moved
/// rather than having a claim written under a revision that no longer
/// stands.
#[tokio::test]
async fn a_policy_applied_under_a_running_process_refuses_the_older_revision() {
    let fx = fixture().await;
    let slot = first_slot(&fx, OFFERING, 90, 200).await;
    let (status, hold) = fx
        .post(
            "/v1/holds",
            &fx.agent,
            "moved-hold",
            admission(&fx, OFFERING, slot),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    let hold_id = hold["holdId"].as_str().unwrap().to_owned();

    // Operator tooling publishes a different policy against the same
    // deployment, exactly as `bookingctl` does beside a running runtime.
    let mut replacement = read_policy(POLICY).expect("the replacement policy");
    replacement.project.version = "2".to_owned();
    let replacement_digest = replacement.policy_digest();
    let moved = fx
        .owner
        .apply_policy(
            PROJECT_ID,
            &replacement_digest,
            &["north-counter".to_owned(), "two-counter".to_owned()],
            &replacement,
        )
        .await
        .expect("publish a second policy revision");
    assert_eq!(moved, i64::try_from(fx.revision).unwrap() + 1);

    // This process never loaded the revision that now stands, so it cannot
    // tell whether the hold's offering changed. Confirming the hold books
    // nothing under a stale policy and leaves the decision to a process that
    // serves the current one.
    let (status, problem) = fx
        .post(
            "/v1/appointments",
            &fx.agent,
            "moved-confirm",
            json!({"hold": hold_id, "admission": null}),
        )
        .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{problem}");
    assert_eq!(problem["code"], "service.unavailable");

    // So is a direct create carrying the revision availability advertised
    // before the policy moved.
    let other = first_slot(&fx, OFFERING, 300, 440).await;
    let (status, problem) = fx
        .post(
            "/v1/appointments",
            &fx.agent,
            "moved-create",
            json!({"hold": null, "admission": admission(&fx, OFFERING, other)}),
        )
        .await;
    assert_eq!(status, StatusCode::PRECONDITION_FAILED);
    assert_eq!(problem["code"], "policy.changed");
}

/// A reminder intent is minted when the appointment commits, and a delivery
/// that failed waits out its back-off. Re-claiming a failing intent on every
/// tick would hammer the destination and burn the attempts ceiling in
/// seconds, so the claim reads the back-off the failed attempt wrote: thirty
/// seconds after the first, doubling after each one that follows.
#[tokio::test]
async fn a_failing_reminder_intent_waits_out_its_back_off() {
    let fx = fixture().await;
    let (appointment_id, _) = booked(&fx, 90, 200, "reminder-1").await;

    // The commitment's own confirmation is due at once; the authored reminder
    // offset is an hour before a start at least ninety minutes out, so the
    // reminder is not due with it.
    bring_intents_due(&fx, pinned_now()).await;
    let confirmation = claim_due_intent_for_test(&fx.store)
        .await
        .expect("the delivery claim runs")
        .expect("the confirmation is due");
    assert_eq!(confirmation.purpose(), "confirmation");
    finish_intent_for_test(&fx.store, &confirmation, true)
        .await
        .expect("the confirmation is delivered");
    assert!(
        claim_due_intent_for_test(&fx.store)
            .await
            .expect("the delivery claim runs")
            .is_none(),
        "a reminder ahead of its offset is not due yet"
    );

    bring_intents_due(&fx, pinned_now() + TimeDelta::days(1)).await;
    let reminder = claim_due_intent_for_test(&fx.store)
        .await
        .expect("the delivery claim runs")
        .expect("the commitment minted one reminder intent");
    assert_eq!(reminder.purpose(), "reminder");
    assert_eq!(reminder.claim_id().to_string(), appointment_id);
    assert_eq!(reminder.attempt(), 1);
    assert_eq!(reminder.payload()["appointmentId"], appointment_id);

    // The send failed, so the intent goes back to pending behind a back-off.
    finish_intent_for_test(&fx.store, &reminder, false)
        .await
        .expect("the failed delivery is scheduled to retry");
    assert_eq!(
        outbox_row(&fx, reminder.outbox_id()).await,
        (
            "pending".to_owned(),
            1,
            Some("delivery_failed".to_owned()),
            Some(30_000)
        ),
        "the first failure waits thirty seconds"
    );
    assert!(
        claim_due_intent_for_test(&fx.store)
            .await
            .expect("the delivery claim runs")
            .is_none(),
        "an intent inside its back-off is not claimed again"
    );

    make_intent_due(&fx, reminder.outbox_id()).await;
    let second = claim_due_intent_for_test(&fx.store)
        .await
        .expect("the delivery claim runs")
        .expect("the back-off passed, so the intent is due");
    assert_eq!(second.outbox_id(), reminder.outbox_id());
    assert_eq!(second.attempt(), 2, "the second attempt is counted once");
    finish_intent_for_test(&fx.store, &second, false)
        .await
        .expect("the second failure is scheduled to retry");
    assert_eq!(
        outbox_row(&fx, reminder.outbox_id()).await,
        (
            "pending".to_owned(),
            2,
            Some("delivery_failed".to_owned()),
            Some(60_000)
        ),
        "the second failure doubles the wait"
    );
}

#[tokio::test]
async fn immediate_outbox_intents_are_claimable_when_the_application_clock_is_ahead() {
    let fx = fixture().await;
    let database_now: DateTime<Utc> = fx
        .admin
        .query_one("SELECT transaction_timestamp()", &[])
        .await
        .expect("read database clock")
        .get(0);
    assert!(
        pinned_now() > database_now,
        "fixture application clock must run ahead of the database clock"
    );

    let (appointment_id, revision) = booked(&fx, 360, 480, "outbox-clock-skew-book").await;
    let confirmation = claim_due_intent_for_test(&fx.store)
        .await
        .expect("the delivery claim runs")
        .expect(
            "immediate confirmation uses the database clock despite an application clock ahead",
        );
    assert_eq!(confirmation.purpose(), "confirmation");
    assert_eq!(confirmation.claim_id().to_string(), appointment_id);
    finish_intent_for_test(&fx.store, &confirmation, true)
        .await
        .expect("confirmation delivered");

    let new_slot = first_slot(&fx, OFFERING, 540, 660).await;
    let (status, moved) = fx
        .post(
            &format!("/v1/appointments/{appointment_id}/reschedule"),
            &fx.agent,
            "outbox-clock-skew-move",
            json!({
                "observedRevision": revision,
                "admission": admission(&fx, OFFERING, new_slot),
            }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{moved}");
    let moved_revision = moved["revision"].as_u64().unwrap();
    let change = claim_due_intent_for_test(&fx.store)
        .await
        .expect("the delivery claim runs")
        .expect(
            "immediate change notice uses the database clock despite an application clock ahead",
        );
    assert_eq!(change.purpose(), "change");
    assert_eq!(change.claim_id().to_string(), appointment_id);
    finish_intent_for_test(&fx.store, &change, true)
        .await
        .expect("change notice delivered");

    let (status, cancelled) = fx
        .post(
            &format!("/v1/appointments/{appointment_id}/cancel"),
            &fx.agent,
            "outbox-clock-skew-cancel",
            json!({
                "observedRevision": moved_revision,
                "reason": "clock-skew regression",
            }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{cancelled}");
    let cancellation = claim_due_intent_for_test(&fx.store)
        .await
        .expect("the delivery claim runs")
        .expect("immediate cancellation notice uses the database clock despite an application clock ahead");
    assert_eq!(cancellation.purpose(), "cancellation");
    assert_eq!(cancellation.claim_id().to_string(), appointment_id);
    finish_intent_for_test(&fx.store, &cancellation, true)
        .await
        .expect("cancellation notice delivered");
}

/// Make every intent not yet attempted that falls due by `instant`, on the
/// store's pinned clock, due now on the database clock the dispatch claim
/// reads. Intents due later keep their own instant.
async fn bring_intents_due(fx: &Fixture, instant: DateTime<Utc>) {
    fx.admin
        .execute(
            "UPDATE scheduling_outbox SET next_attempt_at = transaction_timestamp() \
             WHERE state = 'pending' AND attempt = 0 AND next_attempt_at <= $1",
            &[&instant],
        )
        .await
        .expect("bring the due intents forward");
}

/// Make one pending intent due now, ending any back-off it waits out.
async fn make_intent_due(fx: &Fixture, outbox_id: Uuid) {
    let changed = fx
        .admin
        .execute(
            "UPDATE scheduling_outbox SET next_attempt_at = transaction_timestamp() \
             WHERE outbox_id = $1 AND state = 'pending'",
            &[&outbox_id],
        )
        .await
        .expect("make the intent due");
    assert_eq!(changed, 1, "the intent is pending");
}

/// Let one leased intent's lease lapse, as a dispatcher that stopped after
/// its claim leaves it.
async fn lapse_intent_lease(fx: &Fixture, outbox_id: Uuid) {
    let changed = fx
        .admin
        .execute(
            "UPDATE scheduling_outbox \
                SET attempt_started_at = transaction_timestamp() - interval '10 minutes', \
                    lease_expires_at = transaction_timestamp() - interval '1 minute' \
              WHERE outbox_id = $1 AND state = 'leased'",
            &[&outbox_id],
        )
        .await
        .expect("lapse the lease");
    assert_eq!(changed, 1, "the intent is leased");
}

/// The intent for one appointment and purpose. Each purpose but the
/// reminder is minted once per commitment, and the test names the one it
/// means.
async fn intent_of(fx: &Fixture, claim_id: &str, purpose: &str) -> Uuid {
    let claim = Uuid::parse_str(claim_id).expect("a claim identifier");
    fx.admin
        .query_one(
            "SELECT outbox_id FROM scheduling_outbox WHERE claim_id=$1 AND purpose=$2",
            &[&claim, &purpose],
        )
        .await
        .expect("the commitment minted this intent")
        .get(0)
}

/// How one intent stands: its dispatch state, the attempts it consumed, why
/// it was last set aside or failed, and the back-off its last failure wrote,
/// in milliseconds.
async fn outbox_row(fx: &Fixture, outbox_id: Uuid) -> (String, i32, Option<String>, Option<i64>) {
    let row = fx
        .admin
        .query_one(
            "SELECT state, attempt::integer, last_failure_class, \
                    (extract(epoch FROM next_attempt_at - updated_at) * 1000)::bigint \
               FROM scheduling_outbox WHERE outbox_id=$1",
            &[&outbox_id],
        )
        .await
        .expect("read one intent back");
    (row.get(0), row.get(1), row.get(2), row.get(3))
}

const REMINDER_TEST_KEY: &str = "reminder-delivery-signing-key-0123456789abcdef";

/// A frozen transport to a destination this test controls.
fn transport_to(destination: &MockServer) -> Arc<ReminderTransport> {
    transport_to_origin(&destination.uri())
}

fn transport_to_origin(origin: &str) -> Arc<ReminderTransport> {
    let secret_name = format!("BOOKING_REMINDER_{}", Uuid::new_v4().simple()).to_ascii_uppercase();
    std::env::set_var(&secret_name, REMINDER_TEST_KEY);
    let secrets = SecretResolver::new([SecretProvider::Environment], "/no-file-secrets")
        .expect("the reminder test secret resolver");
    let config: ReminderDestinationConfig = serde_json::from_value(json!({
        "url": format!("{origin}/events"),
        "hmacSha256KeyRef": format!("secret:env/{secret_name}")
    }))
    .expect("the reminder destination configuration");
    Arc::new(
        reminder_transport(
            &config,
            &secrets,
            registry_platform_httputil::PeerPolicy::RefuseDevelopmentPeer,
        )
        .expect("the reminder transport activates"),
    )
}

/// The environment records the fixture seeds, minus the named resources: the
/// document `bookingctl records apply` would send to retire a station.
fn records_without(retired: &[&str]) -> BookingFacts {
    let member = |resource_id: &str| PoolMember {
        resource_id: resource_id.to_owned(),
        capabilities: Vec::new(),
        available: true,
        capacity_units: 1,
        availability: None,
    };
    BookingFacts {
        locations: vec![LocationRecord {
            id: "north-counter".to_owned(),
            timezone: "UTC".to_owned(),
        }],
        pools: vec![
            ResourcePool {
                id: "north-counter".to_owned(),
                members: vec![member("station-1")],
            },
            ResourcePool {
                id: "two-counter".to_owned(),
                members: vec![member("station-2")],
            },
        ]
        .into_iter()
        .map(|pool| ResourcePool {
            members: pool
                .members
                .into_iter()
                .filter(|member| !retired.contains(&member.resource_id.as_str()))
                .collect(),
            ..pool
        })
        .collect(),
        windows: Vec::new(),
        exceptions: Vec::new(),
    }
}

#[tokio::test]
async fn a_records_swap_preserves_an_active_allocation_when_physical_inventory_is_lost() {
    let fx = fixture().await;
    let slot = first_slot(&fx, OFFERING, 90, 200).await;
    let (status, _) = fx
        .post(
            "/v1/appointments",
            &fx.agent,
            "records-1",
            json!({"hold": null, "admission": admission(&fx, OFFERING, slot)}),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "the direct create commits");

    fx.owner
        .replace_facts(PROJECT_ID, &records_without(&["station-1"]))
        .await
        .expect("physical inventory loss remains representable");
    let (standing, _) = fx.store.facts().await.expect("the records survive");
    assert_eq!(
        standing
            .pool("north-counter")
            .map(|pool| pool.members.len()),
        Some(0),
        "the lost member is absent from current facts"
    );
    let retained: i64 = fx
        .admin
        .query_one(
            "SELECT count(*) FROM scheduling_claim_allocations \
         WHERE resource_id='station-1'",
            &[],
        )
        .await
        .expect("read the retained allocation")
        .get(0);
    assert_eq!(retained, 1, "physical loss does not erase commitment truth");
    assert!(
        !slot_offered(&fx, OFFERING, 90, 200, slot).await,
        "lost stock cannot accept a new allocation"
    );

    // Reintroducing the same resource identity restores physical stock, but
    // the retained allocation still consumes it over its occupied interval.
    fx.owner
        .replace_facts(PROJECT_ID, &records_without(&[]))
        .await
        .expect("reintroducing physical stock commits");
    assert!(
        !slot_offered(&fx, OFFERING, 90, 200, slot).await,
        "the reintroduced resource remains occupied by the retained allocation"
    );
}

#[tokio::test]
async fn a_records_swap_refuses_to_move_an_occupied_resource_between_pools() {
    let fx = fixture().await;
    let slot = first_slot(&fx, OFFERING, 90, 200).await;
    let (status, appointment) = fx
        .post(
            "/v1/appointments",
            &fx.agent,
            "records-move-create",
            json!({"hold": null, "admission": admission(&fx, OFFERING, slot)}),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{appointment}");

    let mut moved = records_without(&[]);
    let station = moved.pools[0].members.remove(0);
    moved.pools[1].members.push(station);
    let refusal = fx
        .owner
        .replace_facts(PROJECT_ID, &moved)
        .await
        .expect_err("an occupied resource cannot move to another pool");
    assert!(refusal.to_string().contains("station-1"), "{refusal}");

    let (standing, _) = fx.store.facts().await.expect("the records survive");
    assert!(standing.pool("north-counter").is_some_and(|pool| pool
        .members
        .iter()
        .any(|member| member.resource_id == "station-1")));
}

#[tokio::test]
async fn a_records_swap_whose_acknowledgment_was_lost_is_unacknowledged() {
    let fx = fixture().await;

    // A swap writes no row of its own, so one that took effect cannot be
    // told from a later swap: it is reported unacknowledged, never refused,
    // and the operator reruns it.
    fx.owner.lose_next_commit_acknowledgment();
    let error = fx
        .owner
        .replace_facts(PROJECT_ID, &records_without(&["station-2"]))
        .await
        .expect_err("a swap that moved the revision is of unknown outcome");
    assert!(
        matches!(error, StoreError::Unacknowledged),
        "the moved revision is reported as unacknowledged: {error}"
    );
    let (standing, _) = fx.store.facts().await.expect("the records are readable");
    assert_eq!(
        standing.pool("two-counter").map(|pool| pool.members.len()),
        Some(0),
        "the swap took effect"
    );

    // A swap whose outcome cannot be read back is reported as such, never
    // as a refusal, since it may have taken effect.
    fx.owner.lose_next_commit_acknowledgment();
    fx.owner.fail_next_read_back();
    let error = fx
        .owner
        .replace_facts(PROJECT_ID, &records_without(&[]))
        .await
        .expect_err("a swap of unknown outcome fails");
    assert!(
        matches!(error, StoreError::Unacknowledged),
        "the unknown outcome is reported as unacknowledged: {error}"
    );
    let (standing, _) = fx.store.facts().await.expect("the records are readable");
    assert_eq!(
        standing.pool("two-counter").map(|pool| pool.members.len()),
        Some(1),
        "the unacknowledged swap took effect"
    );
}

#[tokio::test]
async fn an_activation_whose_acknowledgment_was_lost_is_read_back() {
    let fx = fixture().await;
    let policy = read_policy(POLICY).expect("the booking test policy");
    let request = |digest: &'static str| {
        split_activation(&fx.logins, &policy, digest, "activation-read-back")
    };
    let first = "sha256:1111111111111111111111111111111111111111111111111111111111111111";
    let second = "sha256:2222222222222222222222222222222222222222222222222222222222222222";

    // An activation that took effect is answered as committed once read back.
    fx.owner.lose_next_commit_acknowledgment();
    fx.owner
        .activate(&request(first), |_| async { Ok(Vec::new()) })
        .await
        .expect("an activation read back as committed commits");
    let active = fx
        .store
        .active_activation()
        .await
        .expect("the ledger is readable");
    assert_eq!(active.map(|row| row.package_digest).as_deref(), Some(first));

    // An activation whose outcome cannot be read back is reported as such,
    // never as a failure, since it may have taken effect.
    fx.owner.lose_next_commit_acknowledgment();
    fx.owner.fail_next_read_back();
    let error = fx
        .owner
        .activate(&request(second), |_| async { Ok(Vec::new()) })
        .await
        .expect_err("an activation of unknown outcome fails");
    assert!(
        matches!(error, StoreError::Unacknowledged),
        "the unknown outcome is reported as unacknowledged: {error}"
    );
    let active = fx
        .store
        .active_activation()
        .await
        .expect("the ledger is readable");
    assert_eq!(
        active.map(|row| row.package_digest).as_deref(),
        Some(second),
        "the unacknowledged activation took effect"
    );
}

#[tokio::test]
async fn a_records_swap_checks_the_active_package_under_its_locks() {
    let fx = fixture().await;
    let policy = read_policy(POLICY).expect("the booking test policy");
    let first = "sha256:1111111111111111111111111111111111111111111111111111111111111111";
    let second = "sha256:2222222222222222222222222222222222222222222222222222222222222222";
    fx.owner
        .activate(
            &split_activation(&fx.logins, &policy, first, "records-ledger"),
            |_| async { Ok(Vec::new()) },
        )
        .await
        .expect("the first package activates");
    let expected = |database_id, package_digest| ActivePackage {
        posture: registry_platform_config::Posture::Production,
        database_id,
        package_digest,
    };

    let refusal = fx
        .owner
        .replace_active_facts(
            PROJECT_ID,
            &records_without(&[]),
            &expected("another-database", first),
        )
        .await
        .expect_err("a swap for another database is refused");
    assert!(
        matches!(refusal, StoreError::DatabaseIdMismatch),
        "{refusal}"
    );

    // Stand in for an apply of the second package that holds the meta row
    // while the swap for the first waits on it: the swap reads the ledger
    // only once it holds the lock, so it sees the second package active.
    let mut admin = fx.admin;
    let apply = admin.transaction().await.expect("the stand-in apply opens");
    apply
        .execute(
            "SELECT scheduling_id FROM scheduling_meta WHERE singleton FOR UPDATE",
            &[],
        )
        .await
        .expect("the stand-in holds the meta row");
    apply
        .execute(
            "INSERT INTO scheduling_activations(activation_id, apply_order, package_digest, \
             predecessor_package_digest, database_id, plan_kind, applied_at, role_mode, \
             runtime_role, posture) SELECT gen_random_uuid(), max(apply_order) + 1, $1, $2, \
             'records-ledger', 'successor', now(), 'single', current_user, 'production' \
             FROM scheduling_activations",
            &[&second, &first],
        )
        .await
        .expect("the stand-in records the second package");
    let owner = fx.owner.clone();
    let swap = tokio::spawn(async move {
        owner
            .replace_active_facts(
                PROJECT_ID,
                &records_without(&[]),
                &ActivePackage {
                    posture: registry_platform_config::Posture::Production,
                    database_id: "records-ledger",
                    package_digest: first,
                },
            )
            .await
    });
    sessions_waiting_behind(&apply, 1).await;
    assert!(!swap.is_finished(), "the swap waits for the apply");
    apply.commit().await.expect("the stand-in apply commits");
    let refusal = swap
        .await
        .expect("the swap task runs to completion")
        .expect_err("a swap for a package no longer active is refused");
    assert!(
        matches!(refusal, StoreError::PackageNotActive { .. }),
        "{refusal}"
    );

    fx.owner
        .replace_active_facts(
            PROJECT_ID,
            &records_without(&[]),
            &expected("records-ledger", second),
        )
        .await
        .expect("a swap for the active package commits");
}

#[tokio::test]
async fn a_records_swap_waits_for_the_capacity_transaction_holding_the_pool() {
    let fx = fixture().await;
    let mut admin = fx.admin;

    // Stand in for a commitment mid-evaluation: it holds the pool's supply
    // anchor from its snapshot until it commits.
    let holder = admin
        .transaction()
        .await
        .expect("the stand-in capacity transaction opens");
    holder
        .execute(
            "SELECT supply_id FROM scheduling_supply WHERE supply_id='north-counter' FOR UPDATE",
            &[],
        )
        .await
        .expect("the stand-in holds the pool anchor");

    let owner = fx.owner.clone();
    let swap =
        tokio::spawn(async move { owner.replace_facts(PROJECT_ID, &records_without(&[])).await });
    sessions_waiting_behind(&holder, 1).await;
    assert!(
        !swap.is_finished(),
        "the swap runs while a commitment holds the pool it would rewrite"
    );

    holder.commit().await.expect("the stand-in commits");
    swap.await
        .expect("the swap task runs to completion")
        .expect("the swap commits once the pool is free");
}

#[tokio::test]
async fn a_history_cursor_is_re_authorized_against_the_caller_of_the_page() {
    let fx = fixture().await;
    let (appointment_id, revision) = booked(&fx, 90, 200, "cursor-actor-1").await;
    let next = first_slot(&fx, OFFERING, 300, 440).await;
    let (status, _) = fx
        .post(
            &format!("/v1/appointments/{appointment_id}/reschedule"),
            &fx.agent,
            "cursor-actor-2",
            json!({
                "observedRevision": revision,
                "admission": admission(&fx, OFFERING, next),
            }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "the reschedule commits");

    let (status, page) = fx
        .get(
            &format!("/v1/appointments/{appointment_id}/history?limit=1"),
            &fx.agent,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let cursor = page["nextCursor"]
        .as_str()
        .expect("two history events page in two")
        .to_owned();

    // The cursor carries no actor, so the second page is safe only because
    // the listing re-runs its ownership check against whoever presents it.
    let stranger = agent_token_for("principal-stranger");
    let (status, problem) = fx
        .get(
            &format!("/v1/appointments/{appointment_id}/history?limit=1&cursor={cursor}"),
            &stranger,
        )
        .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "a stranger holding the token is still not the owner"
    );
    assert_eq!(problem["code"], "operation.not-authorized");

    // The owner continues the same listing normally.
    let (status, page) = fx
        .get(
            &format!("/v1/appointments/{appointment_id}/history?limit=1&cursor={cursor}"),
            &fx.agent,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(page["items"].as_array().map(Vec::len), Some(1));
}

/// Write a runtime configuration whose database is a port nothing listens
/// on, so `booking serve` fails at the connection and nowhere else.
fn unreachable_deployment(root: &std::path::Path) -> std::path::PathBuf {
    const CLOSED: &str = "postgres://booking:booking@127.0.0.1:1/booking_runtime";
    sealed_deployment(root, POLICY, [CLOSED, CLOSED], "booking-closed-port")
}

/// Write a sealed package authoring `policy_yaml` and a runtime configuration
/// that serves it from the database at `database_url` under `database_id`.
fn sealed_deployment(
    root: &std::path::Path,
    policy_yaml: &str,
    [runtime_url, migration_url]: [&str; 2],
    database_id: &str,
) -> std::path::PathBuf {
    let package = root.join("package");
    std::fs::create_dir_all(&package).expect("a package directory");
    std::fs::write(
        package.join(registry_booking_core::AUTHORED_POLICY_FILE),
        policy_yaml,
    )
    .expect("the authored policy");
    registry_platform_config::package::write_sum_file(
        &package,
        None,
        &registry_booking::config::package_limits(),
        registry_booking::config::PACKAGE_COMMAND,
    )
    .expect("the package is sealed");
    let secret_name = format!("BOOKING_CLOSED_{}", Uuid::new_v4().simple()).to_ascii_uppercase();
    let migration_secret_name = format!("{secret_name}_MIGRATION");
    std::env::set_var(&secret_name, runtime_url);
    std::env::set_var(&migration_secret_name, migration_url);
    let document = json!({
        "apiVersion": registry_booking_core::BOOKING_RUNTIME_API_VERSION,
        "kind": registry_booking_core::BOOKING_RUNTIME_KIND,
        "package": {"root": package},
        "listener": {"bind": "127.0.0.1:8199", "tlsTermination": "development-loopback"},
        "secretProviders": {"environment": {}},
        "identity": {"databaseId": database_id},
        "database": {
            "runtimeUrlRef": format!("secret:env/{secret_name}"),
            "migrationUrlRef": format!("secret:env/{migration_secret_name}"),
            "transport": "loopback-plaintext",
        },
        "authentication": {"oidc": {"issuers": {"main": {
            "issuer": ISSUER,
            "audience": AUDIENCE,
            "allowedClients": [CLIENT],
        }}}},
        "taskGrantStatus": "unchecked-final-fifteen-minutes",
        "audit": {"path": root.join("audit.ndjson"), "hashKeyRef": "secret:env/UNUSED", "retentionDays": 90},
        "destinations": {},
        "retention": {"receiptRetentionDays": 7},
    });
    let operator = root.join("runtime.yaml");
    std::fs::write(
        &operator,
        serde_norway::to_string(&document).expect("a serializable configuration"),
    )
    .expect("the runtime configuration");
    operator
}

#[tokio::test]
async fn a_database_that_refuses_at_startup_names_the_step_and_the_cause() {
    let root = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap())
        .expect("a temporary deployment root");
    let operator = unreachable_deployment(root.path());
    let failure = registry_booking::runtime::serve_from_path(
        &operator,
        registry_booking::config::DEFAULT_POSTURE,
    )
    .await
    .expect_err("an unreachable database fails startup");
    let message = failure.to_string();
    assert!(
        message.contains("schema readiness check"),
        "{message} does not name the startup step that failed"
    );
    assert!(
        message.to_ascii_lowercase().contains("connect"),
        "{message} does not name why the database was unusable"
    );
    assert!(
        !message.contains("booking:booking"),
        "the startup failure repeats the database credentials"
    );
}

/// Write a deployment under `root` that serves `fx`'s database on a loopback
/// port, activate its package, and return the runtime file with that port,
/// reserved for every start of the deployment.
async fn activated_deployment(
    fx: &Fixture,
    root: &std::path::Path,
    reminders_url: Option<String>,
) -> (std::path::PathBuf, ReservedPort) {
    activated_deployment_of(fx, root, POLICY, reminders_url, None).await
}

/// As [`activated_deployment`], of `policy`, with its `appointment-events`
/// hook destination at `hooks_url`.
#[allow(
    clippy::disallowed_methods,
    reason = "the helper edits the runtime document this suite just wrote; it reads no operator configuration"
)]
async fn activated_deployment_of(
    fx: &Fixture,
    root: &std::path::Path,
    policy: &str,
    reminders_url: Option<String>,
    hooks_url: Option<String>,
) -> (std::path::PathBuf, ReservedPort) {
    let runtime = sealed_deployment(
        root,
        policy,
        [&fx.logins.runtime_url, &fx.logins.migration_url],
        DATABASE_ID,
    );
    let mut config: Value =
        serde_norway::from_str(&std::fs::read_to_string(&runtime).unwrap()).unwrap();
    let port = ReservedPort::new();
    config["listener"]["bind"] = json!(port.address().to_string());
    let secrets = root.join("secrets");
    std::fs::create_dir(&secrets).unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&secrets, std::fs::Permissions::from_mode(0o700)).unwrap();
    for (name, bytes) in [
        ("reminder", REMINDER_TEST_KEY.as_bytes()),
        ("hook", &[9u8; 32][..]),
        ("audit", &[7u8; 32][..]),
        // A public-only issuer key lets the fixture start without discovery.
        (
            "issuer-jwks",
            br#"{"keys":[{"kty":"EC","crv":"P-256","alg":"ES256","kid":"fixture-issuer",
                "x":"3kpzAK6fK6xyfqbdp0HvfZCqfgz7MajMviKyM6bsNE4",
                "y":"GkSdSn8xqge52rp9Sv-4qPaw1Q9TJ2eMUyY22flavLU"}]}"#,
        ),
    ] {
        let path = secrets.join(name);
        std::fs::write(&path, bytes).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    config["secretProviders"]["file"] = json!({"root": secrets});
    config["audit"]["hashKeyRef"] = json!("secret:file/audit");
    config["authentication"]["oidc"]["issuers"]["main"]["jwksSource"] = json!({
        "type": "static",
        "documentRef": "secret:file/issuer-jwks"
    });
    if let Some(url) = reminders_url {
        config["destinations"]["reminders"] = json!({
            "url": url,
            "hmacSha256KeyRef": "secret:file/reminder"
        });
    }
    if let Some(url) = hooks_url {
        config["destinations"]["hooks"]["appointment-events"] = json!({
            "url": url,
            "hmacSha256KeyRef": "secret:file/hook"
        });
    }
    std::fs::write(&runtime, serde_json::to_vec_pretty(&config).unwrap()).unwrap();
    let declared = registry_booking::config::DEFAULT_POSTURE;
    let candidate = registry_booking::config::RuntimeConfig::load(&runtime, declared)
        .unwrap()
        .load_policy()
        .unwrap();
    fx.owner
        .activate(
            &ActivationRequest {
                posture: declared.posture,
                ..split_activation(
                    &fx.logins,
                    &candidate.policy,
                    &candidate.package_digest,
                    DATABASE_ID,
                )
            },
            |_| async { Ok(Vec::new()) },
        )
        .await
        .unwrap();
    (runtime, port)
}

/// A host that owns shutdown stops the service through the future it passed,
/// and the listener's address is free again once the call returns.
#[tokio::test]
async fn a_host_owned_shutdown_returns_cleanly_and_releases_the_listener() {
    let fx = fixture().await;
    let root = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
    let (runtime, port) = activated_deployment(&fx, root.path(), None).await;
    let bind = port.address();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let service = tokio::spawn(registry_booking::runtime::serve_from_path_until(
        runtime,
        registry_booking::config::DEFAULT_POSTURE,
        async {
            let _ = stopped.await;
        },
    ));
    let client = registry_platform_httputil::reqwest_client();
    let answered = tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            assert!(!service.is_finished(), "the service stopped before serving");
            if let Ok(response) = client
                .get(format!("http://{bind}{HEALTH_PATH}"))
                .send()
                .await
            {
                break response.status();
            }
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
    })
    .await
    .expect("the service answers on its listener");
    assert_eq!(answered.as_u16(), 200);

    stop.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(10), service)
        .await
        .expect("the service returns after its shutdown future resolves")
        .expect("the service task joins")
        .expect("a requested stop is not a failure");
    std::net::TcpListener::bind(bind).expect("the listener address is free again");
}

/// SIGTERM stops the `booking` program as a service manager stops it: it
/// accepts nothing more, finishes the request it is answering, and exits 0.
#[tokio::test]
async fn a_terminated_booking_finishes_the_request_in_flight_and_exits_cleanly() {
    let mut fx = fixture().await;
    let root = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
    let (runtime, port) = activated_deployment(&fx, root.path(), None).await;
    let bind = port.address();
    // A file, unlike a pipe, never holds the program up.
    let log = root.path().join("booking.log");
    let mut service = tokio::process::Command::new(env!("CARGO_BIN_EXE_booking"))
        .arg("--runtime-config")
        .arg(&runtime)
        .arg("serve")
        .env_remove("REGISTRY_STACK_POSTURE")
        .stdout(std::process::Stdio::null())
        .stderr(std::fs::File::create(&log).unwrap())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let written = || std::fs::read_to_string(&log).unwrap();
    let client = registry_platform_httputil::reqwest_client();
    let ready = format!("http://{bind}{READY_PATH}");
    tokio::time::timeout(Duration::from_secs(30), async {
        while !matches!(client.get(&ready).send().await, Ok(answer) if answer.status() == 200) {
            assert!(service.try_wait().unwrap().is_none(), "{}", written());
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("the program did not become ready: {}", written()));

    // Readiness reads the migration ledger, so this lock keeps its answer
    // waiting until the test releases it.
    let held = fx.admin.transaction().await.unwrap();
    held.batch_execute("LOCK TABLE scheduling_schema_migrations IN ACCESS EXCLUSIVE MODE")
        .await
        .unwrap();
    let answering = tokio::spawn(client.get(&ready).send());
    tokio::time::timeout(Duration::from_secs(10), async {
        while !held
            .query_one(
                "SELECT EXISTS (SELECT FROM pg_locks \
                 WHERE relation = 'scheduling_schema_migrations'::regclass AND NOT granted)",
                &[],
            )
            .await
            .unwrap()
            .get::<_, bool>(0)
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the request reaches the database");

    let terminated = std::process::Command::new("kill")
        .arg("-TERM")
        .arg(service.id().unwrap().to_string())
        .status()
        .unwrap();
    assert!(terminated.success());
    tokio::time::timeout(Duration::from_secs(10), async {
        while tokio::net::TcpStream::connect(bind).await.is_ok() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("a stopping program accepts no new connection");
    assert_eq!(
        service.try_wait().unwrap(),
        None,
        "the program waits for the request it is answering: {}",
        written()
    );

    held.rollback().await.unwrap();
    let answer = answering
        .await
        .unwrap()
        .expect("the request in flight is answered");
    assert_eq!(answer.status(), 200);
    let status = tokio::time::timeout(Duration::from_secs(20), service.wait())
        .await
        .expect("the program ends once the request is answered")
        .unwrap();
    assert_eq!(status.code(), Some(0), "{}", written());
}

/// A start serves the policy that [`StartupInputs::load`] verified, also when
/// the package on disk is replaced before it serves.
///
/// [`StartupInputs::load`]: registry_booking::runtime::StartupInputs::load
#[tokio::test]
async fn a_package_replaced_after_the_load_does_not_change_what_is_served() {
    let fx = fixture().await;
    let root = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
    let (runtime, port) = activated_deployment(&fx, root.path(), None).await;
    let bind = port.address();
    let key = registry_platform_testing::access_token_test_key(Algorithm::ES256);
    std::fs::write(
        root.path().join("secrets/issuer-jwks"),
        registry_platform_testing::jwks_from_private_jwk(&key).to_string(),
    )
    .unwrap();
    let now = Utc::now().timestamp();
    let reader = registry_platform_testing::sign_compact_jwt_with_key(
        &key,
        "at+jwt",
        "canary-resource-key",
        json!({
            "iss": ISSUER,
            "aud": AUDIENCE,
            "iat": now,
            "exp": now + 300,
            "sub": "principal-read",
            "azp": CLIENT,
            "scope": "booking:read",
            "registry_actor_kind": "service",
        }),
    );
    let declared = registry_booking::config::DEFAULT_POSTURE;
    let load = || registry_booking::runtime::StartupInputs::load(&runtime, declared).unwrap();
    let inputs = load();
    let verified = inputs.package_digest().to_owned();

    let package = root.path().join("package");
    std::fs::rename(&package, root.path().join("verified-package")).unwrap();
    std::fs::create_dir(&package).unwrap();
    let replacement = POLICY.replace("Registry record update", "Replaced after the load");
    assert_ne!(replacement, POLICY);
    std::fs::write(
        package.join(registry_booking_core::AUTHORED_POLICY_FILE),
        replacement,
    )
    .unwrap();
    registry_platform_config::package::write_sum_file(
        &package,
        None,
        &registry_booking::config::package_limits(),
        registry_booking::config::PACKAGE_COMMAND,
    )
    .unwrap();
    assert_ne!(load().package_digest(), verified);

    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let service = tokio::spawn(inputs.serve_until(async {
        let _ = stopped.await;
    }));
    let client = registry_platform_httputil::reqwest_client();
    let answer = tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            assert!(!service.is_finished(), "the service stopped before serving");
            if let Ok(answer) = client
                .get(format!("http://{bind}{SERVICES_PATH}"))
                .bearer_auth(&reader)
                .send()
                .await
            {
                break answer;
            }
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
    })
    .await
    .expect("the service answers on its listener");
    let status = answer.status();
    let services = answer.text().await.unwrap();
    assert_eq!(status, 200, "{services}");
    assert!(services.contains("Registry record update"), "{services}");
    assert!(!services.contains("Replaced after the load"), "{services}");
    stop.send(()).unwrap();
    service.await.unwrap().expect("a requested stop is clean");
}

/// Every worker has stopped when a clean stop returns, so the audit file's
/// single-writer lock is free for a start that follows in the same process.
#[tokio::test]
async fn a_start_right_after_a_clean_stop_takes_the_audit_lock() {
    let fx = fixture().await;
    let root = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
    let (runtime, _port) = activated_deployment(&fx, root.path(), None).await;
    for start in ["first", "second"] {
        registry_booking::runtime::serve_from_path_until(
            &runtime,
            registry_booking::config::DEFAULT_POSTURE,
            std::future::ready(()),
        )
        .await
        .unwrap_or_else(|error| panic!("the {start} start stops cleanly: {error}"));
    }
}

/// A start refused because its port is taken leaves no worker behind to hold
/// the audit lock.
#[tokio::test]
async fn a_start_after_a_refused_bind_takes_the_audit_lock() {
    let fx = fixture().await;
    let root = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
    let (runtime, port) = activated_deployment(&fx, root.path(), None).await;
    let bind = port.address();
    let start = || {
        registry_booking::runtime::serve_from_path_until(
            &runtime,
            registry_booking::config::DEFAULT_POSTURE,
            std::future::ready(()),
        )
    };
    let occupied = std::net::TcpListener::bind(bind).unwrap();
    let refused = start().await.expect_err("an occupied port refuses startup");
    assert!(
        matches!(&refused, registry_booking::runtime::RuntimeError::Listen(error)
            if error.kind() == std::io::ErrorKind::AddrInUse),
        "{refused}"
    );
    drop(occupied);
    start().await.expect("the start on the freed port serves");
}

/// A host that drops the service instead of stopping it stops the workers too.
/// Dropping cannot wait for them, so the lock is free shortly afterwards.
#[tokio::test]
async fn a_dropped_service_releases_the_audit_lock() {
    let fx = fixture().await;
    let root = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
    let (runtime, port) = activated_deployment(&fx, root.path(), None).await;
    let bind = port.address();
    let service = tokio::spawn(registry_booking::runtime::serve_from_path_until(
        runtime.clone(),
        registry_booking::config::DEFAULT_POSTURE,
        std::future::pending(),
    ));
    tokio::time::timeout(Duration::from_secs(30), async {
        while tokio::net::TcpStream::connect(bind).await.is_err() {
            assert!(!service.is_finished(), "the service stopped before serving");
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
    })
    .await
    .expect("the service listens");
    service.abort();
    assert!(service
        .await
        .expect_err("the service was dropped")
        .is_cancelled());
    tokio::time::timeout(Duration::from_secs(30), async {
        while let Err(error) = registry_booking::runtime::serve_from_path_until(
            &runtime,
            registry_booking::config::DEFAULT_POSTURE,
            std::future::ready(()),
        )
        .await
        {
            assert!(
                matches!(
                    error,
                    registry_booking::runtime::RuntimeError::AuditDestination(_)
                ),
                "{error}"
            );
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
    })
    .await
    .expect("the dropped service's workers release the audit lock");
}

/// One start of a deployment, held or ordinary.
struct Served {
    log: registry_platform_testing::CapturedDiagnosticLogs,
    stop: tokio::sync::oneshot::Sender<()>,
    task: tokio::task::JoinHandle<Result<(), registry_booking::runtime::RuntimeError>>,
}

impl Served {
    async fn start(runtime: &std::path::Path, bind: std::net::SocketAddr, held: bool) -> Self {
        use tracing::instrument::WithSubscriber as _;

        let mut inputs = registry_booking::runtime::StartupInputs::load(
            runtime,
            registry_booking::config::DEFAULT_POSTURE,
        )
        .unwrap();
        if held {
            inputs = inputs.without_sending();
        }
        let log = registry_platform_testing::CapturedDiagnosticLogs::default();
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let task = tokio::spawn(
            inputs
                .serve_until(async {
                    let _ = stopped.await;
                })
                .with_subscriber(log.subscriber()),
        );
        tokio::time::timeout(Duration::from_secs(30), async {
            while tokio::net::TcpStream::connect(bind).await.is_err() {
                assert!(!task.is_finished(), "the service stopped before serving");
                tokio::time::sleep(Duration::from_millis(30)).await;
            }
        })
        .await
        .expect("the service listens");
        Self { log, stop, task }
    }

    /// The background work the start named, in the order it named it.
    fn workers(&self) -> String {
        self.log
            .text()
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).unwrap())
            .find_map(|line| Some(line["fields"]["workers"].as_str()?.to_owned()))
            .expect("the start names its background work")
    }

    /// The work the start warned it holds back, if it holds any.
    fn waiting(&self) -> Option<String> {
        self.log
            .text()
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).unwrap())
            .filter(|line| line["level"] == "WARN")
            .find_map(|line| Some(line["fields"]["waiting"].as_str()?.to_owned()))
    }

    async fn stop(self) {
        self.stop.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(10), self.task)
            .await
            .expect("the service stops")
            .expect("the service task joins")
            .expect("a requested stop is clean");
    }
}

/// Every reminder and hook delivery, as stored.
async fn stored_deliveries(fx: &Fixture) -> String {
    fx.admin
        .query_one(
            "SELECT concat((SELECT jsonb_agg(to_jsonb(intent) ORDER BY outbox_id) \
                              FROM scheduling_outbox AS intent), \
                           (SELECT jsonb_agg(to_jsonb(state) ORDER BY event_id) \
                              FROM registry_webhook_delivery_state AS state))",
            &[],
        )
        .await
        .expect("read the deliveries")
        .get(0)
}

/// Let the hold expiry worker, which shares its interval with the reminder
/// worker, retire one due hold after another, so three passes have run.
async fn three_worker_passes(fx: &Fixture) {
    for _ in 0..3 {
        let hold = unallocated_hold(fx, "active", pinned_now() - TimeDelta::days(2)).await;
        tokio::time::timeout(Duration::from_secs(10), async {
            while fx.store.claim(hold).await.unwrap().unwrap().state != ClaimState::Expired {
                tokio::time::sleep(Duration::from_millis(30)).await;
            }
        })
        .await
        .expect("a due hold expires");
    }
}

/// A start without sending leaves due reminders and hooks as they are while
/// the API books and due holds still expire. The next ordinary start sends
/// each once.
#[tokio::test]
async fn a_start_without_sending_keeps_reminders_and_hooks_until_an_ordinary_start() {
    let fx = fixture().await;
    // One reminder is due before the start.
    let slot = first_slot(&fx, OFFERING, 90, 200).await;
    let (appointment, _) = booked(&fx, 90, 200, "booked-before-the-start").await;
    let reminder = intent_of(&fx, &appointment, "confirmation").await;
    make_intent_due(&fx, reminder).await;

    let receiver = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(204))
        .mount(&receiver)
        .await;
    let root = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
    let (runtime, port) = activated_deployment_of(
        &fx,
        root.path(),
        &observer_policy(),
        Some(format!("{}/reminders", receiver.uri())),
        Some(format!("{}/hooks", receiver.uri())),
    )
    .await;
    let bind = port.address();
    let metrics_port = ReservedPort::new();
    let metrics = metrics_port.address();
    let mut config: Value = serde_json::from_slice(&std::fs::read(&runtime).unwrap()).unwrap();
    config["metricsListener"] = json!({"bind": metrics.to_string()});
    std::fs::write(&runtime, serde_json::to_vec_pretty(&config).unwrap()).unwrap();
    let scrape = || async {
        let answer = registry_platform_httputil::reqwest_client()
            .get(format!("http://{metrics}/metrics"))
            .send()
            .await
            .unwrap();
        answer.text().await.unwrap()
    };
    let key = registry_platform_testing::access_token_test_key(Algorithm::ES256);
    std::fs::write(
        root.path().join("secrets/issuer-jwks"),
        registry_platform_testing::jwks_from_private_jwk(&key).to_string(),
    )
    .unwrap();
    let now = Utc::now().timestamp();
    let mut claims = json!({
        "iss": ISSUER,
        "aud": AUDIENCE,
        "iat": now,
        "exp": now + 300,
        "sub": "principal-agent",
        "azp": CLIENT,
        "scope": "booking:read",
    });
    let mut grant = grant_claims();
    grant["registry_grant_exp"] = json!(now + 600);
    claims
        .as_object_mut()
        .unwrap()
        .extend(grant.as_object().unwrap().clone());
    let agent = registry_platform_testing::sign_compact_jwt_with_key(
        &key,
        "at+jwt",
        "canary-resource-key",
        claims,
    );

    let held = Served::start(&runtime, bind, true).await;
    // One appointment more, booked through the held service, with its hook.
    let (_, policy_revision, _) = fx.store.booking_meta().await.unwrap();
    let mut request = admission(&fx, OFFERING, slot + TimeDelta::minutes(60));
    request["policyRevision"] = json!(policy_revision);
    let client = registry_platform_httputil::reqwest_client();
    let answer = client
        .post(format!("http://{bind}/v1/appointments"))
        .bearer_auth(&agent)
        .header("idempotency-key", "booked-while-held")
        .json(&json!({"hold": null, "admission": request}))
        .send()
        .await
        .unwrap();
    let status = answer.status().as_u16();
    let created: Value = answer.json().await.unwrap();
    assert_eq!(status, 201, "{created}");
    let created = created["appointmentId"].as_str().unwrap().to_owned();
    let confirmation = intent_of(&fx, &created, "confirmation").await;
    make_intent_due(&fx, confirmation).await;
    let read = client
        .get(format!("http://{bind}/v1/appointments/{created}"))
        .bearer_auth(&agent)
        .send()
        .await
        .unwrap();
    assert_eq!(read.status().as_u16(), 200);
    let before = stored_deliveries(&fx).await;

    three_worker_passes(&fx).await;
    let requests = || async { receiver.received_requests().await.unwrap() };
    assert_eq!(requests().await.len(), 0, "nothing is sent while held");
    assert_eq!(stored_deliveries(&fx).await, before, "both queues stay");
    assert_eq!(held.workers(), "hold expiry");
    assert_eq!(
        held.waiting().as_deref(),
        Some("reminder dispatch, hook delivery, retention")
    );
    assert!(scrape().await.contains("\nbooking_sending_held 1\n"));
    held.stop().await;

    let ordinary = Served::start(&runtime, bind, false).await;
    tokio::time::timeout(Duration::from_secs(20), async {
        while requests().await.len() < 3 {
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
    })
    .await
    .expect("the ordinary start sends the waiting deliveries");
    three_worker_passes(&fx).await;
    let mut sent: Vec<_> = requests()
        .await
        .iter()
        .map(|request| {
            let id = request.headers["webhook-id"].to_str().unwrap().to_owned();
            (request.url.path().to_owned(), id)
        })
        .collect();
    sent.sort();
    let paths: Vec<_> = sent.iter().map(|(path, _)| path.as_str()).collect();
    assert_eq!(paths, ["/hooks", "/reminders", "/reminders"]);
    assert_ne!(sent[1].1, sent[2].1, "each reminder leaves once");
    for intent in [reminder, confirmation] {
        assert_eq!(outbox_row(&fx, intent).await.0, "delivered");
    }
    assert_eq!(
        ordinary.workers(),
        "hold expiry, reminder dispatch, hook delivery, retention"
    );
    assert_eq!(ordinary.waiting(), None);
    assert!(scrape().await.contains("\nbooking_sending_held 0\n"));
    ordinary.stop().await;
}

/// A start without sending keeps the owner of an appointment past its
/// retention period, for longer than the first retention pass of an ordinary
/// start takes. The pass that start runs would erase the owner.
#[tokio::test]
async fn a_start_without_sending_erases_no_expired_data() {
    let fx = fixture().await;
    let (appointment, _) = booked(&fx, 90, 200, "ended-long-ago").await;
    let claim: Uuid = appointment.parse().unwrap();
    let ended = pinned_now() - TimeDelta::days(10);
    begin_current_test_writer(&fx.admin).await;
    fx.admin
        .execute(
            "UPDATE scheduling_claims SET displayed_start = $1, displayed_end = $2 \
              WHERE claim_id = $3",
            &[&(ended - TimeDelta::minutes(30)), &ended, &claim],
        )
        .await
        .unwrap();
    commit_current_test_writer(&fx.admin).await;
    let root = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
    let (runtime, port) = activated_deployment(&fx, root.path(), None).await;
    let bind = port.address();

    let held = Served::start(&runtime, bind, true).await;
    // An ordinary start runs its first retention pass after 58 seconds.
    tokio::time::sleep(Duration::from_secs(62)).await;
    let owner: Option<String> = fx
        .admin
        .query_one(
            "SELECT owner_subject FROM scheduling_claims WHERE claim_id = $1",
            &[&claim],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(owner.as_deref(), Some("principal-agent"));
    held.stop().await;

    let erased = fx.store.erase_expired_claim_owners(pinned_now(), 7).await;
    assert_eq!(erased.unwrap(), 1, "the owner was due for erasure");
}

#[tokio::test]
async fn configured_reminder_worker_retries_a_development_response() {
    let fx = fixture().await;
    let receiver = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/events"))
        .respond_with(ResponseTemplate::new(400).append_header("registry-posture", "development"))
        .with_priority(1)
        .up_to_n_times(1)
        .expect(1)
        .mount(&receiver)
        .await;
    Mock::given(method("POST"))
        .and(path("/events"))
        .respond_with(ResponseTemplate::new(204))
        .with_priority(2)
        .expect(1)
        .mount(&receiver)
        .await;

    let root = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
    let (runtime, _port) =
        activated_deployment(&fx, root.path(), Some(format!("{}/events", receiver.uri()))).await;
    let declared = registry_booking::config::DEFAULT_POSTURE;
    let (appointment, _) = booked(&fx, 90, 200, "configured-reminder-posture").await;
    let outbox_id = intent_of(&fx, &appointment, "confirmation").await;
    make_intent_due(&fx, outbox_id).await;
    let mut service = tokio::spawn(async move {
        registry_booking::runtime::serve_from_path(&runtime, declared).await
    });

    let await_state = |expected: &'static str| {
        let fx = &fx;
        async move {
            tokio::time::timeout(Duration::from_secs(15), async {
                loop {
                    let row = outbox_row(fx, outbox_id).await;
                    if row.0 == expected && row.1 > 0 {
                        break row;
                    }
                    tokio::time::sleep(Duration::from_millis(30)).await;
                }
            })
            .await
            .unwrap_or_else(|_| panic!("reminder delivery did not reach {expected}"))
        }
    };
    let exercise = async {
        assert_eq!(
            await_state("pending").await,
            (
                "pending".to_owned(),
                1,
                Some("delivery_failed".to_owned()),
                Some(30_000)
            )
        );
        make_intent_due(&fx, outbox_id).await;
        assert_eq!(await_state("delivered").await.1, 2);
    };
    tokio::select! {
        biased;
        result = &mut service => match result {
            Ok(Err(error)) => panic!("Booking service failed: {error}"),
            Ok(Ok(())) => panic!("Booking service stopped before delivery settled"),
            Err(error) => panic!("Booking service task failed: {error}"),
        },
        () = exercise => {}
    }
    service.abort();
    assert!(service
        .await
        .expect_err("service task was aborted")
        .is_cancelled());
    let received = receiver.received_requests().await.unwrap();
    assert_eq!(received.len(), 2);
    assert_eq!(received[0].body, received[1].body);
    for attempt in received {
        let content = signed_webhook_content(&attempt.headers, &attempt.body);
        assert_eq!(content.id, outbox_id.to_string());
        verify(
            &webhook_keys(REMINDER_TEST_KEY.as_bytes()),
            content,
            std::time::SystemTime::now(),
            DELIVERY_TOLERANCE,
        )
        .unwrap();
    }
}

/// Since package activation, runtime startup never publishes a policy: only
/// `bookingctl apply` does, under the migration lock. A runtime that
/// starts with a package the activation ledger does not name, or with the
/// named package while the stored policy is another one, refuses before it
/// serves and leaves the published policy exactly as it found it: the
/// `scheduling_meta` row with its revision and digest, the retained policy
/// revisions, and the ledger. Two divergent deployments therefore cannot
/// race each other's publication at startup.
#[tokio::test]
async fn a_divergent_startup_leaves_the_published_policy_untouched() {
    let fx = fixture().await;
    let root = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap())
        .expect("a temporary deployment root");
    let divergent = POLICY.replacen(
        "label: 30-minute counter update",
        "label: 30-minute counter update, divergent",
        1,
    );
    let operator = sealed_deployment(
        root.path(),
        &divergent,
        [&fx.logins.runtime_url, &fx.logins.migration_url],
        "divergent-startup",
    );
    let candidate = registry_booking::config::RuntimeConfig::load(
        &operator,
        registry_booking::config::DEFAULT_POSTURE,
    )
    .expect("the divergent runtime configuration")
    .load_policy()
    .expect("the divergent package verifies")
    .package_digest;
    let published = read_policy(POLICY).expect("the published policy");
    assert_ne!(
        read_policy(&divergent)
            .expect("the divergent policy")
            .policy_digest(),
        published.policy_digest(),
        "the startup carries another policy than the published one"
    );
    let activate = |package_digest: String| {
        let owner = fx.owner.clone();
        let published = published.clone();
        let logins = fx.logins.clone();
        async move {
            owner
                .activate(
                    &split_activation(&logins, &published, &package_digest, "divergent-startup"),
                    |_| async { Ok(Vec::new()) },
                )
                .await
                .expect("the published policy activates")
        }
    };
    let state = "SELECT jsonb_build_array( \
        (SELECT to_jsonb(m) FROM scheduling_meta m), \
        (SELECT jsonb_agg(to_jsonb(p) ORDER BY policy_revision) \
         FROM scheduling_policy_revisions p), \
        (SELECT count(*) FROM scheduling_activations))";

    // The ledger names another package than the one on disk.
    activate("sha256:1111111111111111111111111111111111111111111111111111111111111111".to_owned())
        .await;
    let before: Value = fx
        .admin
        .query_one(state, &[])
        .await
        .expect("the published state")
        .get(0);
    let error = registry_booking::runtime::serve_from_path(
        &operator,
        registry_booking::config::DEFAULT_POSTURE,
    )
    .await
    .expect_err("startup refuses a package the ledger does not name")
    .to_string();
    assert!(error.contains("is not the active package"), "{error}");
    let after: Value = fx
        .admin
        .query_one(state, &[])
        .await
        .expect("the published state")
        .get(0);
    assert_eq!(after, before, "a refused startup wrote nothing");

    // The ledger names the package on disk, but the policy stored is the one
    // another apply published: startup reads it as a database it does not
    // expect, and publishes nothing over it.
    activate(candidate).await;
    let before: Value = fx
        .admin
        .query_one(state, &[])
        .await
        .expect("the published state")
        .get(0);
    assert_eq!(
        before[0]["policy_digest"],
        json!(published.policy_digest()),
        "the stored policy is still the published one"
    );
    let error = registry_booking::runtime::serve_from_path(
        &operator,
        registry_booking::config::DEFAULT_POSTURE,
    )
    .await
    .expect_err("startup refuses a stored policy its package does not carry")
    .to_string();
    assert!(
        error.contains("not in the state this runtime expects"),
        "{error}"
    );
    let after: Value = fx
        .admin
        .query_one(state, &[])
        .await
        .expect("the published state")
        .get(0);
    assert_eq!(after, before, "a refused startup wrote nothing");
}

/// A booking agent whose grant names another location, so its bounds cover no
/// action on the test policy's offering.
fn agent_token_outside_its_bounds() -> String {
    let mut grant = grant_claims();
    grant["registry_grant_bounds"] = json!({
        "type": "booking",
        "permissions": [{
            "service": "registry-update",
            "location": "south-counter",
            "actions": ["hold.create"],
        }],
    });
    let mut claims = json!({
        "sub": "principal-elsewhere",
        "azp": CLIENT,
        "registry_scopes": "booking-read",
        "registry_actor_kind": "service",
    });
    let object = claims.as_object_mut().unwrap();
    object.extend(
        grant
            .as_object()
            .unwrap()
            .iter()
            .map(|(key, value)| (key.clone(), value.clone())),
    );
    token(claims)
}

/// The accepted response records keyed by the reason each one carries.
fn audit_by_reason(fx: &Fixture) -> std::collections::BTreeMap<String, Value> {
    fx.capture
        .records("response")
        .into_iter()
        .map(|record| {
            let reason = record["reason"]
                .as_str()
                .expect("an audit record names its reason")
                .to_owned();
            (reason, record)
        })
        .collect()
}

#[tokio::test]
async fn a_permission_refused_before_the_transaction_writes_its_audit_row() {
    let fx = fixture().await;
    let slot = first_slot(&fx, OFFERING, 300, 440).await;

    // A grant that covers another location is authority for nothing here.
    let (status, problem) = fx
        .post(
            "/v1/holds",
            &agent_token_outside_its_bounds(),
            "outside-bounds",
            admission(&fx, OFFERING, slot),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(problem["code"], "operation.not-authorized");

    // Readable availability is not authority to book, and the standing
    // reader carries no task grant at all.
    let (status, problem) = fx
        .post(
            "/v1/holds",
            &fx.reader,
            "no-grant",
            admission(&fx, OFFERING, slot),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(problem["code"], "operation.not-authorized");

    let journal = audit_by_reason(&fx);
    assert_eq!(
        journal.keys().cloned().collect::<Vec<_>>(),
        vec![
            "authorization.no-grant".to_owned(),
            "authorization.refused".to_owned()
        ],
        "a permission refused before the transaction leaves an audit trail"
    );
    // A refusal decided before any protected read or write is one response
    // entry: no request entry precedes it, and no transaction opened.
    assert!(
        fx.capture.records("request").is_empty(),
        "a refusal before the transaction writes no request entry"
    );
    for entry in fx.capture.entries() {
        assert_eq!(
            entry["record"]["eventId"], entry["correlation"],
            "a refusal's event id is its correlation"
        );
    }

    let bounds_refusal = &journal["authorization.refused"];
    assert_eq!(bounds_refusal["outcome"], "denied");
    assert_eq!(bounds_refusal["actorKind"], "agent");
    assert_eq!(bounds_refusal["operation"], "hold.create");
    assert!(
        bounds_refusal["grantPseudonym"].is_string(),
        "a refusal under a present grant names the grant"
    );
    let grantless_refusal = &journal["authorization.no-grant"];
    assert_eq!(grantless_refusal["outcome"], "denied");
    assert_eq!(grantless_refusal["actorKind"], "service");
    assert_eq!(grantless_refusal["operation"], "hold.create");
    assert!(
        grantless_refusal["grantPseudonym"].is_null(),
        "a refusal carrying no grant names none"
    );
    assert!(
        grantless_refusal["purpose"].is_null(),
        "a refusal carrying no grant records no purpose"
    );
    // The entries carry pseudonyms and the operation, never the caller's
    // raw identity and never the bound that failed.
    for entry in fx.capture.entries() {
        let rendered = entry.to_string();
        for raw in ["principal-elsewhere", "principal-read", "north-counter"] {
            assert!(
                !rendered.contains(raw),
                "the refusal audit record repeats {raw} in the clear"
            );
        }
    }
}

/// Every denied response record as an (operation, reason) pair, in the
/// order the audit destination accepted them.
fn denied_audit_entries(fx: &Fixture) -> Vec<(String, String)> {
    fx.capture
        .records("response")
        .into_iter()
        .filter(|record| record["outcome"] == "denied")
        .map(|record| {
            let field = |name: &str| {
                record[name]
                    .as_str()
                    .unwrap_or_else(|| panic!("an audit record names its {name}"))
                    .to_owned()
            };
            (field("operation"), field("reason"))
        })
        .collect()
}

/// BOOKING-SEC-14: a commitment the ledger refuses inside the capacity
/// transaction is as attributable as one it allows. A stale observed revision
/// and a cancellation past its cutoff are each a decision about a named
/// appointment under a grant the service already matched, so each leaves a
/// denied response entry behind, written after the transaction rolled back
/// and answering the request entry written before it opened. Without them
/// the audit shows the booking and not the refusals that followed it.
#[tokio::test]
async fn refusals_decided_inside_the_capacity_transaction_write_their_audit_rows() {
    let fx = fixture().await;

    // A stale observed revision, refused after the reschedule moved it on.
    let from = first_slot(&fx, OFFERING, 300, 440).await;
    let (status, appointment) = fx
        .post(
            "/v1/appointments",
            &fx.agent,
            "audited-create",
            json!({"hold": null, "admission": admission(&fx, OFFERING, from)}),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    let appointment_id = appointment["appointmentId"].as_str().unwrap().to_owned();
    let observed = appointment["revision"].as_u64().unwrap();

    let other = first_slot(&fx, OFFERING, 480, 620).await;
    let (status, _) = fx
        .post(
            &format!("/v1/appointments/{appointment_id}/reschedule"),
            &fx.agent,
            "audited-resched-1",
            json!({"observedRevision": observed, "admission": admission(&fx, OFFERING, other)}),
        )
        .await;
    assert_eq!(status, StatusCode::OK);

    let (status, problem) = fx
        .post(
            &format!("/v1/appointments/{appointment_id}/reschedule"),
            &fx.agent,
            "audited-resched-2",
            json!({"observedRevision": observed, "admission": admission(&fx, OFFERING, other)}),
        )
        .await;
    assert_eq!(status, StatusCode::PRECONDITION_FAILED);
    assert_eq!(problem["code"], "revision.mismatch");

    // A cancellation inside the four-hour cutoff, refused by the same ledger.
    let (near_id, near_revision) = booked(&fx, 90, 200, "audited-cancel-near").await;
    let (status, problem) = fx
        .post(
            &format!("/v1/appointments/{near_id}/cancel"),
            &fx.agent,
            "audited-cancel-key",
            json!({"observedRevision": near_revision, "reason": "caller cancelled"}),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(problem["code"], "cancellation.cutoff-passed");

    let denied = denied_audit_entries(&fx);
    assert_eq!(
        denied,
        vec![
            (
                "appointment.reschedule".to_owned(),
                "authorization.profile".to_owned()
            ),
            (
                "appointment.cancel".to_owned(),
                "authorization.profile".to_owned()
            ),
        ],
        "a refusal the capacity transaction decides is attributable afterwards"
    );

    // Each denied response answers the request entry of its own attempt.
    let requests: Vec<Value> = fx
        .capture
        .entries()
        .into_iter()
        .filter(|entry| entry["phase"] == "request")
        .collect();
    for response in fx
        .capture
        .entries()
        .into_iter()
        .filter(|entry| entry["phase"] == "response")
    {
        let request = requests
            .iter()
            .find(|request| request["correlation"] == response["correlation"])
            .unwrap_or_else(|| panic!("{response} answers no request entry"));
        assert_eq!(
            request["record"]["operation"],
            response["record"]["operation"]
        );
        assert_eq!(response["record"]["eventId"], response["correlation"]);
    }

    // The record attributes the decision without repeating the caller.
    for entry in fx.capture.entries() {
        assert!(
            !entry.to_string().contains("principal-agent"),
            "the audit entry repeats the caller's raw identity"
        );
    }
}

/// How many claims and attempt receipts the deployment holds, in one
/// reading.
async fn claims_and_receipts(fx: &Fixture) -> (i64, i64) {
    let row = fx
        .admin
        .query_one(
            "SELECT (SELECT count(*) FROM scheduling_claims), \
                    (SELECT count(*) FROM scheduling_attempts)",
            &[],
        )
        .await
        .expect("count claims and receipts");
    (row.get(0), row.get(1))
}

/// BOOKING-SEC-14: an allowed commitment writes its `request` entry
/// before the capacity transaction and its `response` entry after commit,
/// and both carry one correlation, which the response also names as its
/// event id. The request carries every field the decision is taken over and
/// not the decision.
#[tokio::test]
async fn an_allowed_commitment_writes_its_request_before_and_its_response_after() {
    let fx = fixture().await;
    let (appointment_id, _) = booked(&fx, 90, 200, "audited-allowed").await;

    let entries = fx.capture.entries();
    assert_eq!(entries.len(), 2, "{entries:?}");
    let (request, response) = (&entries[0], &entries[1]);
    assert_eq!(request["phase"], "request");
    assert_eq!(response["phase"], "response");
    for entry in &entries {
        assert_eq!(entry["schema"], BOOKING_AUDIT_SCHEMA);
    }
    assert_eq!(request["correlation"], response["correlation"]);
    assert_eq!(response["record"]["eventId"], response["correlation"]);
    assert_eq!(request["record"]["operation"], "appointment.create");
    assert_eq!(request["record"]["actorKind"], "agent");
    assert!(request["record"]["grantPseudonym"].is_string());
    assert!(request["record"]["outcome"].is_null());
    assert!(request["record"]["reason"].is_null());
    assert_eq!(response["record"]["outcome"], "allowed");
    assert_eq!(response["record"]["reason"], "authorization.allowed");
    for entry in &entries {
        let rendered = entry.to_string();
        for raw in ["principal-agent", appointment_id.as_str(), "north-counter"] {
            assert!(
                !rendered.contains(raw),
                "the audit entry repeats {raw} in the clear"
            );
        }
    }
}

/// The canonical probes answer without a token and the removed routes return 404.
#[tokio::test]
async fn probe_routes_answer_the_shared_bodies_and_removed_spellings_return_404() {
    let fx = fixture().await;
    let ready =
        json!({"status":"ready","posture":"production","developmentSettings":[]}).to_string();
    for (path, expected) in [(HEALTH_PATH, HEALTH_BODY), (READY_PATH, ready.as_str())] {
        let response = fx
            .http
            .clone()
            .oneshot(Request::builder().uri(path).body(Body::empty()).unwrap())
            .await
            .expect("an in-process request always answers");
        assert_eq!(response.status(), StatusCode::OK, "{path}");
        let content_type = response.headers().get("content-type").cloned();
        let body = to_bytes(response.into_body(), 1024)
            .await
            .expect("a bounded test body");
        assert_eq!(content_type.unwrap(), "application/json", "{path}");
        assert_eq!(body.as_ref(), expected.as_bytes(), "{path}");
    }
    for path in ["/healthz", "/readyz"] {
        let response = fx
            .http
            .clone()
            .oneshot(Request::builder().uri(path).body(Body::empty()).unwrap())
            .await
            .expect("an in-process request always answers");
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "{path}");
        let body = to_bytes(response.into_body(), 4096)
            .await
            .expect("a bounded test body");
        let problem: Value = serde_json::from_slice(&body).expect("problem JSON");
        assert_eq!(problem["code"], "request.not-found", "{path}");
    }
}

/// BOOKING-SEC-14: a commitment whose request entry the destination
/// refuses never opens its capacity transaction. No claim is taken, no
/// receipt is stored, and the caller is told the service is unavailable.
#[tokio::test]
async fn a_refused_request_entry_opens_no_capacity_transaction() {
    let fx = fixture().await;
    let slot = first_slot(&fx, OFFERING, 90, 200).await;
    fx.capture.refuse_after(0);
    let (status, problem) = fx
        .post(
            "/v1/appointments",
            &fx.agent,
            "audit-refused-request",
            json!({"hold": null, "admission": admission(&fx, OFFERING, slot)}),
        )
        .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{problem}");
    assert_eq!(problem["code"], "service.unavailable");
    assert_eq!(claims_and_receipts(&fx).await, (0, 0));
    assert!(fx.capture.entries().is_empty());
    assert!(
        !fx.audit.ready().await,
        "a refused line stops the destination"
    );
    let (status, _) = fx.get(READY_PATH, &fx.reader).await;
    assert_eq!(
        status,
        StatusCode::SERVICE_UNAVAILABLE,
        "readiness follows the audit destination"
    );
}

/// BOOKING-SEC-14: the response entry is written after commit. When the
/// destination refuses it, the commitment stays committed and the caller is
/// told the service is unavailable rather than handed an unaudited answer.
#[tokio::test]
async fn a_refused_response_entry_answers_unavailable_with_the_commitment_committed() {
    let fx = fixture().await;
    let slot = first_slot(&fx, OFFERING, 90, 200).await;
    fx.capture.refuse_after(1);
    let (status, problem) = fx
        .post(
            "/v1/appointments",
            &fx.agent,
            "audit-refused-response",
            json!({"hold": null, "admission": admission(&fx, OFFERING, slot)}),
        )
        .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{problem}");
    assert_eq!(problem["code"], "service.unavailable");
    assert_eq!(
        claims_and_receipts(&fx).await,
        (1, 1),
        "the commitment committed before its response entry was written"
    );
    let entries = fx.capture.entries();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["phase"], "request");
}

/// The entries of one audited request, appended in order: its request entry
/// and exactly one response entry answering it. Returns the response record.
fn one_request_and_one_response(appended: &[Value]) -> Value {
    assert_eq!(
        appended.len(),
        2,
        "one request and one response: {appended:?}"
    );
    let (request, response) = (&appended[0], &appended[1]);
    assert_eq!(request["phase"], "request");
    assert_eq!(response["phase"], "response");
    assert_eq!(request["correlation"], response["correlation"]);
    assert_eq!(response["record"]["eventId"], response["correlation"]);
    assert_eq!(
        request["record"]["operation"],
        response["record"]["operation"]
    );
    response["record"].clone()
}

/// BOOKING-SEC-14: a replayed receipt is a disclosure like the first
/// answer. Each replay writes its own request entry and one allowed response
/// entry, and when the destination accepts the request entry but refuses the
/// response, the retained receipt is not released: the caller is told the
/// service is unavailable and nothing further is committed.
#[tokio::test]
async fn a_replayed_receipt_is_released_only_after_its_response_entry_is_accepted() {
    let fx = fixture().await;
    let slot = first_slot(&fx, OFFERING, 90, 200).await;
    let body = json!({"hold": null, "admission": admission(&fx, OFFERING, slot)});
    let (status, appointment) = fx
        .post(
            "/v1/appointments",
            &fx.agent,
            "audited-replay",
            body.clone(),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{appointment}");
    let appointment_id = appointment["appointmentId"].as_str().unwrap().to_owned();

    let before = fx.capture.entries().len();
    let (status, replayed) = fx
        .post(
            "/v1/appointments",
            &fx.agent,
            "audited-replay",
            body.clone(),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{replayed}");
    assert_eq!(replayed["appointmentId"], appointment_id);
    let response = one_request_and_one_response(&fx.capture.entries().split_off(before));
    assert_eq!(response["operation"], "appointment.create");
    assert_eq!(response["outcome"], "allowed");
    assert_eq!(response["reason"], "authorization.allowed");

    let before = fx.capture.entries().len();
    fx.capture.refuse_after(before + 1);
    let (status, problem) = fx
        .post("/v1/appointments", &fx.agent, "audited-replay", body)
        .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{problem}");
    assert_eq!(problem["code"], "service.unavailable");
    assert!(
        !problem.to_string().contains(&appointment_id),
        "the retained receipt is not released"
    );
    let appended = fx.capture.entries().split_off(before);
    assert_eq!(appended.len(), 1, "{appended:?}");
    assert_eq!(appended[0]["phase"], "request");
    assert_eq!(
        claims_and_receipts(&fx).await,
        (1, 1),
        "a replay commits nothing"
    );
}

/// BOOKING-SEC-14: a replayed refusal is recorded as the refusal it
/// replays, never as an allowed commitment, and it too is released only
/// after its response entry is accepted.
#[tokio::test]
async fn a_replayed_refusal_is_recorded_as_the_refusal_it_replays() {
    let fx = fixture().await;
    let (near_id, near_revision) = booked(&fx, 90, 200, "audited-refusal-booking").await;
    let uri = format!("/v1/appointments/{near_id}/cancel");
    let body = json!({"observedRevision": near_revision, "reason": "caller cancelled"});
    let (status, refused) = fx
        .post(&uri, &fx.agent, "audited-refusal", body.clone())
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(refused["code"], "cancellation.cutoff-passed");

    let before = fx.capture.entries().len();
    let (status, replayed) = fx
        .post(&uri, &fx.agent, "audited-refusal", body.clone())
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(replayed["code"], "cancellation.cutoff-passed");
    let response = one_request_and_one_response(&fx.capture.entries().split_off(before));
    assert_eq!(response["operation"], "appointment.cancel");
    assert_eq!(response["outcome"], "denied");
    assert_eq!(response["reason"], "authorization.profile");

    let before = fx.capture.entries().len();
    fx.capture.refuse_after(before + 1);
    let (status, problem) = fx.post(&uri, &fx.agent, "audited-refusal", body).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{problem}");
    assert_eq!(problem["code"], "service.unavailable");
    let appended = fx.capture.entries().split_off(before);
    assert_eq!(appended.len(), 1, "{appended:?}");
    assert_eq!(appended[0]["phase"], "request");
}

/// The most octets the claim ledger stores for a caller-chosen duplicate key.
/// It mirrors the CHECK in migration 0001; the edge refuses the same size
/// first, so a caller who exceeds it is answered rather than told the service
/// is down.
const DUPLICATE_KEY_CEILING_BYTES: usize = 256;

/// Write one claim carrying `duplicate_key` straight into the ledger, so the
/// column's own bound is what decides, not a caller-facing check above it.
async fn claim_keyed(fx: &Fixture, duplicate_key: &str) -> Result<u64, tokio_postgres::Error> {
    begin_current_test_writer(&fx.admin).await;
    let result = fx
        .admin
        .execute(
            "INSERT INTO scheduling_claims(claim_id, kind, state, offering, \
             operational_service, operational_location, operational_mode, supply_id, \
             displayed_start, displayed_end, occupied_start, occupied_end, units, \
             duplicate_key, revision, policy_revision, actor) \
             VALUES($1,'booking','active','registry-update-30', \
             'registry-update','north-counter','exact-time','station-1', \
             $3, $3, $3, $3, 1, $2, 1, 1, 'actor-pseudonym')",
            &[&Uuid::new_v4(), &duplicate_key, &pinned_now()],
        )
        .await;
    if result.is_ok() {
        commit_current_test_writer(&fx.admin).await;
    } else {
        fx.admin
            .batch_execute("ROLLBACK")
            .await
            .expect("roll back the refused claim");
    }
    result
}

#[tokio::test]
async fn the_claim_ledger_bounds_a_caller_chosen_duplicate_key() {
    let fx = fixture().await;
    claim_keyed(&fx, &"k".repeat(DUPLICATE_KEY_CEILING_BYTES))
        .await
        .expect("a duplicate key at the ceiling is stored");
    let refused = claim_keyed(&fx, &"k".repeat(DUPLICATE_KEY_CEILING_BYTES + 1)).await;
    assert!(
        refused.is_err(),
        "the ledger stores a duplicate key of any length the body ceiling allows"
    );
}

/// Write one booking claim and one allocation of it straight into the ledger,
/// each carrying the given operational mode, so the scope checks are what
/// decide. The rows never stay: the transaction always rolls back.
async fn scoped_rows(
    fx: &Fixture,
    claim_mode: Option<&str>,
    allocation_mode: Option<&str>,
) -> Result<(), tokio_postgres::Error> {
    let claim_id = Uuid::new_v4();
    let start = pinned_now();
    let end = start + TimeDelta::minutes(30);
    begin_current_test_writer(&fx.admin).await;
    let mut result = fx
        .admin
        .execute(
            "INSERT INTO scheduling_claims(claim_id, kind, state, offering, \
             operational_service, operational_location, operational_mode, supply_id, \
             displayed_start, displayed_end, occupied_start, occupied_end, units, \
             revision, policy_revision, actor) \
             VALUES($1,'booking','active','registry-update-30', \
             'registry-update','north-counter',$2,'station-1', \
             $3, $4, $3, $4, 1, 1, 1, 'actor-pseudonym')",
            &[&claim_id, &claim_mode, &start, &end],
        )
        .await
        .map(drop);
    if result.is_ok() {
        result = fx
            .admin
            .execute(
                "INSERT INTO scheduling_claim_allocations( \
                 claim_id, requirement_kind, requirement_index, part_index, offering, \
                 operational_service, operational_location, operational_mode, anchor_id, \
                 resource_id, occupied_start, occupied_end, units) \
                 VALUES($1,'primary',0,0,'registry-update-30', \
                 'registry-update','north-counter',$2,'station-1', \
                 'station-1', $3, $4, 1)",
                &[&claim_id, &allocation_mode, &start, &end],
            )
            .await
            .map(drop);
    }
    fx.admin
        .batch_execute("ROLLBACK")
        .await
        .expect("roll back the probe rows");
    result
}

#[tokio::test]
async fn the_ledger_refuses_a_claim_or_an_allocation_without_an_operational_mode() {
    let fx = fixture().await;
    scoped_rows(&fx, Some("exact-time"), Some("exact-time"))
        .await
        .expect("a labeled claim and allocation are stored");

    let refused = scoped_rows(&fx, None, Some("exact-time"))
        .await
        .expect_err("a claim without an operational mode is refused");
    assert_eq!(
        refused.as_db_error().and_then(|error| error.constraint()),
        Some("scheduling_claims_operational_scope_check"),
        "{refused}"
    );

    let refused = scoped_rows(&fx, Some("exact-time"), None)
        .await
        .expect_err("an allocation without an operational mode is refused");
    assert_eq!(
        refused.as_db_error().and_then(|error| error.constraint()),
        Some("scheduling_claim_allocations_scope_check"),
        "{refused}"
    );
}

#[tokio::test]
async fn an_unknown_offering_and_a_malformed_body_answer_their_own_codes() {
    let fx = fixture().await;
    let slot = first_slot(&fx, OFFERING, 300, 440).await;
    let absent = "registry-update-90";

    // An offering the deployed policy does not publish is not a precondition
    // the caller can satisfy by reloading: it does not exist.
    let (status, problem) = fx
        .get(&availability_uri(absent, 300, 440), &fx.reader)
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(problem["code"], "request.not-found");

    let (status, problem) = fx
        .get(
            &format!(
                "/v1/availability/explain?offering={absent}&start={}",
                stamp(slot)
            ),
            &fx.agent,
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(problem["code"], "request.not-found");

    let (status, problem) = fx
        .post(
            "/v1/holds",
            &fx.agent,
            "absent-hold",
            admission(&fx, absent, slot),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(problem["code"], "request.not-found");

    let (status, problem) = fx
        .post(
            "/v1/appointments",
            &fx.agent,
            "absent-appointment",
            json!({"hold": null, "admission": admission(&fx, absent, slot)}),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(problem["code"], "request.not-found");

    // A create names exactly one of a hold and an admission. Both, neither,
    // or a hold that is not an identifier are all unreadable requests.
    for body in [
        json!({"hold": Uuid::new_v4().to_string(), "admission": admission(&fx, OFFERING, slot)}),
        json!({"hold": null, "admission": null}),
        json!({"hold": "not-an-identifier", "admission": null}),
    ] {
        let (status, problem) = fx
            .post("/v1/appointments", &fx.agent, "malformed", body)
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(problem["code"], "request.invalid");
    }
}

#[tokio::test]
async fn the_intents_nobody_will_deliver_are_readable_by_an_operator() {
    let fx = fixture().await;
    let (appointment_id, _) = booked(&fx, 90, 200, "held-1").await;
    let reminder = intent_of(&fx, &appointment_id, "reminder").await;
    let confirmation = intent_of(&fx, &appointment_id, "confirmation").await;

    // A deployment that declares no destination sets its reminder aside
    // locally rather than pretending a delivery happened. Hold the immediate
    // confirmation back until the retry-exhaustion step below.
    fx.admin
        .execute(
            "UPDATE scheduling_outbox SET next_attempt_at = transaction_timestamp() + interval '1 day' \
             WHERE outbox_id = $1",
            &[&confirmation],
        )
        .await
        .expect("defer confirmation for the exhaustion step");
    make_intent_due(&fx, reminder).await;
    dispatch_due_intents(&fx.store, PROJECT_ID, None)
        .await
        .expect("the dispatch pass runs");
    assert_eq!(
        outbox_row(&fx, reminder).await,
        (
            "dead-lettered".to_owned(),
            1,
            Some("destination_unconfigured".to_owned()),
            None
        ),
        "with no destination the reminder is set aside after one attempt"
    );

    // One send exhausts its eight attempts.
    make_intent_due(&fx, confirmation).await;
    for attempt in 1..=8 {
        let lease = claim_due_intent_for_test(&fx.store)
            .await
            .expect("the delivery claim runs")
            .expect("the confirmation is due");
        assert_eq!(lease.outbox_id(), confirmation);
        assert_eq!(lease.attempt(), attempt);
        finish_intent_for_test(&fx.store, &lease, false)
            .await
            .expect("the failed attempt is recorded");
        if attempt < 8 {
            make_intent_due(&fx, confirmation).await;
        }
    }
    assert_eq!(
        outbox_row(&fx, confirmation).await,
        (
            "dead-lettered".to_owned(),
            8,
            Some("delivery_failed".to_owned()),
            None
        ),
        "the eighth failure is the last"
    );

    let held = fx
        .store
        .undelivered_intents(100)
        .await
        .expect("the operator reads the undelivered intents");
    let mut seen: Vec<(String, String, i32)> = held
        .iter()
        .map(|intent| {
            (
                intent.purpose.clone(),
                intent.delivery_state.clone(),
                intent.attempts,
            )
        })
        .collect();
    seen.sort();
    assert_eq!(
        seen,
        vec![
            ("confirmation".to_owned(), "failed".to_owned(), 8),
            ("reminder".to_owned(), "local".to_owned(), 1),
        ],
        "an intent nothing will deliver is invisible to the operator"
    );

    let listed = held
        .iter()
        .find(|intent| intent.purpose == "reminder")
        .expect("the held reminder is listed");
    assert_eq!(listed.claim_id.to_string(), appointment_id);
    assert_eq!(listed.payload["appointmentId"], appointment_id);

    // A delivered intent needs no operator, and neither does one still
    // waiting out its back-off.
    let (second, _) = booked(&fx, 210, 320, "held-2").await;
    let delivered = intent_of(&fx, &second, "confirmation").await;
    make_intent_due(&fx, delivered).await;
    let lease = claim_due_intent_for_test(&fx.store)
        .await
        .expect("the delivery claim runs")
        .expect("the second confirmation is due");
    finish_intent_for_test(&fx.store, &lease, true)
        .await
        .expect("the confirmation is delivered");
    let waiting = intent_of(&fx, &second, "reminder").await;
    make_intent_due(&fx, waiting).await;
    let lease = claim_due_intent_for_test(&fx.store)
        .await
        .expect("the delivery claim runs")
        .expect("the second reminder is due");
    finish_intent_for_test(&fx.store, &lease, false)
        .await
        .expect("the reminder waits out a back-off");
    let held = fx
        .store
        .undelivered_intents(100)
        .await
        .expect("the operator reads the undelivered intents");
    assert!(
        held.iter()
            .all(|intent| intent.outbox_id != delivered && intent.outbox_id != waiting),
        "a delivered or retrying intent is listed as needing an operator"
    );
    assert_eq!(held.len(), 2);
}

/// AT-01 run in parallel: two callers reach for the same last unit at the same
/// moment. Every commitment locks its supply anchor before it reads the
/// ledger, so the two transactions serialize there and the one that arrives
/// second reads a snapshot already carrying the first booking. Exactly one
/// caller is created, the other is refused a conflict over capacity rather
/// than answered an infrastructure failure for having lost, and each key
/// stays spent on the answer it got: a replay repeats the verdict instead of
/// reaching for the unit a second time.
#[tokio::test]
async fn two_callers_reaching_for_one_unit_book_it_exactly_once() {
    let fx = fixture().await;
    let slot = first_slot(&fx, OFFERING, 90, 200).await;
    let contender = agent_token_for("principal-contender");
    let body = json!({"hold": null, "admission": admission(&fx, OFFERING, slot)});

    let first = tokio::spawn(send(
        fx.http.clone(),
        "POST".to_owned(),
        "/v1/appointments".to_owned(),
        fx.agent.clone(),
        Some("last-unit-first".to_owned()),
        Some(body.clone()),
    ));
    let second = tokio::spawn(send(
        fx.http.clone(),
        "POST".to_owned(),
        "/v1/appointments".to_owned(),
        contender.clone(),
        Some("last-unit-second".to_owned()),
        Some(body.clone()),
    ));
    let answers = [
        first.await.expect("the first request answers"),
        second.await.expect("the second request answers"),
    ];

    let created: Vec<&Value> = answers
        .iter()
        .filter(|(status, _)| *status == StatusCode::CREATED)
        .map(|(_, answer)| answer)
        .collect();
    let refused: Vec<&Value> = answers
        .iter()
        .filter(|(status, _)| *status == StatusCode::CONFLICT)
        .map(|(_, answer)| answer)
        .collect();
    assert_eq!(
        created.len(),
        1,
        "exactly one caller books the last unit: {answers:?}"
    );
    assert_eq!(
        refused.len(),
        1,
        "the caller that lost is refused a conflict: {answers:?}"
    );
    assert_eq!(refused[0]["code"], "capacity.exhausted");

    // The ledger carries one claim on the contested slot, the winning
    // appointment is that claim, and availability stops offering the start.
    let active: i64 = fx
        .admin
        .query_one(
            "SELECT count(*) FROM scheduling_claims WHERE state='active' AND displayed_start=$1",
            &[&slot],
        )
        .await
        .expect("count the claims on the contested slot")
        .get(0);
    assert_eq!(active, 1, "the request that lost wrote no claim");
    let booked = Uuid::parse_str(
        created[0]["appointmentId"]
            .as_str()
            .expect("an appointment id"),
    )
    .expect("a parseable appointment identifier");
    assert!(
        fx.store
            .claim(booked)
            .await
            .expect("read the booked claim")
            .is_some(),
        "the appointment the winner was answered is in the ledger"
    );
    assert!(!slot_offered(&fx, OFFERING, 90, 200, slot).await);

    // Each caller's key is spent on its own verdict, so neither replay moves
    // the ledger.
    let (replayed, _) = fx
        .post(
            "/v1/appointments",
            &fx.agent,
            "last-unit-first",
            body.clone(),
        )
        .await;
    assert_eq!(replayed, answers[0].0, "the first key replays its answer");
    let (replayed, _) = fx
        .post("/v1/appointments", &contender, "last-unit-second", body)
        .await;
    assert_eq!(replayed, answers[1].0, "the second key replays its answer");
    let active: i64 = fx
        .admin
        .query_one(
            "SELECT count(*) FROM scheduling_claims WHERE state='active' AND displayed_start=$1",
            &[&slot],
        )
        .await
        .expect("count the claims on the contested slot")
        .get(0);
    assert_eq!(active, 1, "replaying either key books nothing further");
}

/// A booking agent whose grant covers holds on both of the test policy's
/// services, so one caller can reach for two pools at once. The default agent
/// may only hold against `registry-update`, and the hold ceiling is a property
/// of the caller, not of the pool a hold happens to land on.
fn agent_token_holding_both_services() -> String {
    let mut grant = grant_claims();
    grant["registry_grant_bounds"]["permissions"][1]["actions"] =
        json!(["hold.create", "hold.release", "appointment.create"]);
    let mut claims = json!({
        "sub": "principal-two-pools",
        "azp": CLIENT,
        "registry_scopes": "booking-read booking-explain",
        "registry_actor_kind": "service",
    });
    let object = claims.as_object_mut().unwrap();
    object.extend(
        grant
            .as_object()
            .unwrap()
            .iter()
            .map(|(key, value)| (key.clone(), value.clone())),
    );
    token(claims)
}

/// The count of holds one caller currently holds open.
async fn active_holds(fx: &Fixture) -> i64 {
    fx.admin
        .query_one(
            "SELECT count(*) FROM scheduling_claims \
             WHERE kind='hold' AND state='active' AND hold_expires_at > $1",
            &[&pinned_now()],
        )
        .await
        .expect("count the caller's open holds")
        .get(0)
}

/// The hold ceiling bounds the caller, not the pool. A commitment locks the
/// supply anchor it is about to draw from, and two holds on two pools lock two
/// different rows, so the ceiling check alone is a count with nothing standing
/// behind it: two concurrent holds each read the same under-ceiling count and
/// both write. The caller-scoped lock is what makes the count mean something,
/// and this test is what says so.
#[tokio::test]
async fn one_caller_cannot_outrun_the_hold_ceiling_across_two_pools() {
    let fx = fixture().await;
    let caller = agent_token_holding_both_services();
    let north = first_slot(&fx, OFFERING, 90, 200).await;
    let (status, _) = fx
        .post(
            "/v1/holds",
            &caller,
            "ceiling-first",
            admission(&fx, OFFERING, north),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "one hold is under the ceiling");

    // Two more at once, against two pools whose supply anchors are distinct
    // rows. The test policy admits two holds per caller, so exactly one of
    // these may commit.
    let other_north = first_slot(&fx, OFFERING, 210, 400).await;
    let review = first_slot(&fx, SECOND_OFFERING, 90, 200).await;
    let north_hold = tokio::spawn(send(
        fx.http.clone(),
        "POST".to_owned(),
        "/v1/holds".to_owned(),
        caller.clone(),
        Some("ceiling-north".to_owned()),
        Some(admission(&fx, OFFERING, other_north)),
    ));
    let review_hold = tokio::spawn(send(
        fx.http.clone(),
        "POST".to_owned(),
        "/v1/holds".to_owned(),
        caller.clone(),
        Some("ceiling-review".to_owned()),
        Some(admission(&fx, SECOND_OFFERING, review)),
    ));
    let answers = [
        north_hold.await.expect("the first hold answers"),
        review_hold.await.expect("the second hold answers"),
    ];
    let created = answers
        .iter()
        .filter(|(status, _)| *status == StatusCode::CREATED)
        .count();
    let refused: Vec<&Value> = answers
        .iter()
        .filter(|(status, _)| *status == StatusCode::CONFLICT)
        .map(|(_, answer)| answer)
        .collect();
    assert_eq!(
        created, 1,
        "one of the two concurrent holds reaches the ceiling: {answers:?}"
    );
    assert_eq!(
        refused.len(),
        1,
        "the hold over the ceiling is refused: {answers:?}"
    );
    assert_eq!(refused[0]["code"], "capacity.exhausted");
    assert_eq!(
        active_holds(&fx).await,
        2,
        "the caller never holds more than the policy admits"
    );

    // The same ceiling in sequence, so the concurrent refusal above is the
    // ceiling and not a coincidence of the race.
    let later = first_slot(&fx, OFFERING, 500, 700).await;
    let (status, problem) = fx
        .post(
            "/v1/holds",
            &caller,
            "ceiling-third",
            admission(&fx, OFFERING, later),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(problem["code"], "capacity.exhausted");
    assert_eq!(active_holds(&fx).await, 2);
}

/// How many rows each table the retention sweep must not touch currently
/// holds, in one reading, so a sweep can be shown to have left every one of
/// them exactly as it found them.
async fn committed_row_counts(fx: &Fixture) -> Vec<(&'static str, i64)> {
    let mut counts = Vec::new();
    for table in [
        "scheduling_claims",
        "scheduling_history",
        "scheduling_outbox",
    ] {
        let count: i64 = fx
            .admin
            .query_one(&format!("SELECT count(*) FROM {table}"), &[])
            .await
            .unwrap_or_else(|_| panic!("count {table}"))
            .get(0);
        counts.push((table, count));
    }
    counts
}

/// Receipt and cursor retention erase only those tables. The separate claim
/// owner pass clears identifying columns, while claim, history, and delivery
/// outbox rows remain. This regression keeps receipt expiry from deleting
/// committed booking data.
#[tokio::test]
async fn the_retention_sweep_erases_its_two_tables_and_leaves_the_rest_standing() {
    let fx = fixture().await;
    let slot = first_slot(&fx, OFFERING, 90, 200).await;
    let booking = json!({"hold": null, "admission": admission(&fx, OFFERING, slot)});
    let (status, appointment) = fx
        .post(
            "/v1/appointments",
            &fx.agent,
            "retention-1",
            booking.clone(),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    let appointment_id = appointment["appointmentId"].as_str().unwrap().to_owned();
    let (status, page) = fx.get("/v1/services?limit=1", &fx.reader).await;
    assert_eq!(status, StatusCode::OK);
    let cursor = page["nextCursor"]
        .as_str()
        .expect("the first page mints a cursor")
        .to_owned();
    let committed = committed_row_counts(&fx).await;
    assert!(
        committed.iter().all(|(_, count)| *count > 0),
        "the booking wrote to every table the sweep must not touch: {committed:?}"
    );

    // Long past the cursor's fifteen minutes and the receipt period the
    // fixture deploys.
    let after = pinned_now() + TimeDelta::days(8);
    assert_eq!(
        fx.store
            .erase_expired_cursors(after)
            .await
            .expect("the cursor retention pass runs"),
        1,
        "the one expired cursor is erased"
    );
    assert_eq!(
        fx.store
            .erase_expired_attempts(after)
            .await
            .expect("the receipt retention pass runs"),
        1,
        "the one expired receipt is erased"
    );

    // A cursor is erased outright, so what the caller is told is that the
    // token no longer names a listing. The row is gone, so nothing
    // distinguishes a cursor swept past its expiry from one that never
    // existed; a caller that waited is told to restart the listing either
    // way.
    let (status, problem) = fx
        .get(&format!("/v1/services?limit=1&cursor={cursor}"), &fx.reader)
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(problem["code"], "cursor.invalid");
    let cursors: i64 = fx
        .admin
        .query_one("SELECT count(*) FROM scheduling_cursors", &[])
        .await
        .expect("count the cursors")
        .get(0);
    assert_eq!(cursors, 0, "an erased cursor leaves no row behind");

    // A receipt is tombstoned, not deleted: the row keeps the key's digest
    // and the request it answered and drops the answer with the raw caller
    // and key, so the key stays spent.
    let attempt = fx
        .admin
        .query_one(
            "SELECT count(*), count(receipt), count(erased_at) FROM scheduling_attempts",
            &[],
        )
        .await
        .expect("read the swept attempt row");
    assert_eq!(attempt.get::<_, i64>(0), 1, "the attempt row is kept");
    assert_eq!(attempt.get::<_, i64>(1), 0, "the answer is dropped");
    assert_eq!(attempt.get::<_, i64>(2), 1, "the row is stamped erased");
    let (status, problem) = fx
        .post("/v1/appointments", &fx.agent, "retention-1", booking)
        .await;
    assert_eq!(status, StatusCode::GONE);
    assert_eq!(problem["code"], "idempotency.expired");

    // Everything the deployment committed is still there, and the
    // appointment still reads back.
    assert_eq!(
        committed_row_counts(&fx).await,
        committed,
        "the sweep erased no committed booking data"
    );
    let (status, fetched) = fx
        .get(&format!("/v1/appointments/{appointment_id}"), &fx.agent)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(fetched["state"], "confirmed");

    // Running the sweep again erases nothing: both passes are idempotent, so
    // a tick that overlaps the previous one cannot double-count its work.
    assert_eq!(
        fx.store
            .erase_expired_cursors(after)
            .await
            .expect("the cursor retention pass runs"),
        0
    );
    assert_eq!(
        fx.store
            .erase_expired_attempts(after)
            .await
            .expect("the receipt retention pass runs"),
        0
    );
}

/// How one confirmation stands after a dispatch pass: the state written
/// back, how many attempts it has consumed, and whether its next attempt is
/// held behind a back-off.
async fn intent_state(fx: &Fixture, claim_id: &str) -> (String, i32, bool) {
    let claim = Uuid::parse_str(claim_id).expect("a claim identifier");
    let row = fx
        .admin
        .query_one(
            "SELECT state, attempt::integer, \
                    coalesce(next_attempt_at > transaction_timestamp(), false) \
             FROM scheduling_outbox WHERE claim_id=$1 AND purpose='confirmation'",
            &[&claim],
        )
        .await
        .expect("read one intent back");
    (row.get(0), row.get(1), row.get(2))
}

#[tokio::test]
async fn a_retained_confirmation_retries_the_same_body_and_webhook_id() {
    let destination = MockServer::start().await;
    let fx = fixture().await;
    let (appointment, _) = booked(&fx, 90, 200, "before-the-upgrade").await;
    let id = intent_of(&fx, &appointment, "confirmation").await;
    // A predecessor did not write event_product. A retained row reads
    // the migration default, including when it was already attempted.
    fx.admin
        .execute(
            "UPDATE scheduling_outbox SET event_product=DEFAULT WHERE outbox_id=$1",
            &[&id],
        )
        .await
        .unwrap();
    Mock::given(method("POST"))
        .and(path("/events"))
        .respond_with(ResponseTemplate::new(503))
        .up_to_n_times(1)
        .mount(&destination)
        .await;
    Mock::given(method("POST"))
        .and(path("/events"))
        .respond_with(ResponseTemplate::new(202))
        .mount(&destination)
        .await;
    let transport = transport_to(&destination);
    for state in ["pending", "delivered"] {
        make_intent_due(&fx, id).await;
        dispatch_due_intents(&fx.store, PROJECT_ID, Some(Arc::clone(&transport)))
            .await
            .unwrap();
        assert_eq!(outbox_row(&fx, id).await.0, state);
    }
    let sent = destination.received_requests().await.unwrap();
    assert_eq!(sent.len(), 2);
    assert_eq!(sent[0].body, sent[1].body);
    for request in &sent {
        assert_eq!(
            request.headers["webhook-id"].to_str().unwrap(),
            id.to_string()
        );
    }
    let event: Value = serde_json::from_slice(&sent[0].body).unwrap();
    assert_eq!(event["id"], id.to_string());
    assert_eq!(event["type"], "org.registrystack.scheduling.confirmation");
    assert_eq!(
        event["source"],
        format!("urn:registrystack:scheduling:{PROJECT_ID}")
    );
    assert_eq!(
        event["dataschema"],
        "urn:registrystack:scheduling:reminder-data:confirmation"
    );
}

/// A dispatch pass sends every due intent to the configured destination and
/// reads each answer back the way the classes say: a recorded successful
/// delivery is not retried, a destination that could not answer proves nothing
/// and waits out a back-off, and an outright refusal is held for an operator
/// rather than retried against a destination that has already said no.
///
/// The destination is a local server this test controls, because what the
/// deployment puts on the wire, and what it concludes from an answer, cannot
/// be observed without one that answers.
#[tokio::test]
async fn a_dispatch_pass_delivers_retries_and_holds_by_what_the_destination_answers() {
    let destination = MockServer::start().await;
    let fx = fixture().await;
    let (taken, _) = booked(&fx, 90, 200, "dispatch-taken").await;
    let (unanswered, _) = booked(&fx, 300, 440, "dispatch-unanswered").await;
    let (refused, _) = booked(&fx, 600, 800, "dispatch-refused").await;

    // One stub per appointment, matched on the identity the event carries, so
    // a single pass produces all three outcomes against one destination.
    for (appointment, status) in [(&taken, 202), (&unanswered, 503), (&refused, 403)] {
        Mock::given(method("POST"))
            .and(path("/events"))
            .and(header("content-type", "application/json"))
            .and(body_string_contains(appointment.as_str()))
            .respond_with(ResponseTemplate::new(status))
            .mount(&destination)
            .await;
    }

    let transport = transport_to(&destination);
    bring_intents_due(&fx, pinned_now()).await;
    dispatch_due_intents(&fx.store, PROJECT_ID, Some(Arc::clone(&transport)))
        .await
        .expect("the dispatch pass runs");

    assert_eq!(
        intent_state(&fx, &taken).await,
        ("delivered".to_owned(), 1, false),
        "a destination that took the event leaves nothing to retry"
    );
    let (state, attempts, backed_off) = intent_state(&fx, &unanswered).await;
    assert_eq!(
        (state.as_str(), attempts),
        ("pending", 1),
        "a destination that could not answer proves nothing"
    );
    assert!(backed_off, "so the next attempt waits out a back-off");
    assert_eq!(
        intent_state(&fx, &refused).await,
        ("dead-lettered".to_owned(), 1, false),
        "a destination that refused outright is held for an operator"
    );
    assert_eq!(
        outbox_row(&fx, intent_of(&fx, &refused, "confirmation").await)
            .await
            .2
            .as_deref(),
        Some("destination_refused")
    );

    // What went on the wire is one shared hook envelope per intent, naming
    // this deployment and the appointment, carrying the committed payload,
    // and nothing else.
    let sent = destination.received_requests().await.expect("the requests");
    assert_eq!(sent.len(), 3, "one request per due intent, and no more");
    let event: Value = serde_json::from_slice(
        &sent
            .iter()
            .find(|request| String::from_utf8_lossy(&request.body).contains(taken.as_str()))
            .expect("the taken appointment's event")
            .body,
    )
    .expect("a JSON event body");
    assert!(event.get("specversion").is_none());
    assert_eq!(
        event["source"],
        format!("urn:registrystack:booking:{PROJECT_ID}")
    );
    assert_eq!(event["type"], "org.registrystack.booking.confirmation");
    assert_eq!(
        event["subject"]["recordReference"],
        format!("/v1/appointments/{taken}")
    );
    assert_eq!(
        event["dataschema"],
        "urn:registrystack:booking:reminder-data:confirmation"
    );
    assert_eq!(event["data"]["appointmentId"], taken);

    // A second pass repeats nothing: the delivered intent is done and the
    // other two are held or backed off, so the destination hears no more.
    dispatch_due_intents(&fx.store, PROJECT_ID, Some(transport))
        .await
        .expect("the second dispatch pass runs");
    assert_eq!(
        destination
            .received_requests()
            .await
            .expect("the requests")
            .len(),
        3,
        "nothing a pass concluded is sent to the destination again"
    );
}

/// Return once `count` sessions wait for a lock the session of `holder`
/// holds: an observed database wait, never a guessed sleep.
async fn sessions_waiting_behind(holder: &impl tokio_postgres::GenericClient, count: i64) {
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            let waiting: i64 = holder
                .query_one(
                    "SELECT count(DISTINCT pid) FROM pg_locks \
                     WHERE NOT granted AND pg_backend_pid() = ANY(pg_blocking_pids(pid))",
                    &[],
                )
                .await
                .expect("read the waiting sessions")
                .get(0);
            if waiting >= count {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the concurrent work reaches the held lock");
}

fn webhook_keys(bytes: &[u8]) -> DeliveryKeys {
    DeliveryKeys::new(DeliveryKey::new(bytes).unwrap(), None).unwrap()
}

fn signed_webhook_content<'a>(
    headers: &'a axum::http::HeaderMap,
    body: &'a [u8],
) -> SignedContent<'a> {
    let header = |name: &str| {
        headers
            .get(name)
            .and_then(|value| value.to_str().ok())
            .unwrap_or_else(|| panic!("missing valid {name} header"))
    };
    // The HTTP client supplies host and framing.
    let mut names = headers
        .keys()
        .map(|name| name.as_str())
        .filter(|name| !matches!(*name, "host" | "content-length"))
        .collect::<Vec<_>>();
    names.sort_unstable();
    assert_eq!(
        names,
        [
            "accept",
            "content-type",
            "webhook-id",
            "webhook-signature",
            "webhook-timestamp"
        ]
    );
    assert_eq!(header("accept"), "application/json");
    assert_eq!(header("content-type"), "application/json");
    SignedContent {
        id: header("webhook-id"),
        timestamp: header("webhook-timestamp"),
        signature: header("webhook-signature"),
        body,
    }
}

#[tokio::test]
async fn a_signed_reminder_uses_the_standard_webhooks_delivery_contract() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let transport = transport_to_origin(&format!("http://{}", listener.local_addr().unwrap()));
    let (captured, mut requests) = tokio::sync::mpsc::channel(1);
    let receiver = Router::new().route(
        "/events",
        axum::routing::post(
            move |headers: axum::http::HeaderMap, body: axum::body::Bytes| async move {
                let (respond, release) = tokio::sync::oneshot::channel();
                captured.send((headers, body, respond)).await.unwrap();
                release.await.unwrap()
            },
        ),
    );
    let server = tokio::spawn(async move { axum::serve(listener, receiver).await.unwrap() });
    let fx = fixture().await;
    let (appointment, _) = booked(&fx, 90, 200, "dispatch-signed").await;
    let outbox_id = intent_of(&fx, &appointment, "confirmation").await;
    let keys = webhook_keys(REMINDER_TEST_KEY.as_bytes());
    let mut attempts = Vec::new();

    for (index, (status, development_peer)) in [
        (StatusCode::SERVICE_UNAVAILABLE, false),
        (StatusCode::BAD_REQUEST, true),
        (StatusCode::ACCEPTED, false),
    ]
    .into_iter()
    .enumerate()
    {
        make_intent_due(&fx, outbox_id).await;
        let store = fx.store.clone();
        let transport = Arc::clone(&transport);
        let running =
            tokio::spawn(
                async move { dispatch_due_intents(&store, PROJECT_ID, Some(transport)).await },
            );

        let (headers, body, respond) =
            tokio::time::timeout(Duration::from_secs(30), requests.recv())
                .await
                .expect("the signed reminder reaches the receiver")
                .unwrap();
        let lease_time: DateTime<Utc> = fx
            .admin
            .query_one(
                "SELECT attempt_started_at FROM scheduling_outbox WHERE outbox_id = $1 AND state = 'leased'",
                &[&outbox_id],
            )
            .await
            .expect("read the lease during delivery")
            .get(0);
        let mut response_headers = axum::http::HeaderMap::new();
        if development_peer {
            response_headers.insert(
                "registry-posture",
                axum::http::HeaderValue::from_static("development"),
            );
        }
        respond.send((status, response_headers)).unwrap();

        let event: Value = serde_json::from_slice(&body).expect("the canonical reminder event");
        let content = signed_webhook_content(&headers, &body);
        assert_eq!(content.id, outbox_id.to_string());
        assert_eq!(content.id, event["id"]);
        assert_eq!(content.timestamp, lease_time.timestamp().to_string());
        verify(&keys, content, lease_time.into(), DELIVERY_TOLERANCE)
            .expect("the captured reminder verifies");
        attempts.push((content.id.to_owned(), body, lease_time.timestamp()));

        running
            .await
            .unwrap()
            .expect("the signed dispatch pass runs");
        if status != StatusCode::ACCEPTED {
            assert_eq!(
                outbox_row(&fx, outbox_id).await,
                (
                    "pending".to_owned(),
                    (index + 1).try_into().unwrap(),
                    Some("delivery_failed".to_owned()),
                    Some(30_000 * (1 << index))
                ),
            );
            // Ensure a reused timestamp would fail on the second attempt.
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    }

    for pair in attempts.windows(2) {
        assert_eq!(pair[0].0, pair[1].0);
        assert_eq!(pair[0].1, pair[1].1);
        assert!(pair[0].2 < pair[1].2);
    }
    let state: String = fx
        .admin
        .query_one(
            "SELECT state FROM scheduling_outbox WHERE outbox_id = $1",
            &[&outbox_id],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(state, "delivered");
    server.abort();
}

/// A receiver can accept an event before the dispatcher loses the database
/// acknowledgement. Recovery retries the same event after the lease expires,
/// so the receiver can deduplicate it by the stable envelope identifier.
#[tokio::test]
async fn an_unrecorded_delivery_is_retried_with_the_same_event() {
    let destination = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/events"))
        .respond_with(ResponseTemplate::new(202))
        .mount(&destination)
        .await;
    let fx = fixture().await;
    let (appointment, _) = booked(&fx, 90, 200, "dispatch-unrecorded").await;
    let outbox_id = intent_of(&fx, &appointment, "confirmation").await;
    make_intent_due(&fx, outbox_id).await;
    let transport = transport_to(&destination);

    fx.admin
        .batch_execute(
            "CREATE FUNCTION refuse_delivery_acknowledgement() RETURNS trigger
             LANGUAGE plpgsql AS $fixture$
             BEGIN
               IF NEW.state = 'delivered' THEN
                 RAISE EXCEPTION 'fixture delivery acknowledgement unavailable';
               END IF;
               RETURN NEW;
             END;
             $fixture$;
             CREATE TRIGGER refuse_delivery_acknowledgement
               BEFORE UPDATE OF state ON scheduling_outbox
               FOR EACH ROW EXECUTE FUNCTION refuse_delivery_acknowledgement();",
        )
        .await
        .expect("interrupt the delivery outcome write");
    dispatch_due_intents(&fx.store, PROJECT_ID, Some(Arc::clone(&transport)))
        .await
        .expect_err("the accepted delivery cannot be recorded");
    let received = destination.received_requests().await.expect("the requests");
    assert_eq!(
        received.len(),
        1,
        "the receiver accepted the first delivery"
    );
    let first: Value = serde_json::from_slice(&received[0].body).expect("the event");
    assert_eq!(first["data"]["appointmentId"], appointment);
    assert_eq!(
        outbox_row(&fx, outbox_id).await,
        ("leased".to_owned(), 1, None, None),
        "the unrecorded outcome leaves the intent leased"
    );

    fx.admin
        .batch_execute(
            "DROP TRIGGER refuse_delivery_acknowledgement ON scheduling_outbox;
             DROP FUNCTION refuse_delivery_acknowledgement();",
        )
        .await
        .expect("restore the delivery outcome write");
    dispatch_due_intents(&fx.store, PROJECT_ID, Some(Arc::clone(&transport)))
        .await
        .expect("a pass inside the lease leaves the intent alone");
    assert_eq!(
        destination
            .received_requests()
            .await
            .expect("the requests")
            .len(),
        1,
        "recovery waits for the outstanding lease"
    );
    lapse_intent_lease(&fx, outbox_id).await;
    dispatch_due_intents(&fx.store, PROJECT_ID, Some(Arc::clone(&transport)))
        .await
        .expect("recover the uncertain attempt after its lease");
    assert_eq!(
        outbox_row(&fx, outbox_id).await,
        (
            "pending".to_owned(),
            1,
            Some("delivery_failed".to_owned()),
            Some(30_000)
        ),
        "recovery applies the frozen retry schedule"
    );
    make_intent_due(&fx, outbox_id).await;
    dispatch_due_intents(&fx.store, PROJECT_ID, Some(transport))
        .await
        .expect("retry the unrecorded delivery after its back-off");

    let received = destination.received_requests().await.expect("the requests");
    assert_eq!(
        received.len(),
        2,
        "the receiver sees the accepted event again"
    );
    assert_eq!(
        received[0].body, received[1].body,
        "retries preserve the canonical event"
    );
    assert_eq!(
        outbox_row(&fx, outbox_id).await,
        ("delivered".to_owned(), 2, None, None),
        "the retry records delivery as the second attempt"
    );
}

/// The arrival-window offering and the window it serves, added to the test
/// policy. Both are only in the policies that ask for them: the exact-time
/// fixtures publish no window, so no test pays for supply it never reads.
const WINDOW_OFFERING: &str = "registry-arrivals";
const WINDOW_ID: &str = "morning-arrivals";
/// The window's own revision, deliberately not the policy revision, so a
/// request that sends one where the other belongs is caught rather than
/// accepted by coincidence.
const WINDOW_REVISION: u64 = 3;

/// The test policy with one arrival offering that references the window ID
/// owned by the runtime records.
fn policy_with_window() -> String {
    POLICY.replace(
        "holdPolicy:",
        &format!(
            "  {WINDOW_OFFERING}:\n\
             \x20   service: registry-update\n\
             \x20   label: Counter arrivals\n\
             \x20   mode: arrival-window\n\
             \x20   location: north-counter\n\
             \x20   because: test\n\
             \x20   cancellationCutoffMinutes: 240\n\
             \x20   arrival:\n\
             \x20     window: {WINDOW_ID}\n\
             \x20     leadTimeMinutes: 1\n\
             \x20     horizonDays: 60\n\
             holdPolicy:",
        ),
    )
}

const FOREIGN_WINDOW_OFFERING: &str = "registry-review-arrivals";

fn policy_with_shared_window() -> String {
    policy_with_window().replace(
        "holdPolicy:",
        &format!(
            "  {FOREIGN_WINDOW_OFFERING}:\n\
             \x20   service: registry-review\n\
             \x20   label: Review arrivals\n\
             \x20   mode: arrival-window\n\
             \x20   location: north-counter\n\
             \x20   because: test\n\
             \x20   cancellationCutoffMinutes: 240\n\
             \x20   arrival:\n\
             \x20     window: {WINDOW_ID}\n\
             \x20     leadTimeMinutes: 60\n\
             \x20     horizonDays: 60\n\
             holdPolicy:"
        ),
    )
}

/// A window start about three hours out, stamped to the second, whose
/// two-hour window closes by the 23:30 UTC end of the test opening. Three
/// hours out would run the window past closing for runs between 18:30 and
/// 21:00 UTC, so those runs take the latest start that still closes in time,
/// or the next midnight when that start is too close to now. Every choice stays
/// inside the availability range the window tests query and inside the
/// offering's cancellation cutoff, as three hours does.
fn window_start() -> DateTime<Utc> {
    window_start_at(pinned_now())
}

fn window_start_at(now: DateTime<Utc>) -> DateTime<Utc> {
    let start = (now + TimeDelta::hours(3))
        .with_nanosecond(0)
        .expect("second precision");
    let day = start.date_naive();
    let latest = day
        .and_hms_opt(21, 30, 0)
        .expect("the last start that closes by 23:30")
        .and_utc();
    if start <= latest {
        start
    } else if latest >= now + TimeDelta::minutes(90) {
        latest
    } else {
        day.succ_opt()
            .expect("a following day")
            .and_hms_opt(0, 0, 0)
            .expect("midnight")
            .and_utc()
    }
}

#[test]
fn every_window_start_is_published_listed_and_inside_the_cutoff() {
    let midnight = DateTime::parse_from_rfc3339("2026-09-24T00:00:00.5Z")
        .expect("a fixed day")
        .with_timezone(&Utc);
    for minute in 0..24 * 60 {
        let now = midnight + TimeDelta::minutes(minute);
        let start = window_start_at(now);
        let closing = start
            .date_naive()
            .and_hms_opt(23, 30, 0)
            .expect("the opening end")
            .and_utc();
        assert_eq!(start.nanosecond(), 0, "{now}: {start}");
        assert!(start + TimeDelta::hours(2) <= closing, "{now}: {start}");
        assert!(start >= now + TimeDelta::minutes(60), "{now}: {start}");
        assert!(start < now + TimeDelta::minutes(240), "{now}: {start}");
    }
}

/// The operator records that publish one concrete arrival window.
fn records_with_window(start: DateTime<Utc>) -> BookingFacts {
    let mut facts = records_without(&[]);
    facts.windows.push(PublishedWindow {
        id: WINDOW_ID.to_owned(),
        revision: WINDOW_REVISION,
        offering: WINDOW_OFFERING.to_owned(),
        location: "north-counter".to_owned(),
        start,
        end: start + TimeDelta::hours(2),
        units: 2,
        units_policy: RequiredUnitsPolicy::Fixed {
            units: 1,
            because: "test".to_owned(),
        },
        subquotas: vec![WindowSubquota {
            id: "assisted-quota".to_owned(),
            channel: Channel::Assisted,
            units: 1,
            because: "test".to_owned(),
        }],
        leftover: None,
        staffing: None,
        resources: Vec::new(),
        because: "test".to_owned(),
    });
    facts
}

async fn fixture_with_window(start: DateTime<Utc>) -> Fixture {
    fixture_with_window_records(records_with_window(start)).await
}

async fn fixture_with_window_records(facts: BookingFacts) -> Fixture {
    let fx = fixture_publishing(
        &policy_with_window(),
        &["north-counter".to_owned(), "two-counter".to_owned()],
    )
    .await;
    fx.owner
        .replace_facts(PROJECT_ID, &facts)
        .await
        .expect("publish the window records");
    fx
}

/// One direct-create body admitting an arrival on the window, on `channel`
/// when it names one.
fn arrival(fx: &Fixture, start: DateTime<Utc>, channel: Option<&str>) -> Value {
    json!({"hold": null, "admission": {
        "offering": WINDOW_OFFERING,
        "start": stamp(start),
        "party": {"recipients": 1, "attendees": 1},
        "channel": channel,
        "duplicateKey": null,
        "policyRevision": fx.revision,
        "windowRevision": WINDOW_REVISION,
        "capabilities": [],
        "prerequisites": [],
    }})
}

/// The window entry availability lists for the window offering, if any.
async fn window_entry(fx: &Fixture, from_minutes: i64, to_minutes: i64) -> Option<Value> {
    let (status, page) = fx
        .get(
            &availability_uri(WINDOW_OFFERING, from_minutes, to_minutes),
            &fx.reader,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "availability answers over a window");
    page["items"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|entry| entry["kind"] == "window")
        .cloned()
}

#[tokio::test]
async fn records_replacement_refuses_to_move_a_window_with_standing_commitments() {
    let day = (pinned_now() + TimeDelta::days(2)).date_naive();
    let start = DateTime::<Utc>::from_naive_utc_and_offset(
        day.and_hms_opt(9, 0, 0).expect("a morning instant"),
        Utc,
    );
    let fx = fixture_with_window(start).await;
    let (status, appointment) = fx
        .post(
            "/v1/appointments",
            &fx.agent,
            "window-publication-standing",
            arrival(&fx, start, None),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{appointment}");

    let mut moved = records_with_window(start);
    moved.windows[0].start += TimeDelta::days(1);
    moved.windows[0].end += TimeDelta::days(1);
    let refusal = fx
        .owner
        .replace_facts(PROJECT_ID, &moved)
        .await
        .expect_err("a moved window cannot strand a standing appointment");
    assert!(refusal.to_string().contains(WINDOW_ID), "{refusal}");
}

/// A pool that staffs a window may not also back an exact-time offering: the
/// two modes lock different anchors, so their capacity transactions never
/// serialize against each other and the ledger cannot see that it sold the
/// same people twice. The authoring check refuses that combination against a
/// policy file, offline. The database write is the other place it has to
/// hold, because an operator reaching `replace_facts` never passed the file
/// through that tool.
#[tokio::test]
async fn records_replacement_refuses_a_window_staffed_by_an_exact_time_pool() {
    let start = (pinned_now() + TimeDelta::days(2))
        .with_nanosecond(0)
        .expect("second precision");
    let fx = fixture_publishing(
        &policy_with_window(),
        &["north-counter".to_owned(), "two-counter".to_owned()],
    )
    .await;

    let mut shared = records_with_window(start);
    shared.windows[0].staffing = Some(WindowStaffing {
        pool: "north-counter".to_owned(),
        reserved_members: None,
        because: "test".to_owned(),
    });
    let refusal = fx
        .owner
        .replace_facts(PROJECT_ID, &shared)
        .await
        .expect_err("a window may not be staffed by a pool an exact-time offering sells");
    assert!(
        refusal
            .to_string()
            .contains("/windows/0/staffing/pool: booking.records.shared-supply-unpartitioned"),
        "{refusal}"
    );

    let (records, _) = fx
        .store
        .facts()
        .await
        .expect("the records after the refusal");
    assert!(
        records.windows.is_empty(),
        "a refused swap writes no window record"
    );
}

/// A resource pool and a published window anchor their capacity
/// transactions on one row keyed by the identifier, and the two namespaces
/// are authored separately. Sharing an identifier makes the two publish
/// paths write the same row: the records write would abort on the primary
/// key, and the policy write used to skip the anchor silently, leaving the
/// pool serializing against a window row that the next records swap deletes.
/// Both directions are refused by name instead.
/// The window policy with its arrival window renamed to the id the
/// `north-counter` pool anchors.
fn window_on_north_counter() -> BookingPolicy {
    let mut policy = read_policy(&policy_with_window()).expect("the window policy");
    policy
        .offerings
        .iter_mut()
        .find_map(|offering| offering.arrival.as_mut())
        .expect("the arrival offering")
        .window = Some("north-counter".to_owned());
    policy
}

#[tokio::test]
async fn a_supply_identifier_may_not_anchor_both_a_pool_and_a_window() {
    let start = (pinned_now() + TimeDelta::days(2))
        .with_nanosecond(0)
        .expect("second precision");
    // The authoring check refuses a window that shares a pool's id, so the
    // policy is renamed after it is read: the store is the check under test.
    let fx = fixture_publishing_policy(
        window_on_north_counter(),
        &["north-counter".to_owned(), "two-counter".to_owned()],
    )
    .await;

    // A window record taking the identifier a live pool already anchors.
    let mut colliding = records_with_window(start);
    colliding.windows[0].id = "north-counter".to_owned();
    let refusal = fx
        .owner
        .replace_facts(PROJECT_ID, &colliding)
        .await
        .expect_err("a window may not take a pool's supply identifier");
    assert!(
        refusal
            .to_string()
            .contains("/windows/0/id: booking.records.supply-identifier-collision"),
        "{refusal}"
    );

    // The reverse, taken at the anchor row itself: the row is planted here
    // because both writes now refuse to produce one, and the publication
    // that would claim it as a pool is refused rather than skipping the
    // anchor and stranding the offering that needs it.
    begin_current_test_writer(&fx.admin).await;
    fx.admin
        .execute(
            "INSERT INTO scheduling_supply(supply_id, kind) VALUES('south-counter','window')",
            &[],
        )
        .await
        .expect("plant a window anchor the policy will collide with");
    commit_current_test_writer(&fx.admin).await;
    let deployed = fx
        .store
        .booking_meta()
        .await
        .expect("the deployment metadata before the refusal");
    let mut replacement = window_on_north_counter();
    replacement.project.version = "2".to_owned();
    replacement
        .offerings
        .iter_mut()
        .find(|offering| offering.id == "registry-review-45")
        .and_then(|offering| offering.exact_time.as_mut())
        .expect("the idle exact-time offering")
        .pool = "south-counter".to_owned();
    let digest = replacement.policy_digest();
    let refusal = fx
        .owner
        .apply_policy(
            PROJECT_ID,
            &digest,
            &[
                "north-counter".to_owned(),
                "two-counter".to_owned(),
                "south-counter".to_owned(),
            ],
            &replacement,
        )
        .await
        .expect_err("a pool may not take a window's supply identifier");
    assert!(refusal.to_string().contains("south-counter"), "{refusal}");

    let after = fx
        .store
        .booking_meta()
        .await
        .expect("the deployment metadata after the refusal");
    assert_eq!(after, deployed, "a refused publication deploys nothing");
    let anchored: String = fx
        .admin
        .query_one(
            "SELECT kind FROM scheduling_supply WHERE supply_id='south-counter'",
            &[],
        )
        .await
        .expect("read the planted anchor")
        .get(0);
    assert_eq!(anchored, "window", "the standing anchor keeps its kind");
}

/// The same combined invariant, reached from the other side. The deployed
/// records are legal under the deployed policy, and it is the next policy
/// publication that puts an exact-time offering on the pool staffing a
/// standing window. Fixing only one of the two writes leaves this direction
/// open.
#[tokio::test]
async fn policy_publication_refuses_an_exact_time_offering_on_a_deployed_windows_staffing() {
    let start = (pinned_now() + TimeDelta::days(2))
        .with_nanosecond(0)
        .expect("second precision");
    let pools = [
        "north-counter".to_owned(),
        "two-counter".to_owned(),
        "south-counter".to_owned(),
    ];
    let fx = fixture_publishing(&policy_with_window(), &pools).await;

    // No exact-time offering sells `south-counter` under the deployed
    // policy, so staffing the window from it is admissible today.
    let mut staffed = records_with_window(start);
    staffed.pools.push(ResourcePool {
        id: "south-counter".to_owned(),
        members: vec![PoolMember {
            resource_id: "station-3".to_owned(),
            capabilities: Vec::new(),
            available: true,
            capacity_units: 1,
            availability: None,
        }],
    });
    staffed.windows[0].staffing = Some(WindowStaffing {
        pool: "south-counter".to_owned(),
        reserved_members: None,
        because: "test".to_owned(),
    });
    fx.owner
        .replace_facts(PROJECT_ID, &staffed)
        .await
        .expect("a window staffed by a pool no exact-time offering sells");

    let deployed = fx
        .store
        .booking_meta()
        .await
        .expect("the deployment metadata before the refusal");

    let conflicting =
        read_policy(&policy_with_window().replace("pool: two-counter", "pool: south-counter"))
            .expect("a policy moving an idle offering onto the window's staffing");
    let digest = conflicting.policy_digest();
    let refusal = fx
        .owner
        .apply_policy(PROJECT_ID, &digest, &pools, &conflicting)
        .await
        .expect_err("an exact-time offering may not take a standing window's staffing");
    assert!(
        refusal
            .to_string()
            .contains("/windows/0/staffing/pool: booking.records.shared-supply-unpartitioned"),
        "{refusal}"
    );

    let after = fx
        .store
        .booking_meta()
        .await
        .expect("the deployment metadata after the refusal");
    assert_eq!(after, deployed, "a refused publication deploys nothing");
    assert_ne!(
        after.2, digest,
        "the conflicting policy is not the deployed one"
    );
}

#[tokio::test]
async fn changed_window_records_must_advance_the_revision_even_after_removal() {
    let start = (pinned_now() + TimeDelta::days(2))
        .with_nanosecond(0)
        .expect("second precision");
    let fx = fixture_with_window(start).await;
    let (initial, facts_revision) = fx.store.facts().await.expect("the initial records");

    let mut changed = records_with_window(start);
    changed.windows[0].end += TimeDelta::minutes(30);
    for proposed_revision in [WINDOW_REVISION, WINDOW_REVISION - 1] {
        changed.windows[0].revision = proposed_revision;
        let refusal = fx
            .owner
            .replace_facts(PROJECT_ID, &changed)
            .await
            .expect_err("changed terms must advance their public revision");
        assert!(matches!(
            refusal,
            StoreError::WindowRevision {
                current: WINDOW_REVISION,
                proposed,
                ..
            } if proposed == proposed_revision
        ));
    }
    let (after_refusals, after_refusal_revision) = fx
        .store
        .facts()
        .await
        .expect("the refused records roll back");
    assert_eq!(after_refusals, initial);
    assert_eq!(after_refusal_revision, facts_revision);

    changed.windows[0].revision = WINDOW_REVISION + 1;
    fx.owner
        .replace_facts(PROJECT_ID, &changed)
        .await
        .expect("an advanced revision accepts changed terms");
    fx.owner
        .replace_facts(PROJECT_ID, &records_without(&[]))
        .await
        .expect("the idle window may be removed");
    let (_, removed_revision) = fx.store.facts().await.expect("the removed records");

    let mut republished = changed.clone();
    republished.windows[0].end += TimeDelta::minutes(30);
    for proposed_revision in [WINDOW_REVISION + 1, WINDOW_REVISION] {
        republished.windows[0].revision = proposed_revision;
        let refusal = fx
            .owner
            .replace_facts(PROJECT_ID, &republished)
            .await
            .expect_err("removal does not erase the revision high-water mark");
        assert!(matches!(
            refusal,
            StoreError::WindowRevision {
                current,
                proposed,
                ..
            } if current == WINDOW_REVISION + 1 && proposed == proposed_revision
        ));
    }
    let (still_removed, after_republish_refusal) = fx
        .store
        .facts()
        .await
        .expect("the refused republication rolls back");
    assert!(still_removed.windows.is_empty());
    assert_eq!(after_republish_refusal, removed_revision);

    republished.windows[0].revision = WINDOW_REVISION + 2;
    fx.owner
        .replace_facts(PROJECT_ID, &republished)
        .await
        .expect("an advanced revision may republish the identifier");
    fx.owner
        .replace_facts(PROJECT_ID, &republished)
        .await
        .expect("an exact unchanged reapply remains accepted");
}

/// Write one window record and its supply anchor straight into the tables,
/// underneath `replace_facts` and the invariants it holds. A record that
/// contradicts the deployed policy cannot be written through the store any
/// more, so this is how a test still reaches the shape an older runtime, or
/// a hand-edited table, can leave behind.
async fn plant_window(fx: &Fixture, window: &PublishedWindow) {
    let record = serde_json::to_value(window).expect("a serializable window record");
    begin_current_test_writer(&fx.admin).await;
    fx.admin
        .execute(
            "INSERT INTO scheduling_windows(window_id, window_record) VALUES($1,$2) \
             ON CONFLICT(window_id) DO UPDATE SET window_record=EXCLUDED.window_record",
            &[&window.id, &record],
        )
        .await
        .expect("plant the window record");
    fx.admin
        .execute(
            "INSERT INTO scheduling_supply(supply_id, kind) VALUES($1,'window') \
             ON CONFLICT(supply_id) DO NOTHING",
            &[&window.id],
        )
        .await
        .expect("plant the window's supply anchor");
    commit_current_test_writer(&fx.admin).await;
}

/// The per-admission check is defense in depth, not the only defense: both
/// database writes refuse to produce a window record that contradicts the
/// policy governing it. The records here are planted underneath those
/// writes, so a deployment that carries such a pair from anywhere else still
/// refuses every admission on it rather than committing capacity it cannot
/// account for.
#[tokio::test]
async fn a_window_record_must_belong_to_the_authorized_offering_and_location() {
    let start = window_start();
    let fx = fixture_publishing(
        &policy_with_shared_window(),
        &["north-counter".to_owned(), "two-counter".to_owned()],
    )
    .await;
    plant_window(&fx, &records_with_window(start).windows[0]).await;
    let caller = agent_token_for_service("registry-review");
    let mut request = arrival(&fx, start, None);
    request["admission"]["offering"] = json!(FOREIGN_WINDOW_OFFERING);

    let (status, problem) = fx
        .post(
            "/v1/appointments",
            &caller,
            "foreign-window-offering",
            request.clone(),
        )
        .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{problem}");
    assert_eq!(problem["code"], "service.unavailable");

    let mut wrong_location = records_with_window(start);
    wrong_location.windows[0].revision = WINDOW_REVISION + 1;
    wrong_location.windows[0].offering = FOREIGN_WINDOW_OFFERING.to_owned();
    wrong_location.windows[0].location = "two-counter".to_owned();
    plant_window(&fx, &wrong_location.windows[0]).await;
    request["admission"]["windowRevision"] = json!(WINDOW_REVISION + 1);
    let (status, problem) = fx
        .post(
            "/v1/appointments",
            &caller,
            "foreign-window-location",
            request,
        )
        .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{problem}");
    assert_eq!(problem["code"], "service.unavailable");

    let claims: i64 = fx
        .admin
        .query_one("SELECT count(*) FROM scheduling_claims", &[])
        .await
        .expect("count the claims")
        .get(0);
    assert_eq!(claims, 0, "misbound records never reach a commitment");
}

#[tokio::test]
async fn a_location_closure_hides_and_refuses_an_arrival_window() {
    let day = (pinned_now() + TimeDelta::days(2)).date_naive();
    let start = DateTime::<Utc>::from_naive_utc_and_offset(
        day.and_hms_opt(9, 0, 0).expect("a morning instant"),
        Utc,
    );
    let fx = fixture_with_window(start).await;
    let mut facts = records_with_window(start);
    facts.exceptions.push(CalendarExceptionRecord {
        id: "counter-closure".to_owned(),
        location: "north-counter".to_owned(),
        kind: ExceptionRecordKind::Closure,
        date: day.to_string(),
        start_time: "08:00".to_owned(),
        end_time: "12:00".to_owned(),
        reopens: None,
        authority: None,
    });
    fx.owner
        .replace_facts(PROJECT_ID, &facts)
        .await
        .expect("apply the location closure");

    assert!(
        window_entry(&fx, 60, 4_000).await.is_none(),
        "a closed window is not published as availability"
    );
    let (status, refused) = fx
        .post(
            "/v1/appointments",
            &fx.agent,
            "arrival-closed",
            arrival(&fx, start, None),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{refused}");
    assert_eq!(refused["code"], "location.closed");
}

#[tokio::test]
async fn policy_publication_refuses_to_remove_an_offering_with_a_live_appointment() {
    let fx = fixture().await;
    let (appointment_id, revision) = booked(&fx, 300, 440, "retained-offering-create").await;
    let current = read_policy(POLICY).expect("the current policy");
    let mut replacement = current.clone();
    replacement.project.version = "2".to_owned();
    replacement
        .offerings
        .retain(|offering| offering.id != OFFERING);
    let digest = replacement.policy_digest();
    let mut pool_ids: Vec<String> = replacement
        .offerings
        .iter()
        .filter_map(|offering| offering.exact_time.as_ref().map(|exact| exact.pool.clone()))
        .collect();
    pool_ids.sort();
    pool_ids.dedup();

    let refusal = fx
        .owner
        .apply_policy(PROJECT_ID, &digest, &pool_ids, &replacement)
        .await
        .expect_err("a live appointment keeps its offering operable");
    assert!(refusal.to_string().contains(OFFERING), "{refusal}");

    let (status, cancelled) = fx
        .post(
            &format!("/v1/appointments/{appointment_id}/cancel"),
            &fx.agent,
            "retained-offering-cancel",
            json!({"observedRevision": revision, "reason": null}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{cancelled}");
    assert_eq!(cancelled["state"], "cancelled");
}

/// A second edge over the same deployment, serving `policy` as the current
/// one. Everything else stays the fixture's: the same store, schema, hooks,
/// and audit keying, so a request through it meets the claims the first edge
/// committed.
async fn republished(fx: &Fixture, policy: BookingPolicy, pool_ids: &[String]) -> Router {
    let digest = policy.policy_digest();
    let revision = fx
        .owner
        .apply_policy(PROJECT_ID, &digest, pool_ids, &policy)
        .await
        .expect("republish the booking policy");
    let keying = AuditHashSecret::new(vec![0x42; 32]).expect("the test audit hash secret");
    let service = Arc::new(
        BookingService::new(
            fx.store.clone(),
            policy,
            PROJECT_ID.to_owned(),
            revision,
            digest,
            AuditKeyHasher::Keyed(keying),
            fx.audit.clone(),
            7,
            &authenticator(),
        )
        .with_hooks(fx.hooks.clone()),
    );
    router(HttpState {
        posture: registry_platform_config::PostureReport::new(
            registry_booking::config::DEFAULT_POSTURE,
        ),
        service,
        authenticator: Arc::new(authenticator()),
    })
}

/// An offering stays in the policy while any claim on it is live, and may be
/// retired once every one of them is closed. The receipts those closures wrote
/// outlive the offering, and the retry each receipt exists to serve must still
/// replay its recorded answer rather than read as an outage.
#[tokio::test]
async fn a_retry_replays_its_receipt_after_its_offering_leaves_the_policy() {
    let fx = fixture().await;
    let (appointment_id, revision) = booked(&fx, 300, 440, "retired-offering-create").await;
    let slot = first_slot(&fx, OFFERING, 600, 740).await;
    let (status, hold) = fx
        .post(
            "/v1/holds",
            &fx.agent,
            "retired-offering-hold",
            admission(&fx, OFFERING, slot),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{hold}");
    let hold_id = hold["holdId"].as_str().expect("a hold id").to_owned();

    let (status, _) = fx.delete(&format!("/v1/holds/{hold_id}"), &fx.agent).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let cancellation = json!({"observedRevision": revision, "reason": null});
    let (status, cancelled) = fx
        .post(
            &format!("/v1/appointments/{appointment_id}/cancel"),
            &fx.agent,
            "retired-offering-cancel",
            cancellation.clone(),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{cancelled}");

    let mut replacement = read_policy(POLICY).expect("the current policy");
    replacement.project.version = "2".to_owned();
    replacement
        .offerings
        .retain(|offering| offering.id != OFFERING);
    let retired = republished(
        &fx,
        replacement,
        &["north-counter".to_owned(), "two-counter".to_owned()],
    )
    .await;

    let (status, replayed) = send(
        retired.clone(),
        "DELETE".to_owned(),
        format!("/v1/holds/{hold_id}"),
        fx.agent.clone(),
        None,
        None,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::NO_CONTENT,
        "the release replays its receipt: {replayed}"
    );

    let (status, replayed) = send(
        retired,
        "POST".to_owned(),
        format!("/v1/appointments/{appointment_id}/cancel"),
        fx.agent.clone(),
        Some("retired-offering-cancel".to_owned()),
        Some(cancellation),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "the cancellation replays its receipt: {replayed}"
    );
    assert_eq!(replayed["state"], "cancelled");
    assert_eq!(replayed["appointmentId"], appointment_id);
}

/// The same retry, from the other side of publication. Retirement is not the
/// only change a closed claim outlives: once nothing on an offering is live,
/// publication may also keep its identifier and change the service or the
/// location it is sold under, because only a live claim pins those. The
/// receipt a closed claim carries was authorized against the offering as it
/// stood when the claim was committed, so its retry has to be judged the same
/// way. Reading the live policy instead would refuse a caller holding the very
/// grant that committed the claim, and would let a grant over the offering's
/// new service reach a receipt written under the old one.
#[tokio::test]
async fn a_retry_replays_its_receipt_after_its_offering_changes_service() {
    let fx = fixture().await;
    let (appointment_id, revision) = booked(&fx, 300, 440, "moved-offering-create").await;
    let slot = first_slot(&fx, OFFERING, 600, 740).await;
    let (status, hold) = fx
        .post(
            "/v1/holds",
            &fx.agent,
            "moved-offering-hold",
            admission(&fx, OFFERING, slot),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{hold}");
    let hold_id = hold["holdId"].as_str().expect("a hold id").to_owned();

    let (status, _) = fx.delete(&format!("/v1/holds/{hold_id}"), &fx.agent).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let cancellation = json!({"observedRevision": revision, "reason": null});
    let (status, cancelled) = fx
        .post(
            &format!("/v1/appointments/{appointment_id}/cancel"),
            &fx.agent,
            "moved-offering-cancel",
            cancellation.clone(),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{cancelled}");

    // The booking agent holds every action over registry-update and
    // appointment.create alone over registry-review, so an offering that
    // changes service leaves the grant which committed both of these claims
    // unable to close either one again.
    let mut replacement = read_policy(POLICY).expect("the current policy");
    replacement.project.version = "2".to_owned();
    replacement
        .offerings
        .iter_mut()
        .find(|offering| offering.id == OFFERING)
        .expect("the exact-time offering")
        .service = "registry-review".to_owned();
    let moved = republished(
        &fx,
        replacement,
        &["north-counter".to_owned(), "two-counter".to_owned()],
    )
    .await;

    let (status, replayed) = send(
        moved.clone(),
        "DELETE".to_owned(),
        format!("/v1/holds/{hold_id}"),
        fx.agent.clone(),
        None,
        None,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::NO_CONTENT,
        "the release replays its receipt: {replayed}"
    );

    let (status, replayed) = send(
        moved,
        "POST".to_owned(),
        format!("/v1/appointments/{appointment_id}/cancel"),
        fx.agent.clone(),
        Some("moved-offering-cancel".to_owned()),
        Some(cancellation),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "the cancellation replays its receipt: {replayed}"
    );
    assert_eq!(replayed["state"], "cancelled");
    assert_eq!(replayed["appointmentId"], appointment_id);
}

/// Every row the commitment ledger holds, table by table, in one reading, so
/// a request can be shown to have left all of them exactly as it found them.
async fn ledger_contents(fx: &Fixture) -> Vec<(&'static str, Value)> {
    let mut contents = Vec::new();
    for table in [
        "scheduling_claims",
        "scheduling_claim_allocations",
        "scheduling_history",
        "scheduling_outbox",
        "scheduling_attempts",
    ] {
        let rows: Value = fx
            .admin
            .query_one(
                &format!(
                    "SELECT coalesce(jsonb_agg(to_jsonb(t) ORDER BY to_jsonb(t)::text), \
                     '[]'::jsonb) FROM {table} t"
                ),
                &[],
            )
            .await
            .unwrap_or_else(|_| panic!("read {table}"))
            .get(0);
        contents.push((table, rows));
    }
    contents
}

/// A third change a closed claim outlives: once the booking a window hold
/// confirmed into is cancelled and the window leaves the records, nothing on
/// the arrival offering is live, and publication may serve the same
/// identifier as exact time. The consumed window hold carries no allocation
/// rows, so the exact-time confirmation path meets it unallocated. The retry
/// of the original confirmation must replay the receipt it stored, not read
/// the hold as an inconsistent ledger and not place it again.
#[tokio::test]
async fn a_confirmation_replays_its_receipt_after_its_window_offering_turns_exact_time() {
    let day = (pinned_now() + TimeDelta::days(2)).date_naive();
    let start = DateTime::<Utc>::from_naive_utc_and_offset(
        day.and_hms_opt(9, 0, 0).expect("a morning instant"),
        Utc,
    );
    let fx = fixture_with_window(start).await;
    let (status, hold) = fx
        .post(
            "/v1/holds",
            &fx.agent,
            "turned-offering-hold",
            arrival(&fx, start, None)["admission"].clone(),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{hold}");
    let hold_id = hold["holdId"].as_str().expect("a hold id").to_owned();

    let confirmation = json!({"hold": hold_id, "admission": null});
    let (status, confirmed) = fx
        .post(
            "/v1/appointments",
            &fx.agent,
            "turned-offering-confirm",
            confirmation.clone(),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{confirmed}");
    let appointment_id = confirmed["appointmentId"]
        .as_str()
        .expect("an appointment id")
        .to_owned();
    let revision = confirmed["revision"].as_u64().expect("a revision");
    let hold_allocations: i64 = fx
        .admin
        .query_one(
            "SELECT count(*) FROM scheduling_claim_allocations WHERE claim_id=$1",
            &[&Uuid::parse_str(&hold_id).expect("a hold UUID")],
        )
        .await
        .expect("count the hold's allocation rows")
        .get(0);
    assert_eq!(
        hold_allocations, 0,
        "a window hold carries no allocation rows"
    );

    let (status, cancelled) = fx
        .post(
            &format!("/v1/appointments/{appointment_id}/cancel"),
            &fx.agent,
            "turned-offering-cancel",
            json!({"observedRevision": revision, "reason": null}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{cancelled}");
    assert_eq!(cancelled["state"], "cancelled");

    fx.owner
        .replace_facts(PROJECT_ID, &records_without(&[]))
        .await
        .expect("the idle window leaves the records");
    let window_policy = policy_with_window();
    let exact_policy = window_policy
        .replace("    mode: arrival-window\n", "    mode: exact-time\n")
        .replace(
            &format!(
                "    arrival:\n      window: {WINDOW_ID}\n      leadTimeMinutes: 1\n      \
                 horizonDays: 60\n"
            ),
            "    exactTime:\n      durationMinutes: 30\n      bufferBeforeMinutes: 0\n      \
             bufferAfterMinutes: 0\n      leadTimeMinutes: 60\n      horizonDays: 60\n      \
             pool: north-counter\n      startIncrementMinutes: 30\n      maximumRecipients: 1\n",
        );
    assert!(
        !exact_policy.contains("arrival-window") && !exact_policy.contains(WINDOW_ID),
        "the arrival offering is served as exact time"
    );
    let mut replacement = read_policy(&exact_policy).expect("the offering as exact time");
    replacement.project.version = "2".to_owned();
    let turned = republished(
        &fx,
        replacement,
        &["north-counter".to_owned(), "two-counter".to_owned()],
    )
    .await;

    let before = ledger_contents(&fx).await;
    let (status, replayed) = send(
        turned,
        "POST".to_owned(),
        "/v1/appointments".to_owned(),
        fx.agent.clone(),
        Some("turned-offering-confirm".to_owned()),
        Some(confirmation),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "the confirmation replays its receipt: {replayed}"
    );
    assert_eq!(replayed, confirmed, "the replay answers the stored receipt");
    assert_eq!(
        ledger_contents(&fx).await,
        before,
        "the replay writes nothing"
    );
}

#[tokio::test]
async fn policy_publication_refuses_to_move_an_active_offering_between_pools() {
    let fx = fixture().await;
    booked(&fx, 300, 440, "retained-offering-pool-create").await;
    let mut replacement = read_policy(POLICY).expect("the current policy");
    replacement.project.version = "2".to_owned();
    replacement
        .offerings
        .iter_mut()
        .find(|offering| offering.id == OFFERING)
        .and_then(|offering| offering.exact_time.as_mut())
        .expect("the exact-time offering")
        .pool = "two-counter".to_owned();
    let digest = replacement.policy_digest();

    let refusal = fx
        .owner
        .apply_policy(
            PROJECT_ID,
            &digest,
            &["north-counter".to_owned(), "two-counter".to_owned()],
            &replacement,
        )
        .await
        .expect_err("an active offering cannot move to different supply");
    assert!(refusal.to_string().contains("supply"), "{refusal}");
}

/// An arrival window is a second admission mode with a ledger of its own: its
/// claims occupy the window rather than a member of a pool, its capacity is
/// counted in units rather than in slots, and a channel subquota is a ceiling
/// inside the window's total. Nothing in the database suite had ever booked
/// one, so none of that was covered against a real ledger.
///
/// The window here carries two units, one of them reserved to the assisted
/// channel. The assisted caller takes that one, the next assisted caller is
/// refused on the subquota while the window still has a unit left, a public
/// caller takes the last unit, and the window then offers nothing.
#[tokio::test]
async fn an_arrival_window_allocates_its_units_and_holds_its_channel_ceiling() {
    // The published interval is stamped to the second, which is the precision
    // every comparison below reads it back at.
    let start = window_start();
    let fx = fixture_with_window(start).await;

    let offered = window_entry(&fx, 60, 300)
        .await
        .expect("the published window is offered");
    assert_eq!(offered["window"], WINDOW_ID);
    assert_eq!(offered["start"], stamp(start));
    assert_eq!(offered["remaining"], 2, "the whole window is unallocated");

    let (status, mismatch) = fx
        .post(
            "/v1/appointments",
            &fx.agent,
            "arrival-wrong-start",
            arrival(&fx, start + TimeDelta::minutes(15), None),
        )
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{mismatch}");
    assert_eq!(mismatch["code"], "schedule.unpublished");

    // The assisted channel holds one of the two units.
    let (status, booked) = fx
        .post(
            "/v1/appointments",
            &fx.agent,
            "arrival-assisted",
            arrival(&fx, start, Some("assisted")),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{booked}");
    assert_eq!(booked["start"], stamp(start));
    assert_eq!(booked["end"], stamp(start + TimeDelta::hours(2)));
    // An arrival joins a window, so there is no member to name. The field is
    // the pool member an exact-time booking occupies, and the ledger's one
    // supply column must not be reported through it as if it were one.
    assert!(
        booked["resource"].is_null(),
        "an arrival names no resource: {booked}"
    );

    // The window still has a unit, but the assisted subquota does not, so a
    // second assisted arrival is refused on the ceiling inside the total.
    let (status, refused) = fx
        .post(
            "/v1/appointments",
            &fx.agent,
            "arrival-assisted-again",
            arrival(&fx, start, Some("assisted")),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{refused}");
    assert_eq!(refused["code"], "capacity.exhausted");
    assert_eq!(
        window_entry(&fx, 60, 300).await.expect("still offered")["remaining"],
        1,
        "the window's own total is what availability reports"
    );

    // The same unit the assisted caller could not have is free to a public
    // one, and it is the window's last.
    let (status, last) = fx
        .post(
            "/v1/appointments",
            &fx.agent,
            "arrival-public",
            arrival(&fx, start, Some("public")),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{last}");
    let (status, exhausted) = fx
        .post(
            "/v1/appointments",
            &fx.agent,
            "arrival-too-late",
            arrival(&fx, start, None),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{exhausted}");
    assert_eq!(exhausted["code"], "capacity.exhausted");
    assert!(
        window_entry(&fx, 60, 300).await.is_none(),
        "a window with no units left is not offered"
    );

    // A window claim occupies the window, not a member of a pool. The ledger
    // holds both in one `supply_id` column, which carries the resource an
    // exact-time claim books and the window an arrival claim joins, so the
    // column means two things and only the claim's offering says which.
    let occupied: Vec<(String, Option<String>)> = fx
        .admin
        .query(
            "SELECT supply_id, channel FROM scheduling_claims \
             WHERE state='active' AND offering=$1 ORDER BY created_at",
            &[&WINDOW_OFFERING],
        )
        .await
        .expect("read the window's claims")
        .iter()
        .map(|row| (row.get(0), row.get(1)))
        .collect();
    assert_eq!(
        occupied,
        vec![
            (WINDOW_ID.to_owned(), Some("assisted".to_owned())),
            (WINDOW_ID.to_owned(), Some("public".to_owned())),
        ],
        "both arrivals occupy the window itself, each under its own channel"
    );

    // The window revision is the caller's agreement about the window, and a
    // stale one is refused whatever the policy revision says.
    let mut stale = arrival(&fx, start, None);
    stale["admission"]["windowRevision"] = json!(WINDOW_REVISION - 1);
    let (status, mismatch) = fx
        .post("/v1/appointments", &fx.agent, "arrival-stale", stale)
        .await;
    assert_eq!(status, StatusCode::PRECONDITION_FAILED, "{mismatch}");
    assert_eq!(mismatch["code"], "revision.mismatch");
}

#[tokio::test]
async fn an_arrival_reschedule_persists_its_new_units_and_channel() {
    let start = window_start();
    let mut facts = records_with_window(start);
    facts.windows[0].units = 6;
    facts.windows[0].units_policy = RequiredUnitsPolicy::PerRecipient {
        per_recipient: 1,
        because: "test".to_owned(),
    };
    let fx = fixture_with_window_records(facts).await;

    let (status, appointment) = fx
        .post(
            "/v1/appointments",
            &fx.agent,
            "arrival-resize-create",
            arrival(&fx, start, Some("assisted")),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{appointment}");
    assert_eq!(appointment["units"], 1);
    assert_eq!(appointment["channel"], "assisted");
    let appointment_id = appointment["appointmentId"]
        .as_str()
        .expect("an appointment identifier");
    let observed_revision = appointment["revision"]
        .as_u64()
        .expect("an appointment revision");

    let mut moved_admission = arrival(&fx, start, Some("public"))["admission"].clone();
    moved_admission["party"] = json!({"recipients": 5, "attendees": 5});
    let (status, moved) = fx
        .post(
            &format!("/v1/appointments/{appointment_id}/reschedule"),
            &fx.agent,
            "arrival-resize-move",
            json!({
                "observedRevision": observed_revision,
                "admission": moved_admission,
            }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{moved}");
    assert_eq!(moved["units"], 5);
    assert_eq!(moved["channel"], "public");

    let stored = fx
        .admin
        .query_one(
            "SELECT units, channel FROM scheduling_claims WHERE claim_id=$1",
            &[&Uuid::parse_str(appointment_id).expect("a stored appointment identifier")],
        )
        .await
        .expect("read the rescheduled allocation");
    assert_eq!(stored.get::<_, i32>(0), 5);
    assert_eq!(
        stored.get::<_, Option<String>>(1).as_deref(),
        Some("public")
    );

    // Moving out of the assisted channel frees that subquota, while the five
    // recalculated units leave exactly one unit in the window's total.
    let (status, last) = fx
        .post(
            "/v1/appointments",
            &fx.agent,
            "arrival-resize-last-unit",
            arrival(&fx, start, Some("assisted")),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{last}");
    assert_eq!(last["channel"], "assisted");
    assert!(
        window_entry(&fx, 60, 300).await.is_none(),
        "the resized appointment and final assisted unit exhaust the window"
    );

    let (status, refusal) = fx
        .post(
            "/v1/appointments",
            &fx.agent,
            "arrival-resize-over-capacity",
            arrival(&fx, start, Some("public")),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{refusal}");
    assert_eq!(refusal["code"], "capacity.exhausted");
}

// ---------------------------------------------------------------------------
// Concurrency and ownership regressions
// ---------------------------------------------------------------------------

/// COR-3. Two lifecycle writers that accepted the same observed revision
/// must not both commit. The observed revision and the active state guard
/// the UPDATE itself, so one transition lands and the losing writer's whole
/// transaction rolls back behind a revision mismatch, whatever order the
/// two arrive in.
#[tokio::test]
async fn competing_cancellations_commit_exactly_one_transition() {
    let fx = fixture().await;
    let (appointment, revision) = booked(&fx, 300, 440, "race-cancel").await;
    let cancel = |key: &'static str| {
        let http = fx.http.clone();
        let token = fx.agent.clone();
        let uri = format!("/v1/appointments/{appointment}/cancel");
        let body = json!({"observedRevision": revision, "reason": null});
        tokio::spawn(async move {
            send(
                http,
                "POST".into(),
                uri,
                token,
                Some(key.into()),
                Some(body),
            )
            .await
        })
    };
    let (first, second) = tokio::join!(cancel("race-cancel-a"), cancel("race-cancel-b"));
    let mut answers = [
        first.expect("the first cancel answered"),
        second.expect("the second cancel answered"),
    ];
    answers.sort_by_key(|(status, _)| *status);
    assert_eq!(
        answers[0].0,
        StatusCode::OK,
        "exactly one writer wins: {}",
        answers[0].1
    );
    // The loser is refused whichever way it met the moved claim: a
    // revision.mismatch when its fenced write lost the race, or a
    // hold.released when its read landed after the winner committed. Both
    // are coherent refusals of a superseded observation.
    assert!(
        answers[1].0 == StatusCode::PRECONDITION_FAILED || answers[1].0 == StatusCode::CONFLICT,
        "exactly one writer loses: {}",
        answers[1].1
    );
    assert!(answers[1].0.is_client_error());
    // The ledger carries one coherent transition: one lifecycle event, one
    // cancellation intent, and the revision the winner wrote.
    let claim_id = Uuid::parse_str(&appointment).expect("a claim identifier");
    let counts = fx
        .admin
        .query_one(
            "SELECT \
                (SELECT count(*) FROM scheduling_history WHERE claim_id=$1 AND revision=2), \
                (SELECT count(*) FROM scheduling_outbox WHERE claim_id=$1 AND purpose='cancellation'), \
                (SELECT revision FROM scheduling_claims WHERE claim_id=$1)",
            &[&claim_id],
        )
        .await
        .expect("read the committed transition");
    assert_eq!(
        counts.get::<_, i64>(0),
        1,
        "one history event at the next revision"
    );
    assert_eq!(counts.get::<_, i64>(1), 1, "one cancellation intent");
    assert_eq!(
        counts.get::<_, i64>(2),
        2,
        "the revision moved exactly once"
    );
}

/// The same guard coordinates a reschedule against a cancellation: the two
/// writers take different locks, but the claim row's own predicate decides,
/// and the response the caller keeps is the one that actually landed.
#[tokio::test]
async fn a_reschedule_and_a_cancellation_commit_exactly_one_transition() {
    let fx = fixture().await;
    let (appointment, revision) = booked(&fx, 300, 440, "race-mixed").await;
    let other = first_slot(&fx, OFFERING, 480, 620).await;
    let reschedule = {
        let http = fx.http.clone();
        let token = fx.agent.clone();
        let uri = format!("/v1/appointments/{appointment}/reschedule");
        let body = json!({
            "observedRevision": revision,
            "admission": admission(&fx, OFFERING, other),
        });
        tokio::spawn(async move {
            send(
                http,
                "POST".into(),
                uri,
                token,
                Some("race-mixed-move".into()),
                Some(body),
            )
            .await
        })
    };
    let cancel = {
        let http = fx.http.clone();
        let token = fx.agent.clone();
        let uri = format!("/v1/appointments/{appointment}/cancel");
        let body = json!({"observedRevision": revision, "reason": null});
        tokio::spawn(async move {
            send(
                http,
                "POST".into(),
                uri,
                token,
                Some("race-mixed-cancel".into()),
                Some(body),
            )
            .await
        })
    };
    let (moved, cancelled) = tokio::join!(reschedule, cancel);
    let moved = moved.expect("the reschedule answered");
    let cancelled = cancelled.expect("the cancel answered");
    let successes = usize::from(moved.0.is_success()) + usize::from(cancelled.0.is_success());
    assert_eq!(
        successes, 1,
        "exactly one transition commits: {moved:?} {cancelled:?}"
    );
    // Whichever won, the appointment's stored state and its history agree,
    // and no two history events share a revision.
    let claim_id = Uuid::parse_str(&appointment).expect("a claim identifier");
    let duplicates = fx
        .admin
        .query_one(
            "SELECT count(*) FROM (SELECT revision FROM scheduling_history \
             WHERE claim_id=$1 GROUP BY revision HAVING count(*) > 1) AS doubled",
            &[&claim_id],
        )
        .await
        .expect("read the history revisions");
    assert_eq!(
        duplicates.get::<_, i64>(0),
        0,
        "no two history events share a revision"
    );
}

#[tokio::test]
async fn configured_task_status_is_fresh_for_a_capacity_commit_and_its_replay() {
    let response = ResponseTemplate::new(200)
        .set_body_json(json!({"active": true, "grant": exact_task_status_grant()}));
    let (authority, status) = activated_task_status(response).await;
    let fx = fixture_with_task_status(status).await;
    let slot = first_slot(&fx, OFFERING, 90, 200).await;
    let body = json!({"hold": null, "admission": admission(&fx, OFFERING, slot)});
    let (first_status, first) = fx
        .post("/v1/appointments", &fx.agent, "status-replay", body.clone())
        .await;
    assert_eq!(first_status, StatusCode::CREATED, "{first}");
    let (replay_status, replay) = fx
        .post("/v1/appointments", &fx.agent, "status-replay", body)
        .await;
    assert_eq!(replay_status, StatusCode::CREATED, "{replay}");
    assert_eq!(replay["appointmentId"], first["appointmentId"]);
    let other = first_slot(&fx, OFFERING, 300, 440).await;
    let (unbound_status, unbound_problem) = fx
        .post(
            "/v1/appointments",
            &agent_token_without_status_binding(),
            "configured-requires-binding",
            json!({"hold": null, "admission": admission(&fx, OFFERING, other)}),
        )
        .await;
    assert_eq!(unbound_status, StatusCode::FORBIDDEN, "{unbound_problem}");
    let status_calls = authority
        .received_requests()
        .await
        .expect("recorded authority calls")
        .into_iter()
        .filter(|request| request.url.path().ends_with("/status"))
        .count();
    assert_eq!(
        status_calls, 2,
        "the replay checks again and a missing binding never reaches the authority"
    );
    let bookings: i64 = fx
        .admin
        .query_one(
            "SELECT count(*) FROM scheduling_claims WHERE kind='booking'",
            &[],
        )
        .await
        .expect("count bookings")
        .get(0);
    assert_eq!(bookings, 1, "the replay does not duplicate capacity");
}

#[tokio::test]
async fn inactive_mismatched_and_unavailable_task_status_commit_no_capacity() {
    for (case, response, expected_status) in [
        (
            "inactive",
            ResponseTemplate::new(200).set_body_json(json!({"active": false})),
            StatusCode::FORBIDDEN,
        ),
        (
            "mismatched",
            ResponseTemplate::new(200).set_body_json({
                let mut grant = exact_task_status_grant();
                grant["bounds"]["permissions"][0]["service"] = json!("another-service");
                json!({"active": true, "grant": grant})
            }),
            StatusCode::FORBIDDEN,
        ),
        (
            "unavailable",
            ResponseTemplate::new(503),
            StatusCode::SERVICE_UNAVAILABLE,
        ),
        (
            "status-service-unauthenticated",
            ResponseTemplate::new(401),
            StatusCode::SERVICE_UNAVAILABLE,
        ),
        (
            "status-service-unauthorized",
            ResponseTemplate::new(403),
            StatusCode::SERVICE_UNAVAILABLE,
        ),
        (
            "grant-concealed-or-missing",
            ResponseTemplate::new(404),
            StatusCode::FORBIDDEN,
        ),
    ] {
        let (_authority, status) = activated_task_status(response).await;
        let fx = fixture_with_task_status(status).await;
        let slot = first_slot(&fx, OFFERING, 90, 200).await;
        let (actual, problem) = fx
            .post(
                "/v1/appointments",
                &fx.agent,
                case,
                json!({"hold": null, "admission": admission(&fx, OFFERING, slot)}),
            )
            .await;
        assert_eq!(actual, expected_status, "{case}: {problem}");
        let bookings: i64 = fx
            .admin
            .query_one(
                "SELECT count(*) FROM scheduling_claims WHERE kind='booking'",
                &[],
            )
            .await
            .expect("count bookings")
            .get(0);
        assert_eq!(bookings, 0, "{case} status commits no capacity");
    }
}

/// Every transactional business effect of a commitment: the claims, their
/// history, the outbox, and the successful attempt receipts. A refusal may add
/// its own refused receipt, which this snapshot leaves out.
const BUSINESS_STATE: &str = "SELECT jsonb_build_array( \
    (SELECT jsonb_agg(to_jsonb(c) ORDER BY claim_id) FROM scheduling_claims c), \
    (SELECT jsonb_agg(to_jsonb(h) ORDER BY event_id) FROM scheduling_history h), \
    (SELECT jsonb_agg(to_jsonb(o) ORDER BY outbox_id) FROM scheduling_outbox o), \
    (SELECT count(*) FROM scheduling_attempts WHERE status_code BETWEEN 200 AND 299))";

const TASK_STATUS_PATH: &str = "/v1/task-grants/11111111-1111-4111-8111-111111111111/status";

async fn task_status_calls(authority: &MockServer) -> usize {
    authority
        .received_requests()
        .await
        .expect("recorded authority calls")
        .into_iter()
        .filter(|request| request.url.path().ends_with("/status"))
        .count()
}

/// SEC-03. Each capacity mutation asks the listed authority before its
/// transaction opens: an inactive answer refuses it with
/// `operation.not-authorized`, an unavailable authority with
/// `service.unavailable`, and neither changes a claim, its history, the
/// outbox, or a successful receipt.
#[tokio::test]
async fn inactive_and_unavailable_task_status_refuse_every_mutation_without_changing_capacity() {
    for (answer, response, expected_status, expected_code) in [
        (
            "inactive",
            ResponseTemplate::new(200).set_body_json(json!({"active": false})),
            StatusCode::FORBIDDEN,
            "operation.not-authorized",
        ),
        (
            "unavailable",
            ResponseTemplate::new(503),
            StatusCode::SERVICE_UNAVAILABLE,
            "service.unavailable",
        ),
    ] {
        for operation in ["hold", "release", "confirm", "reschedule", "cancel"] {
            let case = format!("{operation} with {answer} status");
            let (authority, status) = activated_task_status(response.clone()).await;
            // The commitment that sets the case up sees an active answer; the
            // mutation under test sees the case's answer.
            let setup_calls: usize = if operation == "hold" { 0 } else { 1 };
            if setup_calls > 0 {
                Mock::given(method("GET"))
                    .and(path(TASK_STATUS_PATH))
                    .respond_with(
                        ResponseTemplate::new(200).set_body_json(
                            json!({"active": true, "grant": exact_task_status_grant()}),
                        ),
                    )
                    .up_to_n_times(1)
                    .with_priority(1)
                    .mount(&authority)
                    .await;
            }
            let fx = fixture_with_task_status(status).await;
            let slot = first_slot(&fx, OFFERING, 480, 620).await;
            let (verb, uri, body) = match operation {
                "hold" => (
                    "POST",
                    "/v1/holds".to_owned(),
                    Some(admission(&fx, OFFERING, slot)),
                ),
                "confirm" | "release" => {
                    let (created, hold) = fx
                        .post(
                            "/v1/holds",
                            &fx.agent,
                            "setup",
                            admission(&fx, OFFERING, slot),
                        )
                        .await;
                    assert_eq!(created, StatusCode::CREATED, "{case}: {hold}");
                    let id = hold["holdId"].as_str().expect("a hold identifier");
                    if operation == "confirm" {
                        (
                            "POST",
                            "/v1/appointments".to_owned(),
                            Some(json!({"hold": id, "admission": null})),
                        )
                    } else {
                        ("DELETE", format!("/v1/holds/{id}"), None)
                    }
                }
                "reschedule" | "cancel" => {
                    let (id, revision) = booked(&fx, 300, 440, "setup").await;
                    if operation == "reschedule" {
                        (
                            "POST",
                            format!("/v1/appointments/{id}/reschedule"),
                            Some(json!({
                                "observedRevision": revision,
                                "admission": admission(&fx, OFFERING, slot),
                            })),
                        )
                    } else {
                        (
                            "POST",
                            format!("/v1/appointments/{id}/cancel"),
                            Some(json!({"observedRevision": revision, "reason": null})),
                        )
                    }
                }
                _ => unreachable!(),
            };
            let before: Value = fx
                .admin
                .query_one(BUSINESS_STATE, &[])
                .await
                .expect("snapshot before the mutation")
                .get(0);
            let (actual, problem) = fx
                .request(verb, &uri, &fx.agent, Some("status-refused"), body)
                .await;
            assert_eq!(actual, expected_status, "{case}: {problem}");
            assert_eq!(problem["code"], expected_code, "{case}");
            assert_eq!(
                task_status_calls(&authority).await,
                setup_calls + 1,
                "{case}: the mutation asked the authority once"
            );
            let after: Value = fx
                .admin
                .query_one(BUSINESS_STATE, &[])
                .await
                .expect("snapshot after the refusal")
                .get(0);
            assert_eq!(after, before, "{case} changes no capacity");
        }
    }
}

/// A grant signed by a source issuer the listed authorities do not name.
fn agent_token_from_source(source_issuer: &str) -> String {
    let mut grant = grant_claims();
    grant["registry_grant_source_issuer"] = json!(source_issuer);
    let mut claims = json!({
        "sub": "principal-agent",
        "azp": CLIENT,
        "registry_scopes": "booking-read booking-explain",
        "registry_actor_kind": "service",
    });
    claims
        .as_object_mut()
        .expect("claims are an object")
        .extend(
            grant
                .as_object()
                .expect("grant claims are an object")
                .iter()
                .map(|(key, value)| (key.clone(), value.clone())),
        );
    token(claims)
}

/// SEC-03. Listed authorities are authoritative for every source. A grant
/// from a source none of them names is refused with
/// `operation.not-authorized` without a status call, although its ten
/// minutes left would pass the offline path, which books the same grant.
#[tokio::test]
async fn an_unlisted_source_is_refused_and_never_reaches_the_offline_path() {
    let unlisted = agent_token_from_source("https://other-authority.test");
    let (authority, status) = activated_task_status(
        ResponseTemplate::new(200)
            .set_body_json(json!({"active": true, "grant": exact_task_status_grant()})),
    )
    .await;
    let fx = fixture_with_task_status(status).await;
    let slot = first_slot(&fx, OFFERING, 90, 200).await;
    let body = json!({"hold": null, "admission": admission(&fx, OFFERING, slot)});
    let before: Value = fx
        .admin
        .query_one(BUSINESS_STATE, &[])
        .await
        .expect("snapshot before the commitment")
        .get(0);
    let (refused, problem) = fx
        .post(
            "/v1/appointments",
            &unlisted,
            "unlisted-source",
            body.clone(),
        )
        .await;
    assert_eq!(refused, StatusCode::FORBIDDEN, "{problem}");
    assert_eq!(problem["code"], "operation.not-authorized");
    assert_eq!(
        task_status_calls(&authority).await,
        0,
        "an unlisted source never reaches an authority"
    );
    let after: Value = fx
        .admin
        .query_one(BUSINESS_STATE, &[])
        .await
        .expect("snapshot after the refusal")
        .get(0);
    assert_eq!(after, before, "the refusal changes no capacity");

    let offline = fixture().await;
    let slot = first_slot(&offline, OFFERING, 90, 200).await;
    let (booked, appointment) = offline
        .post(
            "/v1/appointments",
            &unlisted,
            "unlisted-source-offline",
            json!({"hold": null, "admission": admission(&offline, OFFERING, slot)}),
        )
        .await;
    assert_eq!(
        booked,
        StatusCode::CREATED,
        "the same grant books on the offline path: {appointment}"
    );
}

/// SEC-03. On the offline path that `unchecked-final-fifteen-minutes`
/// selects, a grant with one second more than fifteen minutes left is refused
/// with `grant.lifetime-too-long` and one with exactly fifteen minutes left
/// books. The new answer follows the bounds check: a caller with no grant, or
/// whose grant does not cover the offering, still gets
/// `operation.not-authorized`.
#[tokio::test]
async fn the_offline_path_accepts_at_most_fifteen_minutes_of_remaining_lifetime() {
    let fx = fixture().await;
    let slot = first_slot(&fx, OFFERING, 90, 200).await;
    let past_the_cap = agent_token_with_grant_exp(pinned_now().timestamp() + 901);
    let (status, problem) = fx
        .post(
            "/v1/appointments",
            &past_the_cap,
            "past-the-cap",
            json!({"hold": null, "admission": admission(&fx, OFFERING, slot)}),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{problem}");
    assert_eq!(problem["code"], "grant.lifetime-too-long");
    // The refusal is audited under the same reason every grant refusal
    // carries, so an audit consumer keyed on it still sees these.
    let journal = audit_by_reason(&fx);
    assert_eq!(
        journal.keys().cloned().collect::<Vec<_>>(),
        vec!["authorization.refused".to_owned()]
    );
    assert_eq!(journal["authorization.refused"]["outcome"], "denied");
    assert_eq!(
        journal["authorization.refused"]["operation"],
        "appointment.create"
    );

    let a_day_left = agent_token_with_grant_exp(pinned_now().timestamp() + 86_400);
    let (status, problem) = fx
        .post(
            "/v1/appointments",
            &a_day_left,
            "a-day-left",
            json!({"hold": null, "admission": admission(&fx, OFFERING, slot)}),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{problem}");
    assert_eq!(problem["code"], "grant.lifetime-too-long");

    let no_grant = token(json!({
        "sub": "principal-agent",
        "azp": CLIENT,
        "registry_scopes": "booking-read booking-explain",
        "registry_actor_kind": "service",
    }));
    let (status, problem) = fx
        .post(
            "/v1/appointments",
            &no_grant,
            "no-grant-order",
            json!({"hold": null, "admission": admission(&fx, OFFERING, slot)}),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{problem}");
    assert_eq!(problem["code"], "operation.not-authorized");

    let mut uncovered = grant_claims();
    uncovered["registry_grant_exp"] = json!(pinned_now().timestamp() + 86_400);
    uncovered["registry_grant_bounds"]["permissions"] = json!([{
        "service": "registry-other",
        "location": "south-counter",
        "actions": ["appointment.create"],
    }]);
    let mut claims = json!({
        "sub": "principal-agent",
        "azp": CLIENT,
        "registry_scopes": "booking-read booking-explain",
        "registry_actor_kind": "service",
    });
    claims
        .as_object_mut()
        .expect("claims are an object")
        .extend(
            uncovered
                .as_object()
                .expect("grant claims are an object")
                .iter()
                .map(|(key, value)| (key.clone(), value.clone())),
        );
    let (status, problem) = fx
        .post(
            "/v1/appointments",
            &token(claims),
            "uncovered-order",
            json!({"hold": null, "admission": admission(&fx, OFFERING, slot)}),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{problem}");
    assert_eq!(problem["code"], "operation.not-authorized");

    let at_the_cap = agent_token_with_grant_exp(pinned_now().timestamp() + 900);
    let (status, booked) = fx
        .post(
            "/v1/appointments",
            &at_the_cap,
            "at-the-cap",
            json!({"hold": null, "admission": admission(&fx, OFFERING, slot)}),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{booked}");
}

/// SEC-03. The task grant is re-checked against a fresh observation of the
/// clock immediately before the final write: a grant that still stands at
/// the door and lapses before the commit books nothing.
#[tokio::test]
async fn a_grant_that_lapses_before_the_commit_never_books() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let fx = fixture().await;
    let slot = first_slot(&fx, OFFERING, 90, 200).await;
    // The request's own now, the edge's first observation of the clock, is
    // still inside the test token's grant; every later observation, the
    // re-check immediately before the write among them, sits past it.
    let door = pinned_now();
    let observations = Arc::new(AtomicUsize::new(0));
    let observed = observations.clone();
    fx.store.pin_clock(Arc::new(move || {
        if observed.fetch_add(1, Ordering::SeqCst) == 0 {
            door
        } else {
            door + TimeDelta::minutes(20)
        }
    }));
    let (status, problem) = fx
        .post(
            "/v1/appointments",
            &fx.agent,
            "lapsed-grant",
            json!({"hold": null, "admission": admission(&fx, OFFERING, slot)}),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{problem}");
    assert_eq!(problem["code"], "operation.not-authorized");
    let committed = fx
        .admin
        .query_one(
            "SELECT count(*) FROM scheduling_claims WHERE kind='booking'",
            &[],
        )
        .await
        .expect("read the claim ledger");
    assert_eq!(
        committed.get::<_, i64>(0),
        0,
        "a lapsed grant commits nothing"
    );
    assert!(
        observations.load(Ordering::SeqCst) >= 2,
        "the transaction observed the clock again after the door"
    );
}

/// A deferred grant may outlive the exchanged access token that carried it.
/// The capacity transaction uses the earlier deadline, so a request that
/// passed fresh status and then waited on supply cannot commit after that
/// execution credential expires.
#[tokio::test]
async fn a_commitment_blocked_past_its_access_token_deadline_never_books() {
    let fx = fixture().await;
    let slot = first_slot(&fx, OFFERING, 90, 200).await;
    let body = json!({"hold": null, "admission": admission(&fx, OFFERING, slot)});
    let http = fx.http.clone();
    let agent = fx.agent.clone();
    let store = fx.store.clone();
    let mut admin = fx.admin;
    let holder = admin
        .transaction()
        .await
        .expect("the stand-in capacity transaction opens");
    holder
        .execute("SELECT supply_id FROM scheduling_supply FOR UPDATE", &[])
        .await
        .expect("the stand-in holds every supply anchor");
    let holder_pid: i32 = holder
        .query_one("SELECT pg_backend_pid()", &[])
        .await
        .expect("the stand-in backend")
        .get(0);
    let commitment = tokio::spawn(send(
        http,
        "POST".into(),
        "/v1/appointments".into(),
        agent,
        Some("credential-expired-on-lock".into()),
        Some(body),
    ));
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    loop {
        let waiting: i64 = holder
            .query_one(
                "SELECT count(DISTINCT pid) FROM pg_locks WHERE $1=ANY(pg_blocking_pids(pid))",
                &[&holder_pid],
            )
            .await
            .expect("read the waiting commitment")
            .get(0);
        if waiting > 0 {
            break;
        }
        assert!(
            !commitment.is_finished(),
            "the commitment stopped before the lock"
        );
        assert!(
            std::time::Instant::now() < deadline,
            "the commitment never waited on the supply lock"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let after_credential_expiry = pinned_now() + TimeDelta::seconds(301);
    store.pin_clock(Arc::new(move || after_credential_expiry));
    holder.rollback().await.expect("release the capacity lock");
    let (status, problem) = commitment.await.expect("the commitment answers");
    assert_eq!(status, StatusCode::FORBIDDEN, "{problem}");
    assert_eq!(problem["code"], "operation.not-authorized");
    let bookings: i64 = admin
        .query_one(
            "SELECT count(*) FROM scheduling_claims WHERE kind='booking'",
            &[],
        )
        .await
        .expect("count bookings")
        .get(0);
    assert_eq!(
        bookings, 0,
        "the expired execution credential commits nothing"
    );
}

/// Every mutation must roll back its tentative writes when authorization
/// expires after its admission-time check but before the final commit check.
#[tokio::test]
async fn every_mutation_rechecks_expiry_after_its_writes() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    for operation in [
        "hold",
        "create",
        "confirm",
        "release",
        "reschedule",
        "cancel",
    ] {
        let fx = fixture().await;
        let slot = first_slot(&fx, OFFERING, 480, 620).await;
        let (method, uri, body) = match operation {
            "hold" => (
                "POST",
                "/v1/holds".to_owned(),
                Some(admission(&fx, OFFERING, slot)),
            ),
            "create" => (
                "POST",
                "/v1/appointments".to_owned(),
                Some(json!({"hold": null, "admission": admission(&fx, OFFERING, slot)})),
            ),
            "confirm" | "release" => {
                let (status, hold) = fx
                    .post(
                        "/v1/holds",
                        &fx.agent,
                        "setup",
                        admission(&fx, OFFERING, slot),
                    )
                    .await;
                assert_eq!(status, StatusCode::CREATED, "{hold}");
                let id = hold["holdId"].as_str().expect("a hold identifier");
                if operation == "confirm" {
                    (
                        "POST",
                        "/v1/appointments".to_owned(),
                        Some(json!({"hold": id, "admission": null})),
                    )
                } else {
                    ("DELETE", format!("/v1/holds/{id}"), None)
                }
            }
            "reschedule" | "cancel" => {
                let (id, revision) = booked(&fx, 300, 440, "setup").await;
                if operation == "reschedule" {
                    (
                        "POST",
                        format!("/v1/appointments/{id}/reschedule"),
                        Some(json!({
                            "observedRevision": revision,
                            "admission": admission(&fx, OFFERING, slot),
                        })),
                    )
                } else {
                    (
                        "POST",
                        format!("/v1/appointments/{id}/cancel"),
                        Some(json!({
                            "observedRevision": revision, "reason": null,
                        })),
                    )
                }
            }
            _ => unreachable!(),
        };
        // Compare all transactional business effects, not just the status.
        // A refusal may add its own refused receipt.
        let state = BUSINESS_STATE;
        let before: Value = fx
            .admin
            .query_one(state, &[])
            .await
            .expect("snapshot before mutation")
            .get(0);
        // The edge's observation, the request's own now, and the post-lock
        // re-check immediately before the writes both stand inside the grant.
        // A confirmation reads the clock once more between them to judge its
        // hold after it takes the anchor, and must still find the hold live.
        // Only the next observation, the re-check after the writes and just
        // before COMMIT, is past the grant, so it alone refuses.
        let valid_reads = if operation == "confirm" { 3 } else { 2 };
        let calls = Arc::new(AtomicUsize::new(0));
        let observed = calls.clone();
        let valid = pinned_now();
        fx.store.pin_clock(Arc::new(move || {
            if observed.fetch_add(1, Ordering::SeqCst) < valid_reads {
                valid
            } else {
                valid + TimeDelta::minutes(20)
            }
        }));
        let (status, problem) = fx
            .request(method, &uri, &fx.agent, Some("expires-after-writes"), body)
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{operation}: {problem}");
        assert_eq!(problem["code"], "operation.not-authorized", "{operation}");
        assert_eq!(
            calls.load(Ordering::SeqCst),
            valid_reads + 1,
            "{operation} refuses at the re-check after its writes, its last observation"
        );
        let after: Value = fx
            .admin
            .query_one(state, &[])
            .await
            .expect("snapshot after refusal")
            .get(0);
        assert_eq!(after, before, "{operation} rolls back all business writes");
    }
}

/// A running process refuses a commitment even when the caller names the
/// stored revision another process just published: the rules this process
/// evaluates are not the rules that revision names, and the claim is
/// refused rather than stamped with a policy it never saw.
#[tokio::test]
async fn a_stale_process_refuses_even_a_request_under_the_current_revision() {
    let fx = fixture().await;
    let mut replacement = read_policy(POLICY).expect("the replacement policy");
    replacement.project.version = "2".to_owned();
    let replacement_digest = replacement.policy_digest();
    let moved = fx
        .owner
        .apply_policy(
            PROJECT_ID,
            &replacement_digest,
            &["north-counter".to_owned(), "two-counter".to_owned()],
            &replacement,
        )
        .await
        .expect("publish a second policy revision");
    let slot = first_slot(&fx, OFFERING, 90, 200).await;
    let mut admission_body = admission(&fx, OFFERING, slot);
    admission_body["policyRevision"] = json!(u64::try_from(moved).expect("a bounded revision"));
    let (status, problem) = fx
        .post(
            "/v1/appointments",
            &fx.agent,
            "stale-process-current-revision",
            json!({"hold": null, "admission": admission_body}),
        )
        .await;
    assert_eq!(status, StatusCode::PRECONDITION_FAILED, "{problem}");
    assert_eq!(problem["code"], "policy.changed");
}

#[tokio::test]
async fn a_stale_process_can_still_release_an_appointment() {
    let fx = fixture().await;
    let (id, revision) = booked(&fx, 480, 620, "before-policy-change").await;
    let mut replacement = read_policy(POLICY).expect("the replacement policy");
    replacement.project.version = "2".to_owned();
    replacement.offerings[0].cancellation_cutoff_minutes += 1;
    let replacement_digest = replacement.policy_digest();
    fx.owner
        .apply_policy(
            PROJECT_ID,
            &replacement_digest,
            &["north-counter".to_owned(), "two-counter".to_owned()],
            &replacement,
        )
        .await
        .expect("publish the replacement policy");
    let (status, cancelled) = fx
        .post(
            &format!("/v1/appointments/{id}/cancel"),
            &fx.agent,
            "stale-policy-cancellation",
            json!({"observedRevision": revision, "reason": null}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{cancelled}");
    assert_eq!(cancelled["state"], "cancelled");
    let row = fx
        .admin
        .query_one(
            "SELECT state, revision FROM scheduling_claims WHERE claim_id=$1",
            &[&Uuid::parse_str(&id).expect("appointment id")],
        )
        .await
        .expect("read cancelled appointment");
    assert_eq!(row.get::<_, String>(0), "cancelled");
    assert_eq!(row.get::<_, i64>(1), i64::try_from(revision + 1).unwrap());
}

/// A records replacement moves the records revision under the supply
/// anchor: a commitment whose facts were resolved before the swap is
/// refused whole, rather than naming a resource the deployment retired.
#[tokio::test]
async fn a_records_swap_refuses_a_commitment_resolving_the_old_facts() {
    let fx = fixture().await;
    let policy = read_policy(POLICY).expect("the booking test policy");
    let offering = policy.offering(OFFERING).expect("the test offering");
    // The slot resolves while the station still stands: the swap retires it.
    let slot = first_slot(&fx, OFFERING, 90, 200).await;
    let (facts, resolved_under) = fx.store.facts().await.expect("resolve the standing facts");
    let parts = exact_supply_parts(&policy, &facts, offering);
    // The operator retires the station this offering books; nothing occupies
    // it, so the swap commits.
    let swapped = records_without(&["station-1"]);
    fx.owner
        .replace_facts(PROJECT_ID, &swapped)
        .await
        .expect("the records swap commits");
    let lines = [primary_line(offering, &parts, None)];
    let request = AdmissionRequest {
        offering: OFFERING.to_owned(),
        start: slot,
        duration_minutes: None,
        resource: None,
        resource_units: 1,
        additional_allocations: Vec::new(),
        party: Some(PartyCounts {
            recipients: 1,
            attendees: 1,
        }),
        manager: None,
        channel: None,
        duplicate_key: None,
        policy_revision: fx.revision,
        window_revision: None,
        capabilities: Vec::new(),
        prerequisites: Vec::new(),
        external_references: Vec::new(),
        party_references: Vec::new(),
    };
    let commitment = Commitment {
        now: pinned_now(),
        policy_revision: i64::try_from(fx.revision).expect("a bounded revision"),
        facts_revision: resolved_under,
        actor: "actor-pseudonym",
        actor_issuer: ISSUER,
        actor_subject: "principal-agent",
        source_manager: None,
        idempotency_key: "stale-facts",
        request_hash: "sha256:stale-facts",
        attempt_expires_at: pinned_now() + TimeDelta::days(7),
        grant_exp_unix: None,
        hooks: None,
    };
    let outcome = fx
        .store
        .create_appointment(&CommitSupply::Bundle(&lines), &request, commitment)
        .await;
    assert!(
        matches!(outcome, Err(CommitError::FactsStale)),
        "a commitment resolving the pre-swap facts is refused: {outcome:?}"
    );
    let committed = fx
        .admin
        .query_one(
            "SELECT count(*) FROM scheduling_claims WHERE kind='booking'",
            &[],
        )
        .await
        .expect("read the claim ledger");
    assert_eq!(
        committed.get::<_, i64>(0),
        0,
        "a stale facts resolution commits nothing"
    );
}

/// The dispatch lease: a claimed intent is not claimable again while its
/// lease holds, a lapsed lease is recovered as a failed attempt behind a
/// back-off, and an outcome lands only for the lease that owns the intent.
#[tokio::test]
async fn a_claimed_intent_is_leased_and_its_outcome_is_fenced_by_the_lease() {
    let fx = fixture().await;
    let (appointment, _) = booked(&fx, 90, 200, "lease-1").await;
    fx.admin
        .execute(
            "UPDATE scheduling_outbox SET next_attempt_at = transaction_timestamp() + interval '1 day' \
             WHERE purpose <> 'reminder'",
            &[],
        )
        .await
        .expect("leave the immediate confirmation out of the way");
    let reminder = intent_of(&fx, &appointment, "reminder").await;
    make_intent_due(&fx, reminder).await;
    let first = claim_due_intent_for_test(&fx.store)
        .await
        .expect("the delivery claim runs")
        .expect("the reminder is due");
    assert_eq!(first.outbox_id(), reminder);
    assert_eq!(first.attempt(), 1);

    // Inside the lease a second dispatcher claims nothing of this intent.
    assert!(
        claim_due_intent_for_test(&fx.store)
            .await
            .expect("the delivery claim runs")
            .is_none(),
        "a leased intent is not claimable again"
    );

    // Past the lease the attempt is recovered as a failure, behind the
    // first back-off, and the intent is claimed again as a new attempt.
    lapse_intent_lease(&fx, reminder).await;
    assert!(claim_due_intent_for_test(&fx.store)
        .await
        .expect("the delivery claim runs")
        .is_none());
    assert_eq!(
        outbox_row(&fx, reminder).await,
        (
            "pending".to_owned(),
            1,
            Some("delivery_failed".to_owned()),
            Some(30_000)
        ),
        "a lapsed attempt is retried as a failed one"
    );
    make_intent_due(&fx, reminder).await;
    let second = claim_due_intent_for_test(&fx.store)
        .await
        .expect("the delivery claim runs")
        .expect("the back-off passed, so the intent is due");
    assert_eq!(second.attempt(), 2, "the second attempt is counted once");

    // The superseded attempt cannot settle the intent; the owning one can.
    assert!(
        finish_intent_for_test(&fx.store, &first, true)
            .await
            .is_err(),
        "an obsolete attempt's outcome is refused"
    );
    assert_eq!(outbox_row(&fx, reminder).await.0, "leased");
    finish_intent_for_test(&fx.store, &second, true)
        .await
        .expect("the owning outcome write runs");
    assert_eq!(outbox_row(&fx, reminder).await.0, "delivered");
}

/// A dispatcher that stops during the last attempt the policy allows leaves
/// an intent nobody will retry: its recovery sets the intent aside as
/// failed, where an operator reads it.
#[tokio::test]
async fn a_lapsed_final_attempt_is_set_aside_for_an_operator() {
    let fx = fixture().await;
    let (appointment, _) = booked(&fx, 90, 200, "lapsed-final").await;
    fx.admin
        .execute(
            "UPDATE scheduling_outbox SET next_attempt_at = transaction_timestamp() + interval '1 day' \
             WHERE purpose <> 'reminder'",
            &[],
        )
        .await
        .expect("leave the immediate confirmation out of the way");
    let reminder = intent_of(&fx, &appointment, "reminder").await;
    fx.admin
        .execute(
            "UPDATE scheduling_outbox SET attempt = 7, next_attempt_at = transaction_timestamp() \
             WHERE outbox_id = $1",
            &[&reminder],
        )
        .await
        .expect("spend seven attempts");
    let last = claim_due_intent_for_test(&fx.store)
        .await
        .expect("the delivery claim runs")
        .expect("the reminder is due");
    assert_eq!(last.attempt(), 8);
    lapse_intent_lease(&fx, reminder).await;
    assert!(claim_due_intent_for_test(&fx.store)
        .await
        .expect("the delivery claim runs")
        .is_none());
    assert_eq!(
        outbox_row(&fx, reminder).await,
        (
            "dead-lettered".to_owned(),
            8,
            Some("delivery_failed".to_owned()),
            None
        )
    );
    let held = fx
        .store
        .undelivered_intents(100)
        .await
        .expect("the operator reads the undelivered intents");
    assert_eq!(held.len(), 1);
    assert_eq!(held[0].outbox_id, reminder);
    assert_eq!(held[0].delivery_state, "failed");
    assert_eq!(held[0].attempts, 8);
}

/// A reminder whose appointment is cancelled before any attempt is
/// cancelled in the same transaction, is never sent, and is not listed for
/// an operator: nobody is meant to deliver it. The cancellation the caller
/// made is still delivered.
#[tokio::test]
async fn a_cancelled_appointments_reminder_is_cancelled_without_a_send() {
    let destination = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/events"))
        .respond_with(ResponseTemplate::new(202))
        .mount(&destination)
        .await;
    let fx = fixture().await;
    let (appointment, revision) = booked(&fx, 300, 440, "suppress-1").await;
    let reminder = intent_of(&fx, &appointment, "reminder").await;
    let (status, _) = fx
        .post(
            &format!("/v1/appointments/{appointment}/cancel"),
            &fx.agent,
            "suppress-cancel",
            json!({"observedRevision": revision, "reason": null}),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        outbox_row(&fx, reminder).await,
        ("cancelled".to_owned(), 0, None, None),
        "the cancel transaction cancels the unattempted reminder"
    );
    let cancellation = intent_of(&fx, &appointment, "cancellation").await;
    assert_eq!(outbox_row(&fx, cancellation).await.0, "pending");

    bring_intents_due(&fx, pinned_now() + TimeDelta::days(1)).await;
    dispatch_due_intents(&fx.store, PROJECT_ID, Some(transport_to(&destination)))
        .await
        .expect("the dispatch pass runs");

    // The row survives as accounting until retention, cancelled rather
    // than deleted, and no dispatch claims it.
    assert_eq!(
        outbox_row(&fx, reminder).await,
        ("cancelled".to_owned(), 0, None, None)
    );
    assert_eq!(outbox_row(&fx, cancellation).await.0, "delivered");
    let types: Vec<String> = destination
        .received_requests()
        .await
        .expect("the requests")
        .iter()
        .map(|request| {
            serde_json::from_slice::<Value>(&request.body).expect("a JSON event")["type"]
                .as_str()
                .expect("an event type")
                .to_owned()
        })
        .collect();
    assert!(
        !types.contains(&"org.registrystack.booking.reminder".to_owned()),
        "a superseded reminder is never sent: {types:?}"
    );
    assert!(types.contains(&"org.registrystack.booking.cancellation".to_owned()));
    assert!(
        fx.store
            .undelivered_intents(100)
            .await
            .expect("the operator reads the undelivered intents")
            .is_empty(),
        "a superseded reminder needs no operator"
    );
}

/// An arrival-window offering explains its own start: the probe carries the
/// window's current revision, so a free start explains as admitting and a
/// full one as the public capacity refusal, never as a revision mismatch.
#[tokio::test]
async fn explain_answers_a_window_offering_rather_than_a_revision_mismatch() {
    let start = window_start();
    let fx = fixture_with_window(start).await;
    let uri = format!(
        "/v1/availability/explain?offering={WINDOW_OFFERING}&start={}",
        stamp(start)
    );
    let (status, free) = fx.get(&uri, &fx.agent).await;
    assert_eq!(status, StatusCode::OK, "{free}");
    assert!(
        free["publicCode"].is_null(),
        "a free window start explains as admitting: {free}"
    );

    // Fill both published units; the same probe now explains the refusal a
    // booking would receive.
    for (key, channel) in [
        ("explain-a", Some("assisted")),
        ("explain-b", Some("public")),
    ] {
        let (status, booked_body) = fx
            .post(
                "/v1/appointments",
                &fx.agent,
                key,
                arrival(&fx, start, channel),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{booked_body}");
    }
    let (status, full) = fx.get(&uri, &fx.agent).await;
    assert_eq!(status, StatusCode::OK, "{full}");
    assert_eq!(full["publicCode"], "capacity.exhausted", "{full}");
}

/// A default availability request, with neither start nor end, mints a
/// cursor its own continuation can use: the effective interval rides with
/// the cursor instead of being re-derived from the next request's now.
#[tokio::test]
async fn a_default_availability_request_continues_its_own_cursor() {
    let fx = fixture().await;
    let (status, first) = fx
        .get(
            &format!("/v1/availability?offering={OFFERING}&limit=2"),
            &fx.agent,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{first}");
    let cursor = first["nextCursor"]
        .as_str()
        .expect("a limited availability page carries a cursor")
        .to_owned();
    let first_last = moment(&first["items"][0], "start");

    // The continuation omits start and end exactly as the first page did.
    let (status, second) = fx
        .get(
            &format!("/v1/availability?offering={OFFERING}&limit=2&cursor={cursor}"),
            &fx.agent,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{second}");
    assert!(!second["items"]
        .as_array()
        .expect("a page of items")
        .is_empty());
    let second_first = moment(&second["items"][0], "start");
    assert!(
        second_first > first_last,
        "the continuation resumes after the first page"
    );

    // A caller that narrows the range on continuation is asking a different
    // listing, and the cursor refuses it.
    let (status, _) = fx
        .get(
            &format!(
                "/v1/availability?offering={OFFERING}&limit=2&start={}&cursor={cursor}",
                stamp(pinned_now() + TimeDelta::minutes(90))
            ),
            &fx.agent,
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Explicit bounds continue as they always did: the same interval twice
    // is the same listing.
    let (status, bounded) = fx
        .get(
            &format!("{}&limit=2", availability_uri(OFFERING, 90, 620)),
            &fx.agent,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{bounded}");
    let bounded_cursor = bounded["nextCursor"]
        .as_str()
        .expect("a bounded window under a page limit pages");
    let (status, _) = fx
        .get(
            &format!("/v1/availability?offering={OFFERING}&limit=2&cursor={bounded_cursor}"),
            &fx.agent,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
}

/// A reschedule mints the replacement reminder at the new revision beside
/// the one its obsolete revision minted. The obsolete one is cancelled in
/// the reschedule transaction and retained as accounting, and the
/// replacement is delivered: a reminder that names anything but the
/// appointment's current revision is never sent.
#[tokio::test]
async fn a_reschedule_supersedes_the_obsolete_reminder_and_mints_its_replacement() {
    let destination = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/events"))
        .respond_with(ResponseTemplate::new(202))
        .mount(&destination)
        .await;
    let fx = fixture().await;
    let (appointment, revision) = booked(&fx, 300, 440, "reschedule-remind").await;

    // The caller moves the appointment clear of the old slot.
    let later = first_slot(&fx, OFFERING, 480, 620).await;
    let (status, moved) = fx
        .post(
            &format!("/v1/appointments/{appointment}/reschedule"),
            &fx.agent,
            "reschedule-remind-move",
            json!({
                "observedRevision": revision,
                "admission": admission(&fx, OFFERING, later),
            }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{moved}");
    assert_eq!(moved["revision"], 2, "the move wrote the next revision");

    let claim_id = Uuid::parse_str(&appointment).expect("a claim identifier");
    let rows = fx
        .admin
        .query(
            "SELECT outbox_id, appointment_revision FROM scheduling_outbox \
             WHERE claim_id=$1 AND purpose='reminder' ORDER BY appointment_revision",
            &[&claim_id],
        )
        .await
        .expect("read the appointment's reminders");
    assert_eq!(
        rows.len(),
        2,
        "the obsolete reminder is retained beside its replacement"
    );
    let obsolete: Uuid = rows[0].get(0);
    let replacement: Uuid = rows[1].get(0);
    assert_eq!(rows[0].get::<_, i64>(1), 1);
    assert_eq!(
        rows[1].get::<_, i64>(1),
        2,
        "the replacement names the new revision"
    );
    assert_eq!(
        outbox_row(&fx, obsolete).await,
        ("cancelled".to_owned(), 0, None, None),
        "the reschedule transaction cancels the obsolete reminder"
    );
    assert_eq!(outbox_row(&fx, replacement).await.0, "pending");

    bring_intents_due(&fx, pinned_now() + TimeDelta::days(1)).await;
    dispatch_due_intents(&fx.store, PROJECT_ID, Some(transport_to(&destination)))
        .await
        .expect("the dispatch pass runs");
    assert_eq!(
        outbox_row(&fx, obsolete).await,
        ("cancelled".to_owned(), 0, None, None),
        "the obsolete reminder stays cancelled, not sent"
    );
    assert_eq!(outbox_row(&fx, replacement).await.0, "delivered");
    let reminders: Vec<Value> = destination
        .received_requests()
        .await
        .expect("the requests")
        .iter()
        .map(|request| serde_json::from_slice::<Value>(&request.body).expect("a JSON event"))
        .filter(|event| event["type"] == "org.registrystack.booking.reminder")
        .collect();
    assert_eq!(reminders.len(), 1, "only the replacement is sent");
    assert_eq!(reminders[0]["id"], replacement.to_string());
    assert_eq!(reminders[0]["subject"]["recordRevision"], 2);
}

/// A destination that answers every event with 202.
async fn accepting_destination() -> MockServer {
    let destination = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/events"))
        .respond_with(ResponseTemplate::new(202))
        .mount(&destination)
        .await;
    destination
}

/// The requests a destination received.
async fn requests_to(destination: &MockServer) -> usize {
    destination
        .received_requests()
        .await
        .expect("the requests")
        .len()
}

/// Book one appointment, deliver its confirmation, and lease its reminder,
/// so the test holds the reminder between its claim and its send.
async fn leased_reminder(
    fx: &Fixture,
    destination: &MockServer,
    key: &str,
) -> (String, u64, Uuid, IntentLeaseForTest) {
    let (appointment, revision) = booked(fx, 300, 440, key).await;
    let reminder = intent_of(fx, &appointment, "reminder").await;
    bring_intents_due(fx, pinned_now()).await;
    dispatch_due_intents(&fx.store, PROJECT_ID, Some(transport_to(destination)))
        .await
        .expect("the confirmation is delivered");
    make_intent_due(fx, reminder).await;
    let lease = claim_due_intent_for_test(&fx.store)
        .await
        .expect("the delivery claim runs")
        .expect("the reminder is due");
    assert_eq!(lease.outbox_id(), reminder);
    (appointment, revision, reminder, lease)
}

/// The order "claimed, then cancelled, then sent": a reminder a dispatcher
/// already holds is not cancelled under it, and the liveness read under its
/// lease sets it aside at the send instead, so it is never sent and needs
/// no operator.
#[tokio::test]
async fn a_reminder_claimed_before_its_cancellation_is_set_aside_at_its_send() {
    let destination = accepting_destination().await;
    let fx = fixture().await;
    let (appointment, revision, reminder, lease) =
        leased_reminder(&fx, &destination, "backstop-1").await;
    let sent_before = requests_to(&destination).await;

    let (status, _) = fx
        .post(
            &format!("/v1/appointments/{appointment}/cancel"),
            &fx.agent,
            "backstop-cancel",
            json!({"observedRevision": revision, "reason": null}),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        outbox_row(&fx, reminder).await.0,
        "leased",
        "the cancel leaves a leased reminder to its dispatcher"
    );

    send_claimed_intent_for_test(
        &fx.store,
        PROJECT_ID,
        Some(transport_to(&destination)),
        &lease,
    )
    .await
    .expect("the send runs under its lease");
    assert_eq!(
        outbox_row(&fx, reminder).await,
        (
            "dead-lettered".to_owned(),
            1,
            Some("superseded".to_owned()),
            None
        )
    );
    assert_eq!(
        requests_to(&destination).await,
        sent_before,
        "a superseded reminder is never sent"
    );
    assert!(fx
        .store
        .undelivered_intents(100)
        .await
        .expect("the operator reads the undelivered intents")
        .is_empty());
}

/// A dispatcher whose lease lapsed between its claim and its send starts no
/// send: the liveness read runs under the lease, and a lapsed lease answers
/// nothing.
#[tokio::test]
async fn a_lapsed_dispatch_lease_starts_no_send() {
    let destination = accepting_destination().await;
    let fx = fixture().await;
    let (_, _, reminder, lease) = leased_reminder(&fx, &destination, "lapsed-send").await;
    let sent_before = requests_to(&destination).await;
    lapse_intent_lease(&fx, reminder).await;

    let outcome = send_claimed_intent_for_test(
        &fx.store,
        PROJECT_ID,
        Some(transport_to(&destination)),
        &lease,
    )
    .await;
    assert!(
        matches!(outcome, Err(StoreError::IntentDispatch)),
        "a lapsed lease refuses the send: {outcome:?}"
    );
    assert_eq!(
        requests_to(&destination).await,
        sent_before,
        "no request leaves under a lapsed lease"
    );
    assert_eq!(
        outbox_row(&fx, reminder).await.0,
        "leased",
        "the lapsed lease is left for recovery"
    );
}

/// A payload that cannot become an event is held on its first attempt
/// with that class, and nothing is sent.
#[tokio::test]
async fn an_unrenderable_intent_is_held_on_its_first_attempt_without_a_send() {
    let destination = accepting_destination().await;
    let fx = fixture().await;
    let (appointment, _) = booked(&fx, 300, 440, "unrenderable-1").await;
    let reminder = intent_of(&fx, &appointment, "reminder").await;
    bring_intents_due(&fx, pinned_now()).await;
    dispatch_due_intents(&fx.store, PROJECT_ID, Some(transport_to(&destination)))
        .await
        .expect("the confirmation is delivered");
    let sent_before = requests_to(&destination).await;

    // Past the event body bound, so the envelope cannot be rendered.
    fx.admin
        .execute(
            "UPDATE scheduling_outbox SET payload = jsonb_build_object('padding', repeat('x', 20000)) \
             WHERE outbox_id = $1",
            &[&reminder],
        )
        .await
        .expect("corrupt the payload");
    make_intent_due(&fx, reminder).await;
    dispatch_due_intents(&fx.store, PROJECT_ID, Some(transport_to(&destination)))
        .await
        .expect("the dispatch pass runs");

    assert_eq!(
        outbox_row(&fx, reminder).await,
        (
            "dead-lettered".to_owned(),
            1,
            Some("event_unrenderable".to_owned()),
            None
        )
    );
    assert_eq!(requests_to(&destination).await, sent_before);
    let undelivered = fx
        .store
        .undelivered_intents(100)
        .await
        .expect("the operator reads the undelivered intents");
    assert_eq!(undelivered.len(), 1);
    assert_eq!(undelivered[0].outbox_id, reminder);
    assert_eq!(undelivered[0].delivery_state, "failed");
}

/// A row the claim cannot read as an intent is set aside without a send,
/// and never stalls the rows behind it. Never attempted, it lands in
/// `expired` and an operator sees it as failed.
#[tokio::test]
async fn an_unreadable_intent_is_quarantined_without_stalling_the_rows_behind_it() {
    let destination = accepting_destination().await;
    let fx = fixture().await;
    let (broken_appointment, _) = booked(&fx, 90, 200, "quarantine-broken").await;
    let (sound_appointment, _) = booked(&fx, 300, 440, "quarantine-sound").await;
    bring_intents_due(&fx, pinned_now()).await;
    dispatch_due_intents(&fx.store, PROJECT_ID, Some(transport_to(&destination)))
        .await
        .expect("the confirmations are delivered");
    let broken = intent_of(&fx, &broken_appointment, "reminder").await;
    let sound = intent_of(&fx, &sound_appointment, "reminder").await;
    let sent_before = requests_to(&destination).await;

    // An instant no timestamp type in the runtime can hold, due first.
    fx.admin
        .execute(
            "UPDATE scheduling_outbox SET due_at = 'infinity', \
                    next_attempt_at = transaction_timestamp() - interval '1 minute' \
              WHERE outbox_id = $1",
            &[&broken],
        )
        .await
        .expect("make the intent unreadable");
    make_intent_due(&fx, sound).await;
    dispatch_due_intents(&fx.store, PROJECT_ID, Some(transport_to(&destination)))
        .await
        .expect("the dispatch pass runs");

    assert_eq!(
        outbox_row(&fx, broken).await,
        (
            "expired".to_owned(),
            0,
            Some("delivery_unreadable".to_owned()),
            None
        ),
        "an intent never attempted is set aside as expired"
    );
    assert_eq!(
        outbox_row(&fx, sound).await.0,
        "delivered",
        "the row behind it is still sent"
    );
    assert_eq!(requests_to(&destination).await, sent_before + 1);
    // The operator listing reads the instant too, so the row is given a
    // readable one back before the listing is asked how it stands.
    fx.admin
        .execute(
            "UPDATE scheduling_outbox SET due_at = created_at WHERE outbox_id = $1",
            &[&broken],
        )
        .await
        .expect("make the intent readable again");
    let undelivered = fx
        .store
        .undelivered_intents(100)
        .await
        .expect("the operator reads the undelivered intents");
    assert_eq!(undelivered.len(), 1);
    assert_eq!(undelivered[0].outbox_id, broken);
    assert_eq!(undelivered[0].delivery_state, "failed");
    assert_eq!(undelivered[0].attempts, 0);
}

/// Due intents are claimed by `next_attempt_at`, then `outbox_id`, then
/// `purpose`. An outbox identifier names one intent, so `purpose` never
/// decides between two rows; the earlier instant wins over the lower
/// identifier, and the lower identifier breaks a tie on the instant.
#[tokio::test]
async fn due_intents_are_claimed_by_instant_then_identifier() {
    let fx = fixture().await;
    let mut reminders = Vec::new();
    for (from, to, key) in [
        (90, 200, "order-1"),
        (300, 440, "order-2"),
        (480, 620, "order-3"),
    ] {
        let (appointment, _) = booked(&fx, from, to, key).await;
        reminders.push(intent_of(&fx, &appointment, "reminder").await);
    }
    // Leave the confirmations out of the way.
    fx.admin
        .execute(
            "UPDATE scheduling_outbox SET next_attempt_at = transaction_timestamp() + interval '1 day' \
             WHERE purpose <> 'reminder'",
            &[],
        )
        .await
        .expect("defer the confirmations");
    reminders.sort();
    let (lowest, middle, highest) = (reminders[0], reminders[1], reminders[2]);
    for (id, offset) in [
        (highest, "2 minutes"),
        (lowest, "1 minute"),
        (middle, "1 minute"),
    ] {
        fx.admin
            .execute(
                &format!(
                    "UPDATE scheduling_outbox \
                        SET next_attempt_at = transaction_timestamp() - interval '{offset}' \
                      WHERE outbox_id = $1"
                ),
                &[&id],
            )
            .await
            .expect("schedule the reminder");
    }
    let mut claimed = Vec::new();
    for _ in 0..3 {
        let lease = claim_due_intent_for_test(&fx.store)
            .await
            .expect("the delivery claim runs")
            .expect("a reminder is due");
        claimed.push(lease.outbox_id());
        finish_intent_for_test(&fx.store, &lease, true)
            .await
            .expect("the reminder is delivered");
    }
    assert_eq!(claimed, vec![highest, lowest, middle]);
}

#[tokio::test]
async fn a_pre_1_0_schema_is_refused_by_migrate_and_readiness() {
    refuses_a_pre_1_0_ledger_at_migrate_and_readiness(1).await;
}

/// v0.42.0 and v0.43.0 recorded their baseline as version 100, whose outbox
/// is not the shared dispatch shape this release reads.
#[tokio::test]
async fn a_v0_43_0_baseline_ledger_is_refused_by_migrate_and_readiness() {
    refuses_a_pre_1_0_ledger_at_migrate_and_readiness(100).await;
}

async fn refuses_a_pre_1_0_ledger_at_migrate_and_readiness(version: i64) {
    let base = std::env::var("BOOKING_TEST_DATABASE_URL")
        .expect("BOOKING_TEST_DATABASE_URL names a disposable PostgreSQL test server");
    let schema = format!("booking_{}", Uuid::new_v4().simple());
    let separator = if base.contains('?') { '&' } else { '?' };
    let scoped = format!("{base}{separator}options=-csearch_path%3D{schema}");
    let (admin, connection) = tokio_postgres::connect(&base, tokio_postgres::NoTls)
        .await
        .expect("connect the booking test database");
    tokio::spawn(async move { connection.await.expect("the booking admin connection") });
    admin
        .batch_execute(&format!(
            "CREATE SCHEMA {schema};
             CREATE TABLE {schema}.scheduling_schema_migrations (
                 version bigint PRIMARY KEY CHECK (version > 0),
                 applied_at timestamptz NOT NULL
             );
             INSERT INTO {schema}.scheduling_schema_migrations(version, applied_at)
                 VALUES ({version}, now());"
        ))
        .await
        .expect("seed the ledger a pre-1.0 release left");
    let secret_name = format!("BOOKING_SCHEMA_{}", Uuid::new_v4().simple()).to_ascii_uppercase();
    std::env::set_var(&secret_name, &scoped);
    let secrets = SecretResolver::new([SecretProvider::Environment], "/no-file-secrets")
        .expect("the booking test secret resolver");
    let database = DatabaseConfig {
        runtime_url_ref: format!("secret:env/{secret_name}"),
        migration_url_ref: format!("secret:env/{secret_name}"),
        ca_bundle_ref: None,
        transport: Some(Gated::everywhere(DatabaseTransport::LoopbackPlaintext).unwrap()),
    };
    let store =
        PostgresStore::connect_migration(&database, &secrets, None).expect("the migration store");

    let refusal = store
        .migrate()
        .await
        .expect_err("a pre-1.0 schema is never upgraded in place");
    assert!(matches!(
        &refusal,
        StoreError::Pre1_0Schema { versions } if versions == &vec![version]
    ));
    assert!(refusal.to_string().contains("fresh database"), "{refusal}");
    assert!(matches!(
        store.ready().await,
        Err(StoreError::Pre1_0Schema { versions }) if versions == vec![version]
    ));
}

#[tokio::test]
async fn the_atomic_allocation_fence_denies_old_writers_and_the_marker_is_transaction_local() {
    let mut fx = fixture().await;
    let denied = fx
        .admin
        .execute(
            "UPDATE scheduling_pool_members SET available=available WHERE resource_id='station-1'",
            &[],
        )
        .await
        .expect_err("a writer without the v2 marker is denied");
    assert_eq!(
        denied.code(),
        Some(&tokio_postgres::error::SqlState::OBJECT_NOT_IN_PREREQUISITE_STATE)
    );

    let transaction = fx.admin.transaction().await.expect("begin a marked writer");
    transaction
        .batch_execute("SET LOCAL registry_scheduling.allocation_writer = 'v2'")
        .await
        .expect("set the transaction-local marker");
    transaction
        .execute(
            "UPDATE scheduling_pool_members SET available=available WHERE resource_id='station-1'",
            &[],
        )
        .await
        .expect("the current writer is accepted");
    transaction
        .rollback()
        .await
        .expect("roll back the marked writer");

    let denied = fx
        .admin
        .execute(
            "UPDATE scheduling_pool_members SET available=available WHERE resource_id='station-1'",
            &[],
        )
        .await
        .expect_err("the marker does not leak after rollback");
    assert_eq!(
        denied.code(),
        Some(&tokio_postgres::error::SqlState::OBJECT_NOT_IN_PREREQUISITE_STATE)
    );
}

#[tokio::test]
async fn activation_trust_rejects_a_same_named_but_altered_allocation_fence() {
    let fx = fixture().await;
    fx.admin
        .batch_execute(
            "CREATE OR REPLACE FUNCTION scheduling_require_allocation_writer_v2() \
             RETURNS trigger LANGUAGE plpgsql AS $body$ BEGIN RETURN NEW; END $body$",
        )
        .await
        .expect("alter the fence inside this isolated schema");

    let weakness = fx
        .store
        .split_weakness()
        .await
        .expect("inspect the altered fence")
        .expect("the altered fence is a split-role weakness");
    assert!(
        weakness
            .to_string()
            .contains("differs from the exact migration-owned"),
        "{weakness}"
    );
}

#[tokio::test]
async fn the_baseline_migration_ddl_rolls_back_as_one_transaction() {
    let base = std::env::var("BOOKING_TEST_DATABASE_URL")
        .expect("BOOKING_TEST_DATABASE_URL names a disposable PostgreSQL test server");
    let schema = format!("booking_{}", Uuid::new_v4().simple());
    let (mut admin, connection) = tokio_postgres::connect(&base, tokio_postgres::NoTls)
        .await
        .expect("connect the booking test database");
    tokio::spawn(async move { connection.await.expect("the booking admin connection") });
    admin
        .batch_execute(&format!(
            "CREATE SCHEMA {schema}; SET search_path TO {schema}"
        ))
        .await
        .expect("create the isolated rollback schema");

    let transaction = admin.transaction().await.expect("begin migration 200");
    transaction
        .batch_execute(include_str!("../migrations/0200_scheduling.sql"))
        .await
        .expect("migration 200 applies inside its transaction");
    transaction
        .rollback()
        .await
        .expect("roll back migration 200");

    let absent: bool = admin
        .query_one(
            "SELECT to_regclass(format('%I.scheduling_meta', current_schema())) IS NULL \
             AND to_regclass(format('%I.scheduling_claim_allocations', current_schema())) IS NULL \
             AND NOT EXISTS (SELECT 1 FROM pg_proc AS p \
                 JOIN pg_namespace AS n ON n.oid=p.pronamespace \
                 WHERE n.nspname=current_schema() \
                   AND p.proname='scheduling_require_allocation_writer_v2')",
            &[],
        )
        .await
        .expect("inspect the rolled-back schema")
        .get(0);
    assert!(
        absent,
        "migration 200 leaves no partial schema after rollback"
    );
}

/// The single `response` entry that answers the commitment's `request`
/// entry among `appended`, after checking the pair shares one correlation
/// and records a commitment nothing decided.
fn one_unfinished_response(appended: &[Value], reason: &str) -> Value {
    let response = one_request_and_one_response(appended);
    assert_eq!(response["outcome"], "unfinished", "{response}");
    assert_eq!(response["reason"], reason, "{response}");
    response
}

/// BOOKING-SEC-14: a capacity transaction that fails decided nothing, and
/// its request entry is still answered: one response entry records that the
/// commitment did not finish.
#[tokio::test]
async fn a_failed_capacity_transaction_pairs_its_request_entry() {
    let fx = hook_fixture().await;
    fx.admin
        .batch_execute(
            "ALTER TABLE registry_outbox
             ADD CONSTRAINT test_refuse_hook_capture
             CHECK (event_type <> 'confirmed-observer')",
        )
        .await
        .expect("install the transaction failure seam");
    let slot = first_slot(&fx, OFFERING, 300, 440).await;
    let before = fx.capture.entries().len();
    let (status, problem) = fx
        .post(
            "/v1/appointments",
            &fx.agent,
            "failed-transaction",
            json!({"hold": null, "admission": admission(&fx, OFFERING, slot)}),
        )
        .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{problem}");
    let response =
        one_unfinished_response(&fx.capture.entries().split_off(before), "commitment.failed");
    assert_eq!(response["operation"], "appointment.create");
}

/// BOOKING-SEC-14: a capacity commit that took effect though its
/// acknowledgment was lost is read back as committed. The caller gets the
/// appointment, its response entry records it allowed, and a retry under the
/// same key replays the same appointment.
#[tokio::test]
async fn a_commitment_whose_commit_acknowledgment_is_lost_is_read_back_as_committed() {
    let fx = fixture().await;
    let slot = first_slot(&fx, OFFERING, 300, 440).await;
    let body = json!({"hold": null, "admission": admission(&fx, OFFERING, slot)});
    let before = fx.capture.entries().len();
    fx.store.lose_next_commit_acknowledgment();
    let (status, appointment) = fx
        .post("/v1/appointments", &fx.agent, "lost-ack", body.clone())
        .await;
    assert_eq!(status, StatusCode::CREATED, "{appointment}");
    let response = one_request_and_one_response(&fx.capture.entries().split_off(before));
    assert_eq!(response["operation"], "appointment.create");
    assert_eq!(response["outcome"], "allowed");
    assert_eq!(response["reason"], "authorization.allowed");

    let (status, replayed) = fx
        .post("/v1/appointments", &fx.agent, "lost-ack", body)
        .await;
    assert_eq!(status, StatusCode::CREATED, "{replayed}");
    assert_eq!(replayed["appointmentId"], appointment["appointmentId"]);
}

/// BOOKING-SEC-14: as many unacknowledged commits at once as the pool has
/// connections are all read back. Every one holds a connection when it
/// commits, so a read-back that kept it would find none left and answer a
/// commitment that took effect as unfinished.
#[tokio::test]
async fn as_many_unacknowledged_commitments_as_pool_connections_are_all_read_back() {
    let fx = fixture().await;
    let connections = DatabasePoolConfig::effective_maximum_connections(None);
    let first = first_slot(&fx, OFFERING, 300, 440).await;
    let before = fx.capture.entries().len();
    fx.admin
        .batch_execute("BEGIN; LOCK TABLE scheduling_supply IN EXCLUSIVE MODE")
        .await
        .expect("hold every supply anchor");
    fx.store.lose_next_commit_acknowledgments(connections);
    let commitments: Vec<_> = (0..connections)
        .map(|index| {
            let days = TimeDelta::days(i64::try_from(index).expect("a small index"));
            tokio::spawn(send(
                fx.http.clone(),
                "POST".to_owned(),
                "/v1/appointments".to_owned(),
                fx.agent.clone(),
                Some(format!("lost-ack-{index}")),
                Some(json!({"hold": null, "admission": admission(&fx, OFFERING, first + days)})),
            ))
        })
        .collect();
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    loop {
        let waiting: i64 = fx
            .admin
            .query_one(
                "SELECT count(DISTINCT pid) FROM pg_locks \
                 WHERE relation='scheduling_supply'::regclass AND NOT granted",
                &[],
            )
            .await
            .expect("read the waiting commitments")
            .get(0);
        if usize::try_from(waiting).expect("a count") == connections {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "only {waiting} of {connections} commitments hold a connection"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    fx.admin
        .batch_execute("COMMIT")
        .await
        .expect("release the supply anchors");

    for commitment in commitments {
        let (status, appointment) = commitment.await.expect("the commitment answers");
        assert_eq!(status, StatusCode::CREATED, "{appointment}");
    }
    let appended = fx.capture.entries().split_off(before);
    let responses: Vec<_> = appended
        .iter()
        .filter(|entry| entry["phase"] == "response")
        .collect();
    assert_eq!(responses.len(), connections);
    for response in responses {
        assert_eq!(response["record"]["outcome"], "allowed", "{response}");
    }
}

/// BOOKING-SEC-14: a capacity commit that was not acknowledged and whose
/// status cannot be read back is recorded as unfinished, never as failed,
/// because it may have taken effect. Here it did, so a retry under the same
/// key replays the appointment it committed.
#[tokio::test]
async fn a_commitment_whose_outcome_cannot_be_read_back_is_recorded_unfinished() {
    let fx = fixture().await;
    let slot = first_slot(&fx, OFFERING, 300, 440).await;
    let body = json!({"hold": null, "admission": admission(&fx, OFFERING, slot)});
    let before = fx.capture.entries().len();
    fx.store.lose_next_commit_acknowledgment();
    fx.store.fail_next_read_back();
    let (status, problem) = fx
        .post(
            "/v1/appointments",
            &fx.agent,
            "unknown-commit",
            body.clone(),
        )
        .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{problem}");
    assert_eq!(problem["code"], "service.unavailable");
    let response = one_unfinished_response(
        &fx.capture.entries().split_off(before),
        "commitment.unfinished",
    );
    assert_eq!(response["operation"], "appointment.create");

    let (status, replayed) = fx
        .post("/v1/appointments", &fx.agent, "unknown-commit", body)
        .await;
    assert_eq!(status, StatusCode::CREATED, "{replayed}");
}

/// BOOKING-SEC-14: an unacknowledged commit is answered committed only on
/// the attempt row it wrote, never on its transaction id alone. After a
/// failover to a standby that never received the `COMMIT`, the promoted
/// server can report the same id committed for another transaction; deleting
/// the attempt before the read-back stands in for that server.
#[tokio::test]
async fn a_commitment_whose_attempt_is_missing_at_read_back_is_not_answered_committed() {
    let fx = fixture().await;
    let slot = first_slot(&fx, OFFERING, 300, 440).await;
    let body = json!({"hold": null, "admission": admission(&fx, OFFERING, slot)});
    let before = fx.capture.entries().len();
    fx.store.lose_next_commit_acknowledgment();
    fx.store
        .commit_before_next_read_back("DELETE FROM scheduling_attempts");
    let (status, problem) = fx
        .post("/v1/appointments", &fx.agent, "lost-commit", body)
        .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{problem}");
    let appended = fx.capture.entries().split_off(before);
    assert!(
        !appended
            .iter()
            .any(|entry| entry["record"]["outcome"] == "allowed"),
        "a commit without its attempt row is never answered allowed: {appended:?}"
    );
}

/// BOOKING-SEC-14: a read-back that cannot take its lock within the bound
/// leaves the outcome unknown, so the commitment is recorded unfinished even
/// though it took effect, and a retry under the same key replays it.
#[tokio::test]
async fn a_commitment_read_back_that_cannot_take_its_lock_is_recorded_unfinished() {
    let fx = fixture().await;
    let slot = first_slot(&fx, OFFERING, 300, 440).await;
    let body = json!({"hold": null, "admission": admission(&fx, OFFERING, slot)});
    let before = fx.capture.entries().len();
    fx.store.lose_next_commit_acknowledgment();
    fx.store.hold_witness_lock_at_next_read_back();
    let (status, problem) = fx
        .post(
            "/v1/appointments",
            &fx.agent,
            "locked-read-back",
            body.clone(),
        )
        .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{problem}");
    let response = one_unfinished_response(
        &fx.capture.entries().split_off(before),
        "commitment.unfinished",
    );
    assert_eq!(response["operation"], "appointment.create");

    fx.store.release_witness_lock().await;
    let (status, replayed) = fx
        .post("/v1/appointments", &fx.agent, "locked-read-back", body)
        .await;
    assert_eq!(status, StatusCode::CREATED, "{replayed}");
}

/// BOOKING-SEC-14: a commitment holds the lock its read-back waits on when
/// it commits. Without it, a read-back could run while the commit is still in
/// flight and answer a commitment that takes effect as failed. A deferred
/// trigger runs at `COMMIT`, where it records whether the committing session
/// holds the lock its attempt names.
#[tokio::test]
async fn a_commitment_holds_its_witness_lock_when_it_commits() {
    let fx = fixture().await;
    fx.admin
        .batch_execute(
            "CREATE TABLE test_witness_locks (held boolean NOT NULL);
             CREATE FUNCTION test_record_witness_lock() RETURNS trigger
             LANGUAGE plpgsql SECURITY DEFINER AS $$
             BEGIN
                 INSERT INTO test_witness_locks SELECT EXISTS (
                     SELECT 1 FROM pg_locks
                      WHERE locktype = 'advisory' AND objsubid = 1 AND granted
                        AND pid = pg_backend_pid()
                        AND lpad(to_hex(classid::bigint), 8, '0')
                            || lpad(to_hex(objid::bigint), 8, '0')
                            = left(replace(NEW.attempt_id::text, '-', ''), 16));
                 RETURN NULL;
             END $$;
             CREATE CONSTRAINT TRIGGER test_record_witness_lock_at_commit
             AFTER INSERT ON scheduling_attempts
             DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
             EXECUTE FUNCTION test_record_witness_lock();",
        )
        .await
        .expect("install a trigger that records the witness lock at COMMIT");
    booked(&fx, 300, 440, "witness-lock").await;
    let held: Vec<bool> = fx
        .admin
        .query("SELECT held FROM test_witness_locks", &[])
        .await
        .expect("read what the trigger recorded")
        .iter()
        .map(|row| row.get(0))
        .collect();
    assert_eq!(held, [true]);
}

/// BOOKING-SEC-14: a capacity transaction refused at `COMMIT` itself rolls
/// back, and the read-back finds it rolled back, so its request entry is
/// answered as failed.
#[tokio::test]
async fn a_commitment_refused_at_commit_is_read_back_as_failed() {
    let fx = fixture().await;
    fx.admin
        .batch_execute(
            "CREATE FUNCTION test_refuse_at_commit() RETURNS trigger LANGUAGE plpgsql AS $$
             BEGIN RAISE EXCEPTION 'refused at commit'; END $$;
             CREATE CONSTRAINT TRIGGER test_refuse_claim_at_commit AFTER INSERT ON scheduling_claims
             DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION test_refuse_at_commit();",
        )
        .await
        .expect("install a trigger that refuses the commitment at COMMIT");
    let slot = first_slot(&fx, OFFERING, 300, 440).await;
    let before = fx.capture.entries().len();
    let (status, problem) = fx
        .post(
            "/v1/appointments",
            &fx.agent,
            "refused-at-commit",
            json!({"hold": null, "admission": admission(&fx, OFFERING, slot)}),
        )
        .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{problem}");
    let response =
        one_unfinished_response(&fx.capture.entries().split_off(before), "commitment.failed");
    assert_eq!(response["operation"], "appointment.create");
    let claims: i64 = fx
        .admin
        .query_one("SELECT count(*) FROM scheduling_claims", &[])
        .await
        .expect("count claims")
        .get(0);
    assert_eq!(claims, 0, "the refused commitment rolled back");
}

/// BOOKING-SEC-14: a commitment whose caller goes away while its capacity
/// transaction waits for the supply lock pairs its request entry with exactly
/// one unfinished response, and commits nothing.
#[tokio::test]
async fn a_commitment_dropped_inside_its_capacity_transaction_writes_one_unfinished_response() {
    let fx = fixture().await;
    let slot = first_slot(&fx, OFFERING, 300, 440).await;
    let body = json!({"hold": null, "admission": admission(&fx, OFFERING, slot)});
    let (http, agent, capture) = (fx.http.clone(), fx.agent.clone(), fx.capture.clone());
    let before = capture.entries().len();
    let mut admin = fx.admin;
    let claims_before: i64 = admin
        .query_one("SELECT count(*) FROM scheduling_claims", &[])
        .await
        .expect("count claims")
        .get(0);
    let holder = admin
        .transaction()
        .await
        .expect("the stand-in capacity transaction opens");
    holder
        .execute("SELECT supply_id FROM scheduling_supply FOR UPDATE", &[])
        .await
        .expect("the stand-in holds every supply anchor");
    let holder_pid: i32 = holder
        .query_one("SELECT pg_backend_pid()", &[])
        .await
        .expect("the stand-in's backend")
        .get(0);

    let commitment = tokio::spawn(send(
        http,
        "POST".to_owned(),
        "/v1/appointments".to_owned(),
        agent,
        Some("dropped-commitment".to_owned()),
        Some(body),
    ));
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        let waiting: i64 = holder
            .query_one(
                "SELECT count(DISTINCT pid) FROM pg_locks WHERE $1=ANY(pg_blocking_pids(pid))",
                &[&holder_pid],
            )
            .await
            .expect("read the waiting commitment")
            .get(0);
        if waiting > 0 {
            break;
        }
        assert!(
            !commitment.is_finished(),
            "the commitment finished before reaching the supply lock"
        );
        assert!(
            std::time::Instant::now() < deadline,
            "the commitment never waited on the supply lock"
        );
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    commitment.abort();
    assert!(commitment
        .await
        .expect_err("the commitment was dropped")
        .is_cancelled());
    holder
        .rollback()
        .await
        .expect("the stand-in releases the supply");

    let response = one_unfinished_response(
        &capture.entries().split_off(before),
        "commitment.unfinished",
    );
    assert_eq!(response["operation"], "appointment.create");
    let claims_after: i64 = admin
        .query_one("SELECT count(*) FROM scheduling_claims", &[])
        .await
        .expect("count claims")
        .get(0);
    assert_eq!(
        claims_after, claims_before,
        "the dropped commitment committed nothing"
    );
}

/// BOOKING-SEC-14: an idempotency key refused as reused, and one refused
/// as expired, each answer the request entry the commitment wrote, without
/// recording the key refusal as an authorization decision.
#[tokio::test]
async fn an_idempotency_key_refusal_pairs_its_request_entry() {
    let fx = fixture().await;
    let (first, second) = first_overlapping_pair(&fx, OFFERING, 90, 260).await;
    let (status, _) = fx
        .post(
            "/v1/appointments",
            &fx.agent,
            "idem-audit",
            json!({"hold": null, "admission": admission(&fx, OFFERING, first)}),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);

    let before = fx.capture.entries().len();
    let (status, problem) = fx
        .post(
            "/v1/appointments",
            &fx.agent,
            "idem-audit",
            json!({"hold": null, "admission": admission(&fx, OFFERING, second)}),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{problem}");
    one_unfinished_response(
        &fx.capture.entries().split_off(before),
        "idempotency.key-reused",
    );

    fx.store
        .erase_expired_attempts(pinned_now() + TimeDelta::days(8))
        .await
        .expect("the retention sweep runs");
    let before = fx.capture.entries().len();
    let (status, problem) = fx
        .post(
            "/v1/appointments",
            &fx.agent,
            "idem-audit",
            json!({"hold": null, "admission": admission(&fx, OFFERING, first)}),
        )
        .await;
    assert_eq!(status, StatusCode::GONE, "{problem}");
    one_unfinished_response(
        &fx.capture.entries().split_off(before),
        "idempotency.expired",
    );
}

/// BOOKING-SEC-14: a records replacement that lands while a commitment
/// waits on its revision guard leaves the commitment undecided, and its
/// request entry is still answered.
#[tokio::test]
async fn a_records_swap_under_a_commitment_pairs_its_request_entry() {
    let fx = fixture().await;
    let slot = first_slot(&fx, OFFERING, 300, 440).await;
    let body = json!({"hold": null, "admission": admission(&fx, OFFERING, slot)});
    let (http, agent, capture) = (fx.http.clone(), fx.agent.clone(), fx.capture.clone());
    let before = capture.entries().len();
    let mut admin = fx.admin;
    let swap = admin
        .transaction()
        .await
        .expect("the stand-in records swap opens");
    swap.batch_execute("SET LOCAL registry_scheduling.allocation_writer = 'v2'")
        .await
        .expect("mark the stand-in records writer");
    swap.execute(
        "UPDATE scheduling_meta SET facts_revision = facts_revision + 1 WHERE singleton",
        &[],
    )
    .await
    .expect("the stand-in swap moves the records revision");

    let commitment = tokio::spawn(send(
        http,
        "POST".to_owned(),
        "/v1/appointments".to_owned(),
        agent,
        Some("swapped-records".to_owned()),
        Some(body),
    ));
    // Wait until the commitment is blocked on the revision guard, which it
    // reaches only after reading the records it was evaluated against.
    loop {
        swap.batch_execute("SELECT pg_stat_clear_snapshot()")
            .await
            .expect("refresh the activity snapshot");
        let waiting: i64 = swap
            .query_one(
                "SELECT count(*) FROM pg_stat_activity
                 WHERE wait_event_type = 'Lock' AND query LIKE '%FROM scheduling_meta%FOR SHARE%'",
                &[],
            )
            .await
            .expect("read the waiting commitment")
            .get(0);
        if waiting > 0 {
            break;
        }
        assert!(
            !commitment.is_finished(),
            "the commitment finished before reaching its revision guard"
        );
        tokio::task::yield_now().await;
    }
    swap.commit().await.expect("the stand-in swap commits");

    let (status, problem) = commitment.await.expect("the commitment answers");
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{problem}");
    one_unfinished_response(
        &capture.entries().split_off(before),
        "commitment.facts-stale",
    );
}

/// BOOKING-SEC-14: a refusal is answered only once its response entry is
/// accepted, like an allowed commitment. When the destination refuses the
/// response entry of a refusal the ledger decided, the caller is told the
/// service is unavailable. The permission mismatch decided before the
/// transaction is covered by the test that follows.
#[tokio::test]
async fn a_refusal_whose_response_entry_is_refused_answers_service_unavailable() {
    let fx = fixture().await;
    let slot = first_slot(&fx, OFFERING, 300, 440).await;
    let (status, appointment) = fx
        .post(
            "/v1/appointments",
            &fx.agent,
            "refusal-audit-create",
            json!({"hold": null, "admission": admission(&fx, OFFERING, slot)}),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    let appointment_id = appointment["appointmentId"].as_str().unwrap().to_owned();
    let stale = appointment["revision"].as_u64().unwrap() + 1;

    // A ledger refusal: the request entry is accepted, its response is not.
    fx.capture.refuse_after(fx.capture.entries().len() + 1);
    let other = first_slot(&fx, OFFERING, 480, 620).await;
    let (status, problem) = fx
        .post(
            &format!("/v1/appointments/{appointment_id}/reschedule"),
            &fx.agent,
            "refusal-audit-stale",
            json!({"observedRevision": stale, "admission": admission(&fx, OFFERING, other)}),
        )
        .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{problem}");
    assert_eq!(problem["code"], "service.unavailable");
}

/// BOOKING-SEC-14: a permission mismatch refused before the transaction
/// is answered only once its response entry is accepted.
#[tokio::test]
async fn a_permission_refusal_the_destination_refuses_answers_service_unavailable() {
    let fx = fixture().await;
    let slot = first_slot(&fx, OFFERING, 300, 440).await;
    fx.capture.refuse_after(fx.capture.entries().len());
    let (status, problem) = fx
        .post(
            "/v1/holds",
            &agent_token_outside_its_bounds(),
            "outside-bounds-unaudited",
            admission(&fx, OFFERING, slot),
        )
        .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{problem}");
    assert_eq!(problem["code"], "service.unavailable");
}

#[tokio::test]
async fn original_appointment_receipt_is_readable_without_a_grant_and_never_creates_capacity() {
    let fx = fixture().await;
    let slot = first_slot(&fx, OFFERING, 300, 440).await;
    let body = json!({"hold": null, "admission": admission(&fx, OFFERING, slot)});
    let key = "original-booking-receipt";
    let (status, original) = fx
        .post("/v1/appointments", &fx.agent, key, body.clone())
        .await;
    assert_eq!(status, StatusCode::CREATED, "{original}");
    let same_owner = token(json!({"sub":"principal-agent", "azp": CLIENT,
        "registry_scopes":"booking-read", "registry_actor_kind":"service"}));
    let before: i64 = fx
        .admin
        .query_one("SELECT count(*) FROM scheduling_claims", &[])
        .await
        .unwrap()
        .get(0);
    let (status, observed) = fx
        .post("/v1/appointments/receipt", &same_owner, key, body.clone())
        .await;
    assert_eq!(status, StatusCode::OK, "{observed}");
    assert_eq!(observed, original);
    let mut changed = body.clone();
    changed["admission"]["duplicateKey"] = json!("different-party");
    for (bearer, command_key, request) in [
        (&fx.reader, key, body.clone()),
        (&same_owner, "missing-key", body.clone()),
        (&same_owner, key, changed),
    ] {
        let (status, unresolved) = fx
            .post("/v1/appointments/receipt", bearer, command_key, request)
            .await;
        assert_eq!(status, StatusCode::CONFLICT, "{unresolved}");
        assert_eq!(unresolved["code"], "receipt.unresolved");
    }
    fx.admin
        .execute(
            "UPDATE scheduling_attempts SET expires_at=$1",
            &[&(pinned_now() - TimeDelta::seconds(1))],
        )
        .await
        .unwrap();
    let (status, unresolved) = fx
        .post("/v1/appointments/receipt", &same_owner, key, body)
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{unresolved}");
    assert_eq!(unresolved["code"], "receipt.unresolved");
    let after: i64 = fx
        .admin
        .query_one("SELECT count(*) FROM scheduling_claims", &[])
        .await
        .unwrap()
        .get(0);
    let attempts: i64 = fx
        .admin
        .query_one("SELECT count(*) FROM scheduling_attempts", &[])
        .await
        .unwrap()
        .get(0);
    assert_eq!(before, after);
    assert_eq!(attempts, 1);
}

/// A confirmation from a hold is stored under that hold's own confirm scope,
/// so its receipt is read back by naming the hold, and only the hold and the
/// key that confirmed it resolve it.
#[tokio::test]
async fn original_hold_confirmation_receipt_is_read_by_its_hold_and_key() {
    let fx = fixture().await;
    let slot = first_slot(&fx, OFFERING, 300, 440).await;
    let (status, hold) = fx
        .post(
            "/v1/holds",
            &fx.agent,
            "receipt-hold",
            admission(&fx, OFFERING, slot),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{hold}");
    let hold_id = hold["holdId"].as_str().expect("a hold identifier");
    let body = json!({"hold": hold_id, "admission": null});
    let key = "original-hold-confirmation";
    let (status, original) = fx
        .post("/v1/appointments", &fx.agent, key, body.clone())
        .await;
    assert_eq!(status, StatusCode::CREATED, "{original}");
    let same_owner = token(json!({"sub":"principal-agent", "azp": CLIENT,
        "registry_scopes":"booking-read", "registry_actor_kind":"service"}));
    let before = claims_and_receipts(&fx).await;

    let (status, observed) = fx
        .post("/v1/appointments/receipt", &same_owner, key, body.clone())
        .await;
    assert_eq!(status, StatusCode::OK, "{observed}");
    assert_eq!(observed, original);

    let other_hold = json!({"hold": Uuid::new_v4().to_string(), "admission": null});
    for (command_key, request) in [(key, other_hold), ("receipt-hold", body)] {
        let (status, unresolved) = fx
            .post(
                "/v1/appointments/receipt",
                &same_owner,
                command_key,
                request,
            )
            .await;
        assert_eq!(status, StatusCode::CONFLICT, "{unresolved}");
        assert_eq!(unresolved["code"], "receipt.unresolved");
    }
    assert_eq!(claims_and_receipts(&fx).await, before);
}

/// A refusal stores its receipt so a replay of the key answers the same, but
/// that receipt is never an original appointment: the receipt read resolves
/// only a completed attempt that answered 200 or 201.
#[tokio::test]
async fn a_refused_attempt_never_resolves_an_original_appointment_receipt() {
    let fx = fixture().await;
    let slot = first_slot(&fx, OFFERING, 300, 440).await;
    let body = json!({"hold": null, "admission": admission(&fx, OFFERING, slot)});
    let booked_key = "receipt-booked";
    let (status, booked) = fx
        .post("/v1/appointments", &fx.agent, booked_key, body.clone())
        .await;
    assert_eq!(status, StatusCode::CREATED, "{booked}");
    let refused_key = "receipt-refused";
    let (status, refused) = fx
        .post("/v1/appointments", &fx.agent, refused_key, body.clone())
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{refused}");
    assert_eq!(refused["code"], "capacity.exhausted");
    let stored: (String, i32) = fx
        .admin
        .query_one(
            "SELECT state, status_code FROM scheduling_attempts WHERE idempotency_key=$1",
            &[&refused_key],
        )
        .await
        .map(|row| (row.get(0), row.get(1)))
        .expect("the refusal stored its receipt");
    assert_eq!(stored, ("refused".to_owned(), 409));
    let same_owner = token(json!({"sub":"principal-agent", "azp": CLIENT,
        "registry_scopes":"booking-read", "registry_actor_kind":"service"}));

    let (status, unresolved) = fx
        .post(
            "/v1/appointments/receipt",
            &same_owner,
            refused_key,
            body.clone(),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{unresolved}");
    assert_eq!(unresolved["code"], "receipt.unresolved");

    // No path completes an attempt with a refusal status, so the status
    // filter is observed by giving the booked attempt one: its stored
    // appointment would otherwise still be disclosed.
    fx.admin
        .execute(
            "UPDATE scheduling_attempts SET status_code=409 WHERE idempotency_key=$1",
            &[&booked_key],
        )
        .await
        .expect("rewrite the booked attempt's status");
    let (status, unresolved) = fx
        .post("/v1/appointments/receipt", &same_owner, booked_key, body)
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{unresolved}");
    assert_eq!(unresolved["code"], "receipt.unresolved");
    assert_eq!(claims_and_receipts(&fx).await, (1, 2));
}

#[tokio::test]
async fn original_appointment_receipt_disclosure_requires_both_audit_entries() {
    for accepted_writes in [0, 1] {
        let fx = fixture().await;
        let slot = first_slot(&fx, OFFERING, 300, 440).await;
        let body = json!({"hold": null, "admission": admission(&fx, OFFERING, slot)});
        let key = "audit-gated-original-booking";
        assert_eq!(
            fx.post("/v1/appointments", &fx.agent, key, body.clone())
                .await
                .0,
            StatusCode::CREATED
        );
        fx.capture
            .refuse_after(fx.capture.entries().len() + accepted_writes);
        let (status, problem) = fx
            .post("/v1/appointments/receipt", &fx.agent, key, body)
            .await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{problem}");
        assert_eq!(problem["code"], "service.unavailable");
        assert_eq!(claims_and_receipts(&fx).await, (1, 1));
    }
}

#[tokio::test]
async fn original_appointment_receipt_authenticates_before_parsing_its_bounded_body() {
    async fn raw_receipt(
        fx: &Fixture,
        bearer: Option<&str>,
        media_type: &str,
        body: &str,
        declared_length: bool,
    ) -> (StatusCode, Value) {
        let mut request = Request::builder()
            .method("POST")
            .uri("/v1/appointments/receipt")
            .header("content-type", media_type)
            .header("idempotency-key", "authenticated-original-receipt");
        if let Some(bearer) = bearer {
            request = request.header("authorization", format!("Bearer {bearer}"));
        }
        if declared_length {
            request = request.header("content-length", body.len());
        }
        let response = fx
            .http
            .clone()
            .oneshot(request.body(Body::from(body.to_owned())).unwrap())
            .await
            .unwrap();
        let status = response.status();
        assert_eq!(
            response.headers()["content-type"],
            "application/problem+json"
        );
        let bytes = to_bytes(response.into_body(), 1 << 20).await.unwrap();
        let value: Value = serde_json::from_slice(&bytes).unwrap();
        assert!(!String::from_utf8_lossy(&bytes).contains("private-body-canary"));
        assert!(!String::from_utf8_lossy(&bytes).contains("private-credential-canary"));
        (status, value)
    }

    let fx = fixture().await;
    let slot = first_slot(&fx, OFFERING, 300, 440).await;
    let body = json!({"hold": null, "admission": admission(&fx, OFFERING, slot)});
    let key = "authenticated-original-receipt";
    let (status, original) = fx
        .post("/v1/appointments", &fx.agent, key, body.clone())
        .await;
    assert_eq!(status, StatusCode::CREATED, "{original}");
    let same_owner = token(json!({"sub":"principal-agent", "azp": CLIENT,
        "registry_scopes":"booking-read", "registry_actor_kind":"service"}));
    let oversized = "x".repeat(registry_platform_httpsec::DEFAULT_REQUEST_BODY_LIMIT_BYTES + 1);
    for (media_type, text) in [
        ("application/json", "{private-body-canary"),
        ("application/json", r#"{"hold":42}"#),
        ("text/plain", "private-body-canary"),
        ("application/json", oversized.as_str()),
    ] {
        for bearer in [None, Some("invalid-token-private-credential-canary")] {
            let (status, problem) = raw_receipt(&fx, bearer, media_type, text, false).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{problem}");
            assert_eq!(problem["code"], "authentication.refused");
        }
    }
    // The router's existing declared-size ceiling precedes the handler even
    // for unauthenticated traffic. Do not weaken it to change parse ordering.
    let (status, problem) = raw_receipt(&fx, None, "application/json", &oversized, true).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE, "{problem}");
    assert_eq!(problem["code"], "request.body-too-large");
    for (media_type, text, expected_status, expected_code) in [
        (
            "application/json",
            "{private-body-canary",
            StatusCode::BAD_REQUEST,
            "request.invalid",
        ),
        (
            "application/json",
            r#"{"hold":42}"#,
            StatusCode::UNPROCESSABLE_ENTITY,
            "request.unprocessable",
        ),
        (
            "text/plain",
            "private-body-canary",
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "request.unsupported-media-type",
        ),
        (
            "application/json",
            oversized.as_str(),
            StatusCode::PAYLOAD_TOO_LARGE,
            "request.body-too-large",
        ),
    ] {
        let (status, problem) = raw_receipt(&fx, Some(&same_owner), media_type, text, false).await;
        assert_eq!(status, expected_status, "{problem}");
        assert_eq!(problem["code"], expected_code);
    }
    let (status, observed) = fx
        .post("/v1/appointments/receipt", &same_owner, key, body)
        .await;
    assert_eq!(status, StatusCode::OK, "{observed}");
    assert_eq!(observed, original);
    assert_eq!(claims_and_receipts(&fx).await, (1, 1));
}

/// Rewrite the retained current policy document so its identity sits under a
/// top-level `booking` member, which the policy model does not define,
/// leaving the required `project` block absent.
async fn retain_policy_identity_under_booking(fx: &Fixture) {
    let mut document = serde_json::to_value(read_policy(POLICY).expect("the current policy"))
        .expect("the policy serializes");
    let object = document.as_object_mut().expect("a policy object");
    let project = object.remove("project").expect("the project block");
    object.insert("booking".to_owned(), project);
    let updated = fx
        .admin
        .execute(
            "UPDATE scheduling_policy_revisions SET policy_document=$1",
            &[&document],
        )
        .await
        .expect("retain the document without its project block");
    assert!(updated > 0, "a retained document was rewritten");
}

/// A retained policy whose identity sits under a `booking` member has no
/// `project` block, and no release this one upgrades from stored that shape.
/// Publication and the records swap refuse it as a corrupt database like any
/// other document the policy model does not read, never as an activation
/// refusal an operator could act on, and repeat nothing the document holds.
#[tokio::test]
async fn a_retained_policy_without_a_project_identity_is_refused_as_corrupt() {
    let fx = fixture().await;
    retain_policy_identity_under_booking(&fx).await;

    let mut replacement = read_policy(POLICY).expect("the current policy");
    replacement.project.version = "2".to_owned();
    let digest = replacement.policy_digest();
    let mut pool_ids: Vec<String> = replacement
        .offerings
        .iter()
        .filter_map(|offering| offering.exact_time.as_ref().map(|exact| exact.pool.clone()))
        .collect();
    pool_ids.sort();
    pool_ids.dedup();

    let publication = fx
        .owner
        .apply_policy(PROJECT_ID, &digest, &pool_ids, &replacement)
        .await
        .expect_err("a retained document without a project block is not read");
    let records = fx
        .owner
        .replace_facts(PROJECT_ID, &records_without(&[]))
        .await
        .expect_err("the records swap does not read it either");
    for refusal in [publication, records] {
        assert!(
            matches!(refusal, StoreError::Corrupt),
            "{refusal:?} is not the corrupt-database refusal"
        );
        assert!(!refusal.is_activation_refusal(), "{refusal:?}");
        let text = refusal.to_string();
        assert!(!text.contains("registry-updates"), "{text}");
    }
}

#[tokio::test]
async fn a_retained_policy_with_obsolete_windows_is_not_reinterpreted() {
    let fx = fixture().await;
    let mut document = serde_json::to_value(read_policy(POLICY).expect("current policy"))
        .expect("serialize current policy");
    document
        .as_object_mut()
        .unwrap()
        .insert("windows".to_owned(), json!([]));
    fx.admin
        .execute(
            "UPDATE scheduling_policy_revisions SET policy_document=$1",
            &[&document],
        )
        .await
        .expect("retain an obsolete policy member");
    let mut replacement = read_policy(POLICY).expect("current policy");
    replacement.project.version = "2".to_owned();
    let digest = replacement.policy_digest();
    let pool_ids: Vec<String> = replacement
        .offerings
        .iter()
        .filter_map(|offering| offering.exact_time.as_ref().map(|exact| exact.pool.clone()))
        .collect();
    let refusal = fx
        .owner
        .apply_policy(PROJECT_ID, &digest, &pool_ids, &replacement)
        .await
        .expect_err("an obsolete member is not silently discarded");
    assert!(matches!(refusal, StoreError::Corrupt));
}

#[tokio::test]
async fn a_policy_stored_by_an_earlier_release_is_refused_naming_the_removed_member() {
    let fx = fixture().await;
    let mut document = serde_json::to_value(read_policy(POLICY).expect("current policy"))
        .expect("serialize current policy");
    document.as_object_mut().unwrap().insert(
        "holidaySets".to_owned(),
        json!([{"id": "office", "revision": 1, "because": "Office closures", "dates": []}]),
    );
    fx.admin
        .execute(
            "UPDATE scheduling_policy_revisions SET policy_document=$1",
            &[&document],
        )
        .await
        .expect("retain a policy in the earlier release shape");
    let mut replacement = read_policy(POLICY).expect("current policy");
    replacement.project.version = "2".to_owned();
    let digest = replacement.policy_digest();
    let pool_ids: Vec<String> = replacement
        .offerings
        .iter()
        .filter_map(|offering| offering.exact_time.as_ref().map(|exact| exact.pool.clone()))
        .collect();
    let refusal = fx
        .owner
        .apply_policy(PROJECT_ID, &digest, &pool_ids, &replacement)
        .await
        .expect_err("a removed member is refused, not reinterpreted");
    assert!(
        matches!(refusal, StoreError::StoredByEarlierRelease { .. }),
        "{refusal:?}"
    );
    assert!(refusal.is_activation_refusal(), "{refusal:?}");
    let text = refusal.to_string();
    assert!(
        text.contains("stored by an earlier release") && text.contains("holidaySets[*].because"),
        "{text}"
    );
}

#[tokio::test]
async fn a_policy_stored_in_the_list_form_is_refused_naming_a_new_database() {
    let fx = fixture().await;
    let mut document = serde_json::to_value(read_policy(POLICY).expect("current policy"))
        .expect("serialize current policy");
    let listed: Vec<Value> = document["services"]
        .as_object()
        .expect("services are id-keyed")
        .iter()
        .map(|(id, service)| {
            let mut service = service.clone();
            service["id"] = json!(id);
            service
        })
        .collect();
    document["services"] = Value::Array(listed);
    fx.admin
        .execute(
            "UPDATE scheduling_policy_revisions SET policy_document=$1",
            &[&document],
        )
        .await
        .expect("retain a policy in the list form an earlier release stored");
    let mut replacement = read_policy(POLICY).expect("current policy");
    replacement.project.version = "2".to_owned();
    let digest = replacement.policy_digest();
    let pool_ids: Vec<String> = replacement
        .offerings
        .iter()
        .filter_map(|offering| offering.exact_time.as_ref().map(|exact| exact.pool.clone()))
        .collect();
    let refusal = fx
        .owner
        .apply_policy(PROJECT_ID, &digest, &pool_ids, &replacement)
        .await
        .expect_err("a list-form policy is refused, not reported as corrupt");
    assert!(
        matches!(
            refusal,
            StoreError::StoredByEarlierRelease {
                member: "services[*].id"
            }
        ),
        "{refusal:?}"
    );
    assert!(refusal.is_activation_refusal(), "{refusal:?}");
    let text = refusal.to_string();
    assert!(
        text.contains("services[*].id") && text.contains("start Booking from a new database"),
        "{text}"
    );
}

#[tokio::test]
async fn reapplying_a_policy_does_not_reconstruct_a_missing_retained_document() {
    let fx = fixture().await;
    fx.admin
        .batch_execute("UPDATE scheduling_policy_revisions SET policy_document=NULL")
        .await
        .expect("simulate a missing retained document");
    let policy = read_policy(POLICY).expect("current policy");
    let digest = policy.policy_digest();
    let pool_ids: Vec<String> = policy
        .offerings
        .iter()
        .filter_map(|offering| offering.exact_time.as_ref().map(|exact| exact.pool.clone()))
        .collect();
    let before = fx.store.booking_meta().await.expect("current identity");
    fx.owner
        .apply_policy(PROJECT_ID, &digest, &pool_ids, &policy)
        .await
        .expect("the same policy keeps its revision");
    assert_eq!(fx.store.booking_meta().await.unwrap(), before);
    let missing: bool = fx
        .admin
        .query_one(
            "SELECT bool_and(policy_document IS NULL) FROM scheduling_policy_revisions",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert!(
        missing,
        "publication must not reconstruct an earlier stored document"
    );
}

#[tokio::test]
async fn a_cleared_claim_owner_cannot_read_list_or_observe_a_retained_receipt() {
    let fx = fixture().await;
    let slot = first_slot(&fx, OFFERING, 300, 440).await;
    let mut admitted = admission(&fx, OFFERING, slot);
    admitted["externalReferences"] = json!([case_reference("owner-retention")]);
    let body = json!({"hold": null, "admission": admitted});
    let key = "owner-retention-receipt";
    let (status, original) = fx
        .post("/v1/appointments", &fx.agent, key, body.clone())
        .await;
    assert_eq!(status, StatusCode::CREATED, "{original}");
    let id = original["appointmentId"].as_str().unwrap();
    let claim_id = Uuid::parse_str(id).unwrap();
    let same_owner = token(json!({"sub":"principal-agent", "azp": CLIENT,
        "registry_scopes":"booking-read", "registry_actor_kind":"service"}));
    let (status, _) = fx
        .post("/v1/appointments/receipt", &same_owner, key, body.clone())
        .await;
    assert_eq!(status, StatusCode::OK);
    // Model the raw owner being cleared while the independent receipt window
    // still permits observation. Neither the receipt nor its digest is authority.
    begin_current_test_writer(&fx.admin).await;
    fx.admin
        .execute(
            "UPDATE scheduling_claims SET displayed_end=$1 WHERE claim_id=$2",
            &[&(pinned_now() - TimeDelta::days(8)), &claim_id],
        )
        .await
        .unwrap();
    commit_current_test_writer(&fx.admin).await;
    assert_eq!(
        fx.store
            .erase_expired_claim_owners(pinned_now(), 7)
            .await
            .unwrap(),
        1
    );
    for route in [
        format!("/v1/appointments/{id}"),
        format!("/v1/appointments/{id}/history"),
    ] {
        let (status, hidden) = fx.get(&route, &same_owner).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{hidden}");
        assert_eq!(hidden["code"], "operation.not-authorized");
    }
    let (status, page) = fx
        .get(
            &appointments_by_reference_uri("owner-retention", 10, None),
            &same_owner,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert_eq!(page["items"], json!([]));
    let (status, hidden) = fx
        .post("/v1/appointments/receipt", &same_owner, key, body.clone())
        .await;
    assert_eq!(
        status,
        StatusCode::CONFLICT,
        "a retained receipt must not restore an erased owner: {hidden}"
    );
    assert_eq!(hidden["code"], "receipt.unresolved");
    let (status, hidden) = fx.post("/v1/appointments", &fx.agent, key, body).await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "command replay must also respect erased ownership: {hidden}"
    );
    assert_eq!(hidden["code"], "operation.not-authorized");
}

#[tokio::test]
async fn an_erased_hold_owner_cannot_replay_a_retained_release_receipt() {
    let fx = fixture().await;
    let slot = first_slot(&fx, OFFERING, 300, 440).await;
    let (status, hold) = fx
        .post(
            "/v1/holds",
            &fx.agent,
            "owner-retention-release",
            admission(&fx, OFFERING, slot),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{hold}");
    let id = hold["holdId"].as_str().unwrap();
    let claim_id = Uuid::parse_str(id).unwrap();
    let route = format!("/v1/holds/{id}");
    assert_eq!(fx.delete(&route, &fx.agent).await.0, StatusCode::NO_CONTENT);
    assert_eq!(fx.delete(&route, &fx.agent).await.0, StatusCode::NO_CONTENT);
    begin_current_test_writer(&fx.admin).await;
    fx.admin
        .execute(
            "UPDATE scheduling_claims SET closed_at=$1 WHERE claim_id=$2",
            &[&(pinned_now() - TimeDelta::days(8)), &claim_id],
        )
        .await
        .unwrap();
    commit_current_test_writer(&fx.admin).await;
    assert_eq!(
        fx.store
            .erase_expired_claim_owners(pinned_now(), 7)
            .await
            .unwrap(),
        1
    );
    let (status, hidden) = fx.delete(&route, &fx.agent).await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "a retained empty release receipt must not restore an erased owner: {hidden}"
    );
    assert_eq!(hidden["code"], "operation.not-authorized");
}

#[tokio::test]
async fn claim_owner_retention_clears_only_elapsed_claims_and_preserves_the_ledger() {
    let now = pinned_now();
    let cutoff = now - TimeDelta::days(7);
    for (kind, state, end, expiry, closed, erased) in [
        (
            "booking",
            "active",
            now + TimeDelta::days(1),
            None,
            None,
            false,
        ),
        ("booking", "active", cutoff, None, None, true),
        (
            "booking",
            "active",
            cutoff + TimeDelta::seconds(1),
            None,
            None,
            false,
        ),
        (
            "booking",
            "cancelled",
            now + TimeDelta::days(1),
            None,
            Some(cutoff),
            true,
        ),
        (
            "hold",
            "active",
            now + TimeDelta::days(1),
            Some(cutoff),
            None,
            true,
        ),
        (
            "hold",
            "expired",
            now + TimeDelta::days(1),
            Some(cutoff),
            Some(now),
            true,
        ),
        (
            "hold",
            "released",
            now + TimeDelta::days(1),
            Some(now),
            Some(cutoff),
            true,
        ),
        (
            "hold",
            "consumed",
            now + TimeDelta::days(1),
            Some(now),
            Some(cutoff),
            true,
        ),
        (
            "hold",
            "active",
            now + TimeDelta::days(1),
            Some(now + TimeDelta::minutes(1)),
            None,
            false,
        ),
        (
            "hold",
            "released",
            now + TimeDelta::days(1),
            Some(now),
            Some(cutoff + TimeDelta::seconds(1)),
            false,
        ),
    ] {
        let fx = fixture().await;
        let slot = first_slot(&fx, OFFERING, 300, 440).await;
        let (status, original) = fx
            .post(
                "/v1/appointments",
                &fx.agent,
                "owner-window",
                json!({"hold": null, "admission": admission(&fx, OFFERING, slot)}),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{original}");
        let id = Uuid::parse_str(original["appointmentId"].as_str().unwrap()).unwrap();
        begin_current_test_writer(&fx.admin).await;
        fx.admin.execute(
            "UPDATE scheduling_claims SET kind=$1, state=$2, displayed_start=$3, displayed_end=$4, hold_expires_at=$5, closed_at=$6 WHERE claim_id=$7",
            &[&kind, &state, &(end-TimeDelta::minutes(30)), &end, &expiry, &closed, &id],
        ).await.unwrap();
        commit_current_test_writer(&fx.admin).await;
        let rows_before = committed_row_counts(&fx).await;
        let history_before = fx
            .admin
            .query_one(
                "SELECT jsonb_agg(to_jsonb(h) ORDER BY event_id) FROM scheduling_history h",
                &[],
            )
            .await
            .unwrap()
            .get::<_, Value>(0);
        let audit_before = fx.capture.entries();
        assert_eq!(
            fx.store.erase_expired_claim_owners(now, 7).await.unwrap(),
            u64::from(erased),
            "{kind}/{state}/{end}/{expiry:?}/{closed:?}"
        );
        let row = fx.admin.query_one("SELECT owner_issuer, owner_subject, owner_reference, owner_erased_at FROM scheduling_claims WHERE claim_id=$1", &[&id]).await.unwrap();
        if erased {
            assert!(row.get::<_, Option<String>>(0).is_none());
            assert!(row.get::<_, Option<String>>(1).is_none());
            let digest = row.get::<_, String>(2);
            assert!(digest.starts_with("sha256:"));
            assert_eq!(digest.len(), 71);
            use sha2::{Digest as _, Sha256};
            let mut expected = Sha256::new();
            expected.update(b"scheduling-claim-owner-v1");
            expected.update(id.as_bytes());
            for value in [ISSUER, "principal-agent"] {
                expected.update((value.len() as u64).to_be_bytes());
                expected.update(value.as_bytes());
            }
            assert_eq!(
                digest,
                format!(
                    "sha256:{}",
                    expected
                        .finalize()
                        .iter()
                        .map(|byte| format!("{byte:02x}"))
                        .collect::<String>()
                )
            );
            assert_eq!(row.get::<_, DateTime<Utc>>(3), now);
            begin_current_test_writer(&fx.admin).await;
            assert!(fx.admin.execute("UPDATE scheduling_claims SET owner_issuer=$1, owner_subject=$2 WHERE claim_id=$3", &[&ISSUER, &"principal-agent", &id]).await.is_err(), "a tombstone cannot retain raw ownership");
            fx.admin
                .batch_execute("ROLLBACK")
                .await
                .expect("roll back the refused tombstone rewrite");
            assert!(!fx
                .store
                .claim(id)
                .await
                .unwrap()
                .unwrap()
                .is_owned_by(ISSUER, "principal-agent"));
        } else {
            assert_eq!(row.get::<_, String>(0), ISSUER);
            assert_eq!(row.get::<_, String>(1), "principal-agent");
            assert!(row.get::<_, Option<String>>(2).is_none());
            assert!(row.get::<_, Option<DateTime<Utc>>>(3).is_none());
        }
        assert_eq!(
            fx.store.erase_expired_claim_owners(now, 7).await.unwrap(),
            0
        );
        assert_eq!(committed_row_counts(&fx).await, rows_before);
        assert_eq!(
            fx.admin
                .query_one(
                    "SELECT jsonb_agg(to_jsonb(h) ORDER BY event_id) FROM scheduling_history h",
                    &[]
                )
                .await
                .unwrap()
                .get::<_, Value>(0),
            history_before
        );
        assert_eq!(fx.capture.entries(), audit_before);
    }
}

#[tokio::test]
async fn a_mutation_waiting_on_owner_erasure_rechecks_ownership_before_writing() {
    let fx = fixture().await;
    let (id, revision) = booked(&fx, 300, 440, "owner-race").await;
    let next = first_slot(&fx, OFFERING, 500, 700).await;
    let body = json!({"observedRevision": revision, "admission": admission(&fx, OFFERING, next)});
    let http = fx.http.clone();
    let agent = fx.agent.clone();
    let claim_id = Uuid::parse_str(&id).unwrap();
    let mut admin = fx.admin;
    let eraser = admin.transaction().await.unwrap();
    eraser
        .query_one(
            "SELECT claim_id FROM scheduling_claims WHERE claim_id=$1 FOR UPDATE",
            &[&claim_id],
        )
        .await
        .unwrap();
    let pid: i32 = eraser
        .query_one("SELECT pg_backend_pid()", &[])
        .await
        .unwrap()
        .get(0);
    let mutation = tokio::spawn(send(
        http,
        "POST".to_owned(),
        format!("/v1/appointments/{id}/reschedule"),
        agent,
        Some("owner-race-move".to_owned()),
        Some(body),
    ));
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    loop {
        let waiting: bool = eraser
            .query_one(
                "SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE $1=ANY(pg_blocking_pids(pid)))",
                &[&pid],
            )
            .await
            .unwrap()
            .get(0);
        if waiting {
            break;
        }
        assert!(
            !mutation.is_finished(),
            "mutation finished before reaching the erasure lock"
        );
        assert!(
            std::time::Instant::now() < deadline,
            "mutation never waited on erasure"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    eraser
        .batch_execute("SET LOCAL registry_scheduling.allocation_writer = 'v2'")
        .await
        .unwrap();
    eraser.execute("UPDATE scheduling_claims SET owner_issuer=NULL, owner_subject=NULL, owner_reference='sha256:' || repeat('a',64), owner_erased_at=$1 WHERE claim_id=$2", &[&pinned_now(), &claim_id]).await.unwrap();
    eraser.commit().await.unwrap();
    let (status, problem) = mutation.await.unwrap();
    assert_eq!(status, StatusCode::FORBIDDEN, "{problem}");
    assert_eq!(problem["code"], "operation.not-authorized");
    assert_eq!(
        fx.store.claim(claim_id).await.unwrap().unwrap().revision,
        i64::try_from(revision).unwrap()
    );
}

#[tokio::test]
async fn erased_hold_owners_do_not_hide_the_callers_remaining_hold_ceiling() {
    let fx = fixture().await;
    let mut holds = Vec::new();
    for (key, from, to) in [
        ("owner-ceiling-expired", 300, 440),
        ("owner-ceiling-live", 500, 640),
    ] {
        let slot = first_slot(&fx, OFFERING, from, to).await;
        let (status, hold) = fx
            .post("/v1/holds", &fx.agent, key, admission(&fx, OFFERING, slot))
            .await;
        assert_eq!(status, StatusCode::CREATED, "{hold}");
        holds.push(Uuid::parse_str(hold["holdId"].as_str().unwrap()).unwrap());
    }
    begin_current_test_writer(&fx.admin).await;
    fx.admin
        .execute(
            "UPDATE scheduling_claims SET hold_expires_at=$1 WHERE claim_id=$2",
            &[&(pinned_now() - TimeDelta::days(8)), &holds[0]],
        )
        .await
        .unwrap();
    commit_current_test_writer(&fx.admin).await;
    assert_eq!(
        fx.store
            .erase_expired_claim_owners(pinned_now(), 7)
            .await
            .unwrap(),
        1
    );
    assert!(fx
        .store
        .claim(holds[0])
        .await
        .unwrap()
        .unwrap()
        .owner
        .is_none());
    assert!(fx
        .store
        .claim(holds[1])
        .await
        .unwrap()
        .unwrap()
        .is_owned_by(ISSUER, "principal-agent"));
    let slot = first_slot(&fx, OFFERING, 700, 840).await;
    let (status, held) = fx
        .post(
            "/v1/holds",
            &fx.agent,
            "owner-ceiling-replacement",
            admission(&fx, OFFERING, slot),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{held}");
    let slot = first_slot(&fx, OFFERING, 900, 1040).await;
    let (status, refused) = fx
        .post(
            "/v1/holds",
            &fx.agent,
            "owner-ceiling-over",
            admission(&fx, OFFERING, slot),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{refused}");
    assert_eq!(refused["code"], "capacity.exhausted");
}

mod terminal_retention {
    //! Terminal metadata retention preserves actionable work, replay windows,
    //! shared-event dependencies, and spent-key tombstones.
    use super::*;

    /// Exercise the runtime retention passes with an explicit clock.
    /// Receipt retention is seven days in this fixture; owner retention is
    /// independently thirty days so these checks isolate terminal metadata.
    async fn retention_tick(fx: &Fixture, now: DateTime<Utc>) {
        fx.store.erase_expired_cursors(now).await.unwrap();
        fx.store.erase_expired_claim_owners(now, 30).await.unwrap();
        fx.store.erase_expired_attempts(now).await.unwrap();
        fx.store.erase_terminal_dispatch(now, 7).await.unwrap();
    }

    async fn book(fx: &Fixture, index: i64) -> (String, Value) {
        let slot = first_slot(fx, OFFERING, 90 + index * 90, 200 + index * 90).await;
        let booking = json!({"hold": null, "admission": admission(fx, OFFERING, slot)});
        let (status, appointment) = fx
            .post(
                "/v1/appointments",
                &fx.agent,
                &format!("canary-retention-{index}"),
                booking.clone(),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{appointment}");
        (
            appointment["appointmentId"].as_str().unwrap().to_owned(),
            booking,
        )
    }

    async fn rows(fx: &Fixture, table: &str) -> Value {
        fx.admin.query_one(
        &format!("SELECT COALESCE(jsonb_agg(to_jsonb(t) ORDER BY to_jsonb(t)::text), '[]'::jsonb) FROM {table} t"),
        &[],
    ).await.unwrap().get(0)
    }

    #[tokio::test]
    async fn outbox_retention_uses_receipt_cutoff_for_every_purpose_and_preserves_actionable_work_and_tombstones(
    ) {
        let fx = fixture().await;
        let (appointment, booking) = book(&fx, 0).await;
        let claim = Uuid::parse_str(&appointment).unwrap();
        let now = pinned_now() + TimeDelta::days(8);
        let cutoff = now - TimeDelta::days(7);
        let old = cutoff - TimeDelta::microseconds(1);
        let recent = cutoff + TimeDelta::microseconds(1);
        let mut cases = Vec::new();
        // A leased intent may have an uncertain in-flight send. Intents set
        // aside as local or failed remain operator-visible accounting rather
        // than being presumed disposable. Every purpose is terminal dispatch
        // metadata once delivered, so the receipt cutoff applies to
        // confirmations, changes and cancellations exactly as it does to
        // reminders. A reminder cancelled before any attempt or set aside as
        // superseded needs nobody, so it ages out on the same cutoff.
        for (purpose, state, attempts, terminal_at, class, remove) in [
            ("reminder", "delivered", 1_i16, old, None, true),
            ("reminder", "delivered", 1, cutoff, None, true),
            ("reminder", "delivered", 1, recent, None, false),
            ("confirmation", "delivered", 1, old, None, true),
            ("confirmation", "delivered", 1, recent, None, false),
            ("change", "delivered", 1, cutoff, None, true),
            ("change", "delivered", 1, recent, None, false),
            ("cancellation", "delivered", 1, old, None, true),
            ("cancellation", "delivered", 1, recent, None, false),
            ("cancellation", "pending", 1, old, None, false),
            ("reminder", "pending", 0, old, None, false),
            ("reminder", "pending", 1, old, None, false),
            (
                "reminder",
                "pending",
                1,
                now + TimeDelta::minutes(1),
                None,
                false,
            ),
            ("reminder", "leased", 1, old, None, false),
            (
                "reminder",
                "dead-lettered",
                1,
                old,
                Some("destination_unconfigured"),
                false,
            ),
            (
                "reminder",
                "dead-lettered",
                8,
                old,
                Some("delivery_failed"),
                false,
            ),
            (
                "reminder",
                "dead-lettered",
                1,
                old,
                Some("superseded"),
                true,
            ),
            (
                "reminder",
                "dead-lettered",
                1,
                cutoff,
                Some("superseded"),
                true,
            ),
            (
                "reminder",
                "dead-lettered",
                1,
                recent,
                Some("superseded"),
                false,
            ),
            ("reminder", "cancelled", 0, old, None, true),
            ("reminder", "cancelled", 0, cutoff, None, true),
            ("reminder", "cancelled", 0, recent, None, false),
            (
                "reminder",
                "expired",
                0,
                old,
                Some("delivery_unreadable"),
                false,
            ),
        ] {
            let id = Uuid::new_v4();
            fx.admin
                .execute(
                    "INSERT INTO scheduling_outbox
             (outbox_id,purpose,generation,state,attempt,next_attempt_at,attempt_started_at,
              lease_expires_at,lease_token,delivered_at,dead_lettered_at,expired_at,claim_id,
              appointment_revision,due_at,payload,created_at,last_failure_class,updated_at)
             VALUES ($1,$7,1,$4,$5,
                     CASE WHEN $4='pending' THEN $6::timestamptz END,
                     CASE WHEN $4='leased' THEN $6::timestamptz END,
                     CASE WHEN $4='leased' THEN $6::timestamptz + interval '10 seconds' END,
                     CASE WHEN $4='leased' THEN gen_random_uuid() END,
                     CASE WHEN $4='delivered' THEN $6::timestamptz END,
                     CASE WHEN $4='dead-lettered' THEN $6::timestamptz END,
                     CASE WHEN $4='expired' THEN $6::timestamptz END,
                     $2,1,$3,'{}'::jsonb,$3,$8,
                     CASE WHEN $4='cancelled' THEN $6::timestamptz
                          ELSE transaction_timestamp() END)",
                    &[
                        &id,
                        &claim,
                        &old,
                        &state,
                        &attempts,
                        &terminal_at,
                        &purpose,
                        &class,
                    ],
                )
                .await
                .unwrap();
            cases.push((id, purpose, remove));
        }
        let claims = rows(&fx, "scheduling_claims").await;
        let history = rows(&fx, "scheduling_history").await;
        let audit = fx.capture.entries();
        retention_tick(&fx, now).await;
        assert_eq!(rows(&fx, "scheduling_claims").await, claims);
        assert_eq!(rows(&fx, "scheduling_history").await, history);
        assert_eq!(fx.capture.entries(), audit);
        let (status, problem) = fx
            .post("/v1/appointments", &fx.agent, "canary-retention-0", booking)
            .await;
        assert_eq!(status, StatusCode::GONE);
        assert_eq!(problem["code"], "idempotency.expired");
        // Check protected rows first so the baseline failure names missing
        // terminal cleanup only after the independent preservation checks pass.
        cases.sort_by_key(|(_, _, remove)| *remove);
        for (id, purpose, remove) in cases {
            let exists = fx
                .admin
                .query_opt("SELECT 1 FROM scheduling_outbox WHERE outbox_id=$1", &[&id])
                .await
                .unwrap()
                .is_some();
            assert_eq!(
                exists, !remove,
                "{purpose} intent {id}: only settled rows at or before receipt cutoff are disposable"
            );
        }
        let after = rows(&fx, "scheduling_outbox").await;
        let tombstones = rows(&fx, "scheduling_attempts").await;
        retention_tick(&fx, now).await;
        assert_eq!(rows(&fx, "scheduling_outbox").await, after);
        assert_eq!(rows(&fx, "scheduling_attempts").await, tombstones);
    }

    #[tokio::test]
    async fn hook_retention_preserves_replay_and_leases_and_removes_dependents_before_events() {
        let fx = hook_fixture().await;
        let now = pinned_now() + TimeDelta::days(8);
        let cutoff = now - TimeDelta::days(7);
        let old = cutoff - TimeDelta::microseconds(1);
        let recent = cutoff + TimeDelta::microseconds(1);
        let mut cases = Vec::new();
        for (index, (state, terminal_at, expired, remove)) in [
            ("delivered", old, false, true),
            ("delivered", cutoff, false, true),
            ("delivered", recent, false, false),
            ("pending", old, false, false),
            ("leased", old, false, false),
            ("dead-lettered", old, false, false),
            ("dead-lettered", old, true, true),
            ("dead-lettered", cutoff, true, true),
            ("dead-lettered", recent, true, false),
            ("expired", old, true, true),
            ("expired", recent, true, false),
        ]
        .into_iter()
        .enumerate()
        {
            let (appointment, _) = book(&fx, index as i64).await;
            let event: Uuid = fx
                .admin
                .query_one(
                    "SELECT event_id FROM registry_outbox WHERE record_reference=$1",
                    &[&format!("/v1/appointments/{appointment}")],
                )
                .await
                .unwrap()
                .get(0);
            fx.admin
                .execute(
                    "UPDATE registry_outbox SET payload_expires_at=$2,
             payload=CASE WHEN $3 THEN NULL ELSE payload END WHERE event_id=$1",
                    &[
                        &event,
                        &if expired {
                            old
                        } else {
                            now + TimeDelta::days(1)
                        },
                        &expired,
                    ],
                )
                .await
                .unwrap();
            fx.admin
                .execute(
                    "UPDATE registry_webhook_deliveries SET operator_replay=true WHERE event_id=$1",
                    &[&event],
                )
                .await
                .unwrap();
            fx.admin
            .execute(
                "UPDATE registry_webhook_delivery_state SET state=$2, attempt=1,
             next_attempt_at=CASE WHEN $2='pending' THEN $3::timestamptz ELSE NULL END,
             attempt_started_at=CASE WHEN $2='leased' THEN $4::timestamptz ELSE NULL END,
             lease_expires_at=CASE WHEN $2='leased' THEN $4::timestamptz + interval '1 minute' ELSE NULL END,
             lease_token=CASE WHEN $2='leased' THEN $5::uuid ELSE NULL END,
             delivered_at=CASE WHEN $2='delivered' THEN $3::timestamptz ELSE NULL END,
             dead_lettered_at=CASE WHEN $2='dead-lettered' THEN $3::timestamptz ELSE NULL END,
             dead_letter_reason=CASE WHEN $2='dead-lettered' THEN
                 CASE WHEN $6 THEN 'http-non-success' ELSE 'worker-interrupted' END ELSE NULL END,
             expired_at=CASE WHEN $6 THEN
                 CASE WHEN $2='dead-lettered' THEN $4::timestamptz ELSE $3::timestamptz END
                 ELSE NULL END,
             updated_at=CASE WHEN $2='dead-lettered' AND $6 THEN $4::timestamptz ELSE $3::timestamptz END
             WHERE event_id=$1",
                &[
                    &event,
                    &state,
                    &terminal_at,
                    &now,
                    &Uuid::new_v4(),
                    &expired,
                ],
            )
            .await
            .unwrap();
            cases.push((event, remove));
        }
        // A pending sibling pins shared payload while its terminal sibling is
        // pruned. Live restrictive FKs require state -> delivery -> event order.
        let shared = cases[0].0;
        fx.admin
            .execute(
                "INSERT INTO registry_webhook_deliveries
         SELECT (jsonb_populate_record(NULL::registry_webhook_deliveries,
         to_jsonb(d) || '{\"compiled_delivery_id\":\"canary-retained-sibling\"}'::jsonb)).*
         FROM registry_webhook_deliveries d WHERE event_id=$1",
                &[&shared],
            )
            .await
            .unwrap();
        fx.admin
            .execute(
                "INSERT INTO registry_webhook_delivery_state
         (event_id,compiled_delivery_id,generation,state,attempt,next_attempt_at,updated_at)
         VALUES ($1,'canary-retained-sibling',1,'pending',0,$2,$2)",
                &[&shared, &old],
            )
            .await
            .unwrap();
        let mut protected = Vec::new();
        for (event, remove) in &cases {
            if !remove {
                let snapshot: Value = fx.admin.query_one(
                "SELECT jsonb_build_object('event',to_jsonb(o),'delivery',to_jsonb(d),'state',to_jsonb(s))
                 FROM registry_outbox o JOIN registry_webhook_deliveries d USING(event_id)
                 JOIN registry_webhook_delivery_state s USING(event_id,compiled_delivery_id)
                 WHERE o.event_id=$1",
                &[event],
            ).await.unwrap().get(0);
                protected.push((*event, snapshot));
            }
        }
        let audit = fx.capture.entries();
        retention_tick(&fx, now).await;
        for (event, before) in protected {
            let after: Value = fx.admin.query_one(
            "SELECT jsonb_build_object('event',to_jsonb(o),'delivery',to_jsonb(d),'state',to_jsonb(s))
             FROM registry_outbox o JOIN registry_webhook_deliveries d USING(event_id)
             JOIN registry_webhook_delivery_state s USING(event_id,compiled_delivery_id)
             WHERE o.event_id=$1",
            &[&event],
        ).await.unwrap().get(0);
            assert_eq!(
                after, before,
                "retained hooks keep payload, replay identity, and lease state"
            );
        }
        assert!(fx
        .admin
        .query_opt(
            "SELECT 1 FROM registry_webhook_delivery_state s JOIN registry_outbox o USING(event_id)
         WHERE s.event_id=$1 AND s.compiled_delivery_id='canary-retained-sibling'
         AND s.state='pending' AND o.payload IS NOT NULL",
            &[&shared],
        )
        .await
        .unwrap()
        .is_some());
        assert_eq!(
            fx.capture.entries(),
            audit,
            "metadata cleanup preserves audit evidence"
        );
        cases.sort_by_key(|(_, remove)| *remove);
        for (event, remove) in cases {
            for table in [
                "registry_webhook_delivery_state",
                "registry_webhook_deliveries",
            ] {
                let count: i64 = fx.admin.query_one(
                &format!("SELECT count(*) FROM {table} WHERE event_id=$1 AND compiled_delivery_id <> 'canary-retained-sibling'"),
                &[&event],
            ).await.unwrap().get(0);
                assert_eq!(count, i64::from(!remove), "{table} retention for {event}");
            }
            let exists = fx
                .admin
                .query_opt("SELECT 1 FROM registry_outbox WHERE event_id=$1", &[&event])
                .await
                .unwrap()
                .is_some();
            assert_eq!(
                exists,
                !remove || event == shared,
                "shared payload survives until its final dependent is gone"
            );
        }
        let remaining = rows(&fx, "registry_outbox").await;
        let states = rows(&fx, "registry_webhook_delivery_state").await;
        let deliveries = rows(&fx, "registry_webhook_deliveries").await;
        retention_tick(&fx, now).await;
        assert_eq!(rows(&fx, "registry_outbox").await, remaining);
        assert_eq!(rows(&fx, "registry_webhook_delivery_state").await, states);
        assert_eq!(rows(&fx, "registry_webhook_deliveries").await, deliveries);
    }

    #[tokio::test]
    async fn terminal_retention_is_bounded_and_dependent_failure_rolls_back_the_whole_batch() {
        let fx = hook_fixture().await;
        let (appointment, _) = book(&fx, 0).await;
        let claim = Uuid::parse_str(&appointment).unwrap();
        let now = pinned_now() + TimeDelta::days(8);
        let old = now - TimeDelta::days(7) - TimeDelta::seconds(1);
        fx.admin
            .execute(
                "INSERT INTO scheduling_outbox
         (outbox_id,purpose,generation,state,attempt,claim_id,appointment_revision,due_at,
          payload,created_at,delivered_at)
         SELECT gen_random_uuid(),'reminder',1,'delivered',1,$1,1,$2,'{}'::jsonb,$2,$2
         FROM generate_series(1,257)",
                &[&claim, &old],
            )
            .await
            .unwrap();
        let event: Uuid = fx
            .admin
            .query_one("SELECT event_id FROM registry_outbox", &[])
            .await
            .unwrap()
            .get(0);
        fx.admin
            .execute(
                "INSERT INTO registry_webhook_deliveries
         SELECT (jsonb_populate_record(NULL::registry_webhook_deliveries,
         to_jsonb(d) || jsonb_build_object('compiled_delivery_id','canary-batch-' || i))).*
         FROM registry_webhook_deliveries d CROSS JOIN generate_series(1,257) AS i
         WHERE event_id=$1",
                &[&event],
            )
            .await
            .unwrap();
        fx.admin
            .execute(
                "INSERT INTO registry_webhook_delivery_state
         (event_id,compiled_delivery_id,generation,state,attempt,delivered_at,updated_at)
         SELECT $1,'canary-batch-' || i,1,'delivered',1,$2,$2 FROM generate_series(1,257) AS i",
                &[&event, &old],
            )
            .await
            .unwrap();
        // A real dependent FK refuses metadata deletion after state deletion.
        // The reminder deletion earlier in the same transaction must roll back too.
        fx.admin
            .batch_execute(
                "CREATE TABLE canary_retention_dependency (
         event_id uuid NOT NULL, compiled_delivery_id text NOT NULL,
         FOREIGN KEY(event_id,compiled_delivery_id)
         REFERENCES registry_webhook_deliveries(event_id,compiled_delivery_id))",
            )
            .await
            .unwrap();
        fx.admin
            .execute(
                "INSERT INTO canary_retention_dependency VALUES ($1,'canary-batch-1')",
                &[&event],
            )
            .await
            .unwrap();
        let reminders = rows(&fx, "scheduling_outbox").await;
        let states = rows(&fx, "registry_webhook_delivery_state").await;
        let deliveries = rows(&fx, "registry_webhook_deliveries").await;
        // The refusal names its value-free cause, so an operator can tell a
        // pass that fails on every tick from a transient failure.
        let refused = fx.store.erase_terminal_dispatch(now, 7).await.unwrap_err();
        let reported = refused.to_string();
        assert!(
            reported.ends_with("SQLSTATE 23503"),
            "the retention failure names the foreign-key SQLSTATE: {reported}"
        );
        assert!(
            !reported.contains("canary"),
            "the retention failure carries no row or object values: {reported}"
        );
        assert_eq!(rows(&fx, "scheduling_outbox").await, reminders);
        assert_eq!(rows(&fx, "registry_webhook_delivery_state").await, states);
        assert_eq!(rows(&fx, "registry_webhook_deliveries").await, deliveries);
        fx.admin
            .execute("DELETE FROM canary_retention_dependency", &[])
            .await
            .unwrap();
        assert_eq!(fx.store.erase_terminal_dispatch(now, 7).await.unwrap(), 512);
        assert_eq!(fx.store.erase_terminal_dispatch(now, 7).await.unwrap(), 2);
        assert_eq!(fx.store.erase_terminal_dispatch(now, 7).await.unwrap(), 0);
        let surviving: i64 = fx.admin.query_one(
        "SELECT count(*) FROM registry_webhook_delivery_state s JOIN registry_outbox o USING(event_id)
         WHERE s.state='pending' AND o.payload IS NOT NULL", &[],
    ).await.unwrap().get(0);
        assert_eq!(
            surviving, 1,
            "the original pending hook pins its shared event"
        );
    }
}

/// The queue depths the metrics listener samples, read from real rows.
mod queue_depth {
    use super::*;

    #[tokio::test]
    async fn outbox_and_hook_depths_report_stored_states_and_the_oldest_pending_age() {
        let fx = hook_fixture().await;
        let slot = first_slot(&fx, OFFERING, 90, 200).await;
        let booking = json!({"hold": null, "admission": admission(&fx, OFFERING, slot)});
        let (status, appointment) = fx
            .post("/v1/appointments", &fx.agent, "queue-depth-0", booking)
            .await;
        assert_eq!(status, StatusCode::CREATED, "{appointment}");
        let claim = Uuid::parse_str(appointment["appointmentId"].as_str().unwrap()).unwrap();
        let now: DateTime<Utc> = fx
            .admin
            .query_one("SELECT transaction_timestamp()", &[])
            .await
            .unwrap()
            .get(0);
        let earliest = now - TimeDelta::seconds(120);
        fx.admin
            .execute(
                "UPDATE scheduling_outbox SET next_attempt_at=$2 \
                 WHERE claim_id=$1 AND purpose='confirmation'",
                &[&claim, &earliest],
            )
            .await
            .unwrap();
        fx.admin
            .execute(
                "INSERT INTO scheduling_outbox
         (outbox_id,purpose,generation,state,attempt,claim_id,appointment_revision,due_at,
          payload,created_at,dead_lettered_at,last_failure_class)
         VALUES (gen_random_uuid(),'change',1,'dead-lettered',3,$1,1,$2,'{}'::jsonb,$2,$2,
                 'superseded')",
                &[&claim, &earliest],
            )
            .await
            .unwrap();
        fx.admin
            .execute(
                "UPDATE registry_webhook_delivery_state SET state='dead-lettered', attempt=1,
                 next_attempt_at=NULL, dead_lettered_at=$1, dead_letter_reason='http-non-success',
                 updated_at=$1",
                &[&now],
            )
            .await
            .unwrap();

        // An intent still waiting out its back-off is not overdue, however old
        // its due time.
        fx.admin
            .execute(
                "INSERT INTO scheduling_outbox
         (outbox_id,purpose,generation,state,attempt,next_attempt_at,claim_id,
          appointment_revision,due_at,payload,created_at)
         VALUES (gen_random_uuid(),'change',2,'pending',1,$2,$1,1,$3,'{}'::jsonb,$3)",
                &[
                    &claim,
                    &(now + TimeDelta::hours(1)),
                    &(earliest - TimeDelta::hours(5)),
                ],
            )
            .await
            .unwrap();
        // A retried intent whose back-off has just ended is measured from the
        // end of the back-off, not from its original due time.
        fx.admin
            .execute(
                "INSERT INTO scheduling_outbox
         (outbox_id,purpose,generation,state,attempt,next_attempt_at,claim_id,
          appointment_revision,due_at,payload,created_at)
         VALUES (gen_random_uuid(),'change',3,'pending',2,$2,$1,1,$3,'{}'::jsonb,$3)",
                &[
                    &claim,
                    &(now - TimeDelta::seconds(30)),
                    &(earliest - TimeDelta::hours(5)),
                ],
            )
            .await
            .unwrap();
        let outbox = fx
            .store
            .outbox_depth(deadline())
            .await
            .expect("sample the outbox");
        let count = |state: &str| {
            outbox
                .by_state
                .iter()
                .find(|(stored, _)| stored == state)
                .map_or(0, |(_, count)| *count)
        };
        assert_eq!(count("dead-lettered"), 1);
        assert!(count("pending") >= 1);
        assert!(
            (120..=125).contains(&outbox.oldest_pending_age_seconds),
            "expected ~120s oldest pending age, got {}",
            outbox.oldest_pending_age_seconds
        );

        let hooks = fx
            .store
            .hook_delivery_depth(now, deadline())
            .await
            .expect("sample the hook deliveries");
        let dead: i64 = hooks
            .by_state
            .iter()
            .filter(|(state, _)| state == "dead-lettered")
            .map(|(_, count)| *count)
            .sum();
        assert!(dead >= 1, "{hooks:?}");
        assert!(hooks.by_state.iter().all(|(state, _)| state != "pending"));
        assert_eq!(hooks.oldest_pending_age_seconds, 0);
    }

    #[tokio::test]
    async fn the_hook_age_measures_from_when_the_pending_event_was_captured() {
        let fx = hook_fixture().await;
        let slot = first_slot(&fx, OFFERING, 90, 200).await;
        let booking = json!({"hold": null, "admission": admission(&fx, OFFERING, slot)});
        let (status, appointment) = fx
            .post("/v1/appointments", &fx.agent, "queue-depth-1", booking)
            .await;
        assert_eq!(status, StatusCode::CREATED, "{appointment}");
        let now: DateTime<Utc> = fx
            .admin
            .query_one("SELECT now()", &[])
            .await
            .unwrap()
            .get(0);
        fx.admin
            .execute(
                "UPDATE registry_outbox SET created_at=$1",
                &[&(now - TimeDelta::seconds(300))],
            )
            .await
            .unwrap();
        let hooks = fx
            .store
            .hook_delivery_depth(now, deadline())
            .await
            .expect("sample the hook deliveries");
        assert!(
            hooks
                .by_state
                .iter()
                .any(|(state, n)| state == "pending" && *n >= 1),
            "{hooks:?}"
        );
        assert_eq!(hooks.oldest_pending_age_seconds, 300);
    }

    fn deadline() -> registry_platform_metrics::ScrapeDeadline {
        registry_platform_metrics::ScrapeDeadline::from(std::time::Instant::now())
    }

    /// A queue read that waits on a lock is cancelled by the server when the
    /// scrape deadline passes. Its gauges are omitted and the failure is
    /// counted once. The read after it has no time left, so it fails too and
    /// never waits.
    #[tokio::test]
    async fn a_queue_read_stuck_on_a_lock_is_cancelled_on_the_server_and_counted_once() {
        let fx = hook_fixture().await;
        let metrics = registry_booking::metrics::Metrics::default();
        fx.admin
            .batch_execute("BEGIN; LOCK TABLE scheduling_outbox IN ACCESS EXCLUSIVE MODE;")
            .await
            .unwrap();
        let short = registry_platform_metrics::ScrapeDeadline::with_budget(
            std::time::Instant::now(),
            std::time::Duration::from_millis(600),
        );
        // The lock is held until the scrape has answered, so only its own
        // deadline can end the read.
        let text = tokio::time::timeout(
            std::time::Duration::from_secs(30),
            registry_booking::metrics::scrape(&metrics, &fx.store, short),
        )
        .await
        .expect("the scrape ends the read that waits");
        let mut waiting = i64::MAX;
        for _ in 0..600 {
            waiting = fx
                .admin
                .query_one(
                    "SELECT count(*) FROM pg_stat_activity \
                     WHERE wait_event_type = 'Lock' AND query LIKE '%SELECT state, count(*) FROM scheduling_outbox%' \
                       AND pid <> pg_backend_pid()",
                    &[],
                )
                .await
                .unwrap()
                .get(0);
            if waiting == 0 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        fx.admin.batch_execute("ROLLBACK").await.unwrap();
        assert_eq!(waiting, 0, "the server cancelled the read");
        assert!(!text.contains("booking_outbox_items{"), "{text}");
        assert!(
            text.contains("booking_metrics_sample_failures_total{queue=\"outbox\"} 1"),
            "{text}"
        );
        assert!(
            text.contains("booking_metrics_sample_failures_total{queue=\"hook-deliveries\"} 1"),
            "the read after a spent deadline has no time left: {text}"
        );
        assert!(text.contains("booking_worker_last_success_age_seconds{worker=\"retention\"}"));
    }

    /// A read that starts with the budget spent fails as `no-time-left`
    /// without starting, not as a `timeout` after taking a connection.
    #[tokio::test]
    async fn a_scrape_with_no_time_left_fails_each_queue_as_no_time_left() {
        use tracing::instrument::WithSubscriber as _;
        let fx = hook_fixture().await;
        let metrics = registry_booking::metrics::Metrics::default();
        let logs = registry_platform_testing::CapturedDiagnosticLogs::default();
        let spent = registry_platform_metrics::ScrapeDeadline::with_budget(
            std::time::Instant::now(),
            std::time::Duration::ZERO,
        );
        let text = registry_booking::metrics::scrape(&metrics, &fx.store, spent)
            .with_subscriber(logs.subscriber_with_max_level(tracing::Level::WARN))
            .await;
        for queue in ["outbox", "hook-deliveries"] {
            assert!(
                text.contains(&format!(
                    "booking_metrics_sample_failures_total{{queue=\"{queue}\"}} 1"
                )),
                "{text}"
            );
        }
        let logged = logs.text();
        assert_eq!(logged.matches("no-time-left").count(), 2, "{logged}");
        assert!(!logged.contains("\"timeout\""), "{logged}");
    }

    #[tokio::test]
    async fn the_metrics_listener_serves_sampled_queues_and_nothing_else() {
        use tower::ServiceExt;
        let fx = hook_fixture().await;
        let metrics = Arc::new(registry_booking::metrics::Metrics::default());
        let app = registry_booking::http::metrics_router(
            metrics,
            fx.store.clone(),
            registry_platform_config::Posture::Development,
        );
        let response = app
            .clone()
            .oneshot(
                axum::http::Request::get("/metrics")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()["registry-posture"], "development");
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let text = String::from_utf8(body.to_vec()).unwrap();
        assert!(
            text.contains("booking_outbox_items{state=\"dead-lettered\"} 0"),
            "{text}"
        );
        assert!(
            text.contains("booking_hook_deliveries{state=\"pending\"}"),
            "{text}"
        );
        assert!(text.contains("booking_worker_last_success_age_seconds{worker=\"retention\"}"));
        let other = app
            .oneshot(
                axum::http::Request::get("/v1/appointments")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(other.status(), StatusCode::NOT_FOUND);
    }

    fn gauge_value(exposition: &str, metric: &str) -> i64 {
        let prefix = format!("{metric} ");
        exposition
            .lines()
            .find_map(|line| line.strip_prefix(&prefix))
            .unwrap_or_else(|| panic!("missing gauge {metric} in:\n{exposition}"))
            .parse::<i64>()
            .unwrap_or_else(|error| panic!("invalid gauge {metric}: {error}"))
    }

    #[tokio::test]
    async fn outbox_depth_uses_the_database_clock_regardless_of_application_clock_skew() {
        let fx = hook_fixture().await;
        let database_now: DateTime<Utc> = fx
            .admin
            .query_one("SELECT transaction_timestamp()", &[])
            .await
            .expect("read database clock")
            .get(0);
        assert!(
            pinned_now() > database_now,
            "fixture application clock must run ahead of the database clock"
        );

        let slot = first_slot(&fx, OFFERING, 90, 200).await;
        let booking = json!({"hold": null, "admission": admission(&fx, OFFERING, slot)});
        let (status, appointment) = fx
            .post(
                "/v1/appointments",
                &fx.agent,
                "queue-depth-clock-skew",
                booking,
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{appointment}");
        let claim = Uuid::parse_str(appointment["appointmentId"].as_str().unwrap()).unwrap();

        let metrics = registry_booking::metrics::Metrics::default();

        // Application clock deliberately behind database time: a pending intent
        // already due on the database clock is still counted and aged on the
        // database clock rather than hidden by the filter.
        fx.admin
            .execute(
                "UPDATE scheduling_outbox \
                 SET next_attempt_at = transaction_timestamp() - interval '90 seconds' \
                 WHERE claim_id = $1 AND purpose = 'confirmation'",
                &[&claim],
            )
            .await
            .unwrap();
        let behind = database_now - TimeDelta::hours(1);
        fx.store.pin_clock(Arc::new(move || behind));
        let behind_text = registry_booking::metrics::scrape(&metrics, &fx.store, deadline()).await;
        let behind_age = gauge_value(&behind_text, "booking_outbox_oldest_pending_age_seconds");
        assert!(
            (90..=105).contains(&behind_age),
            "expected ~90s age on database clock when application clock is behind, got {behind_age}s:\n{behind_text}"
        );

        // Application clock ahead of database time: a freshly due immediate
        // intent is not inflated by the skew.
        fx.store.pin_clock(Arc::new(pinned_now));
        fx.admin
            .execute(
                "UPDATE scheduling_outbox \
                 SET next_attempt_at = transaction_timestamp() \
                 WHERE claim_id = $1 AND purpose = 'confirmation'",
                &[&claim],
            )
            .await
            .unwrap();
        let ahead_text = registry_booking::metrics::scrape(&metrics, &fx.store, deadline()).await;
        let ahead_age = gauge_value(&ahead_text, "booking_outbox_oldest_pending_age_seconds");
        assert!(
            (0..=10).contains(&ahead_age),
            "expected ~0s age for immediate intent when application clock is ahead, got {ahead_age}s:\n{ahead_text}"
        );

        // An intent still waiting out retry back-off on the database clock is
        // excluded even when the application clock has already passed it.
        fx.admin
            .execute(
                "UPDATE scheduling_outbox \
                 SET next_attempt_at = transaction_timestamp() + interval '1 hour' \
                 WHERE claim_id = $1 AND purpose = 'confirmation'",
                &[&claim],
            )
            .await
            .unwrap();
        let backoff_text = registry_booking::metrics::scrape(&metrics, &fx.store, deadline()).await;
        let backoff_age = gauge_value(&backoff_text, "booking_outbox_oldest_pending_age_seconds");
        assert_eq!(
            backoff_age, 0,
            "expected future back-off intent to be excluded despite application clock ahead:\n{backoff_text}"
        );
    }
}

/// Valid tokens that fail admission checks (unlisted client, kind conflict,
/// partial task grant, expired task grant) answer 403 `profile.not-authorized`
/// with no `WWW-Authenticate` header, and production bodies gain no fields.
#[tokio::test]
async fn admission_class_refusals_answer_403_without_bearer_challenge() {
    let fx = fixture().await;
    let http = fx.http_declared(registry_platform_config::Posture::Production);

    // 1. Unlisted client -> TokenClient
    let unlisted_client = token(json!({
        "sub": "principal-1",
        "azp": "unlisted-client",
        "registry_scopes": "booking-read",
        "registry_actor_kind": "service",
    }));
    // 2. Kind conflict -> ActorKind (issuer declares service, token claims human)
    let declared_service = router(HttpState {
        posture: registry_platform_config::PostureReport::new(
            registry_platform_config::DeclaredPosture {
                posture: registry_platform_config::Posture::Production,
                source: registry_platform_config::PostureSource::Flag,
            },
        ),
        service: fx.service.clone(),
        authenticator: Arc::new(authenticator_declaring(
            BTreeMap::new(),
            DeclaredKinds::Issuer(registry_platform_oidc::ActorKind::Service),
        )),
    });
    let kind_conflict = token(json!({
        "sub": "principal-1",
        "azp": CLIENT,
        "registry_scopes": "booking-read",
        "registry_actor_kind": "human",
    }));
    // 3. Partial task grant -> TaskGrantClaims
    let partial_grant = token(json!({
        "sub": "principal-1",
        "azp": CLIENT,
        "registry_scopes": "booking-read",
        "registry_actor_kind": "agent",
        "registry_grant_id": "11111111-1111-4111-8111-111111111111",
    }));
    // 4. Expired task grant -> TaskGrantExpired
    let mut expired_grant_claims = grant_claims();
    let expired_obj = expired_grant_claims.as_object_mut().unwrap();
    expired_obj.insert("sub".to_owned(), json!("principal-1"));
    expired_obj.insert("azp".to_owned(), json!(CLIENT));
    expired_obj.insert("registry_scopes".to_owned(), json!("booking-read"));
    expired_obj.insert("registry_grant_exp".to_owned(), json!(1_000_000_000));
    let expired_grant = token(expired_grant_claims);

    for (label, app, credential) in [
        ("token-client", http.clone(), unlisted_client),
        ("actor-kind-conflict", declared_service, kind_conflict),
        ("task-grant-claims", http.clone(), partial_grant),
        ("task-grant-expired", http, expired_grant),
    ] {
        let response = get_as(app, "/v1/services", &credential).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "{label}");
        assert!(
            response.headers().get("www-authenticate").is_none(),
            "{label} must not send WWW-Authenticate"
        );
        let body = problem_members(response).await;
        assert_eq!(
            body.get("code"),
            Some(&json!("profile.not-authorized")),
            "{label}: {body:?}"
        );
        assert!(!body.contains_key("failedCheck"), "{label}: {body:?}");
    }
}

/// Confirming an arrival-window hold takes no request body, so the store loads
/// the hold's duplicate key, takes the offering-wide duplicate advisory lock,
/// and re-checks active bookings across all windows of the offering. When
/// another window was booked under the same key while the hold was live,
/// confirmation is refused with `booking.duplicate-active` and the hold stays
/// active.
#[tokio::test]
async fn arrival_window_hold_confirmation_rechecks_global_duplicates_and_keeps_the_hold() {
    let policy = POLICY
        .replace(
            "      maximumRecipients: 1",
            "      maximumRecipients: 1\n      partyCounts: optional",
        )
        .replace(
            "holdPolicy:",
            "  registry-sessions:\n\
             \x20   service: registry-update\n\
             \x20   label: Registry sessions\n\
             \x20   mode: arrival-window\n\
             \x20   location: north-counter\n\
             \x20   because: test\n\
             \x20   duplicateActiveKey: subject\n\
             \x20   cancellationCutoffMinutes: 240\n\
             \x20   arrival:\n\
             \x20     leadTimeMinutes: 1\n\
             \x20     horizonDays: 60\n\
             holdPolicy:",
        );
    let first = multi_window::session("sessions-first", 1, multi_window::session_start(2), 10);
    let second = multi_window::session("sessions-second", 2, multi_window::session_start(3), 10);
    let fx = fixture_publishing(
        &policy,
        &["north-counter".to_owned(), "two-counter".to_owned()],
    )
    .await;
    let mut facts = records_without(&[]);
    facts.windows = vec![first.clone(), second.clone()];
    fx.owner
        .replace_facts(PROJECT_ID, &facts)
        .await
        .expect("publish the two arrival windows");

    let duplicate_key = "subject:arrival-hold-confirm";
    let mut held_admission = multi_window::session_admission(&fx, first.start, 1, None);
    held_admission["duplicateKey"] = json!(duplicate_key);
    let (status, hold) = fx
        .post(
            "/v1/holds",
            &fx.agent,
            "arrival-confirm-duplicate-hold",
            held_admission,
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{hold}");

    let mut standing_admission = multi_window::session_admission(&fx, second.start, 2, None);
    standing_admission["duplicateKey"] = json!(duplicate_key);
    let (status, created) = fx
        .post(
            "/v1/appointments",
            &fx.agent,
            "arrival-confirm-duplicate-booking",
            json!({"hold": null, "admission": standing_admission}),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");

    let hold_id = hold["holdId"].as_str().expect("hold id");
    let (status, refusal) = fx
        .post(
            "/v1/appointments",
            &fx.agent,
            "arrival-confirm-duplicate-refused",
            json!({"hold": hold_id, "admission": null}),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{refusal}");
    assert_eq!(refusal["code"], "booking.duplicate-active");

    let row = fx
        .admin
        .query_one(
            "SELECT \
               (SELECT state FROM scheduling_claims WHERE claim_id=$1), \
               (SELECT count(*) FROM scheduling_claims \
                WHERE kind='booking' AND state='active' AND duplicate_key=$2)",
            &[
                &Uuid::parse_str(hold_id).expect("hold UUID"),
                &duplicate_key,
            ],
        )
        .await
        .expect("read retained hold and booking count");
    assert_eq!(row.get::<_, String>(0), "active");
    assert_eq!(row.get::<_, i64>(1), 1);
}
