// SPDX-License-Identifier: Apache-2.0

//! Booking's closed after-commit appointment observer runtime.
//!
//! The shared hook crate owns the envelope and delivery state machine. This
//! module owns Booking's policy: appointment lifecycle and attendance triggers,
//! caller-selected projections over a closed set of non-attributable claim
//! fields, URL handlers only, exact deployment destination activation, and a
//! worker that can observe an answer but can never apply a proposal.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use registry_booking_core::{
    valid_identifier, APPOINTMENT_ATTENDANCE_OBSERVED_TRIGGER, APPOINTMENT_CANCELLED_TRIGGER,
    APPOINTMENT_CONFIRMED_TRIGGER, APPOINTMENT_OBSERVER_FIELDS, APPOINTMENT_RESCHEDULED_TRIGGER,
    ATTENDANCE_OBSERVER_FIELDS, CANCELLATION_OBSERVER_FIELDS,
};
use registry_platform_canonical_json::canonicalize_json;
use registry_platform_config::SecretResolver;
use registry_platform_crypto::delivery_signature::DeliveryKeyError;
use registry_platform_dispatch::postgres::PooledClient;
pub use registry_platform_hooks::delivery::BlockedDeliveries;
use registry_platform_hooks::delivery::{
    activate_url_hook_destinations, hook_audit_entry, insert_delivery, verify_active_package,
    ActivatedUrlHookDestinations, DeliveryAuditRecord, DeliveryCapture, DeliveryConfig,
    DeliveryConnection, DeliveryError, DeliveryOperationalEvent, DeliveryOutcome, DeliverySeams,
    DeliveryService, DeliveryWorker, HookHandlerBinding, NoLocalHandler, ProposalApplication,
    ProposalOutcome, ProposalReceiptRecovery, SharedUrlDestination, UrlHookActivationError,
    UrlHookDestinationConfig,
};
use registry_platform_hooks::{
    exponential_retry_delays_ms, validate_hooks, BoundedText, Causation, EnvelopeLimits,
    EventSubject, HookCapabilities, HookCapability, HookCapabilityError, HookDeclaration,
    HookEnvelope, HookHandlerKind, HookHandlerSource, HookPhase, MAX_REFUSAL_CODE_BYTES,
    MAX_REFUSAL_SUMMARY_BYTES,
};
use registry_platform_httputil::destination::MAX_DESTINATION_REQUEST_BODY_BYTES;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use tokio::sync::watch;
use tokio_postgres::Transaction;
use uuid::Uuid;

use crate::attendance::AttendanceObservation;
use crate::audit::{BookingAudit, BOOKING_AUDIT_SCHEMA};
use crate::config::{
    valid_logical_destination_id, MAX_HOOK_ATTEMPTS, MAX_HOOK_ATTEMPT_TIMEOUT_MILLISECONDS,
};
use crate::store::{activation_layout, ClaimRow, PostgresStore};

pub(crate) const CURRENT_KEY_MEMBER: &str = "hmacSha256KeyRef";
pub(crate) const PREVIOUS_KEY_MEMBER: &str = "previousHmacSha256KeyRef";

// A captured delivery is pinned to this digest. Changing the namespace
// would strand it even when the configured destination has not changed.
const DESTINATION_BINDING_SCHEMA: &str = "registry.scheduling-hook-destinations/v1";
const COMPILED_HOOK_SCHEMA: &str = "registry.booking-hooks/v1";
const DATA_SCHEMA_BINDING: &str = "registry.booking-hook-data/v1";
const ENTITY_ID: &str = "appointment";
/// The refusal code retained with a delivery whose destination answered with
/// a proposal. Each dotted segment is lowercase kebab-case.
const PROPOSAL_UNSUPPORTED_CODE: &str = "booking.hook.proposal-unsupported";

const INITIAL_BACKOFF_MS: u32 = 30_000;
const MAXIMUM_BACKOFF_MS: u32 = 3_600_000;
const BACKOFF_MULTIPLIER: u8 = 2;
const MAXIMUM_PAYLOAD_BYTES: usize = 16 * 1024;
const MINIMUM_RETENTION: Duration = Duration::from_secs(24 * 60 * 60);
const MAXIMUM_RETENTION: Duration = Duration::from_secs(30 * 24 * 60 * 60);
const IDENTITY_LOCK_TIMEOUT_MS: u32 = 5_000;

const _: () = assert!(MAXIMUM_PAYLOAD_BYTES <= MAX_DESTINATION_REQUEST_BODY_BYTES);

/// Value-free refusal from hook compilation or deployment activation.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum HookActivationError {
    #[error("the Booking hook declaration is invalid")]
    InvalidDeclaration,
    #[error("the Booking hook contract is unsupported")]
    UnsupportedContract,
    /// A declaration uses a part of the shared hook declaration outside the
    /// url-only capabilities Booking runs. The message leads with the
    /// shared `hook.capability.unsupported` code.
    #[error(
        "{}: Booking hook {index} uses `{}`, outside the url-only hook capabilities Booking runs",
        HookCapabilityError::CODE,
        capability.as_str()
    )]
    UnsupportedCapability {
        index: usize,
        capability: HookCapability,
    },
    #[error("the Booking hook destination inventory is incomplete")]
    DestinationInventoryMismatch,
    #[error("a Booking hook destination binding is invalid")]
    InvalidDestination,
    /// A destination's URL, transport or private range is refused. The
    /// message leads with the code and the pointer `bookingctl check` reports for
    /// the same runtime document.
    #[error("{code}: {pointer}: {message}. {suggested_action}")]
    DestinationRefused {
        code: String,
        pointer: String,
        message: String,
        suggested_action: String,
    },
    #[error("a Booking hook destination widens the fixed delivery budget")]
    DeliveryBudgetWidening,
    #[error("{0}")]
    SigningMaterial(String),
    #[error("the Booking hook runtime identity is invalid")]
    InvalidIdentity,
}

impl HookActivationError {
    /// The shared diagnostic code a refusal carries, when it has one.
    #[must_use]
    pub fn code(&self) -> Option<&str> {
        match self {
            Self::UnsupportedCapability { .. } => Some(HookCapabilityError::CODE),
            Self::DestinationRefused { code, .. } => Some(code),
            _ => None,
        }
    }

    /// The JSON pointer of the refused member in the runtime document, for a
    /// refusal `bookingctl check` positions at one.
    #[must_use]
    pub fn pointer(&self) -> Option<&str> {
        match self {
            Self::DestinationRefused { pointer, .. } => Some(pointer),
            _ => None,
        }
    }
}

/// The runtime document's pointer of the hook destinations, keyed by id.
const DESTINATIONS_POINTER: &str = "/destinations/hooks";

impl From<HookCapabilityError> for HookActivationError {
    fn from(error: HookCapabilityError) -> Self {
        Self::UnsupportedCapability {
            index: error.index,
            capability: error.capability,
        }
    }
}

/// Value-free refusal while capturing a committed appointment event.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum HookCaptureError {
    #[error("the Booking hook capture is invalid")]
    InvalidCapture,
    #[error("the Booking hook outbox is unavailable")]
    Unavailable,
}

/// The project identity a hook worker serves. `database_id` and
/// `package_digest` are what the activation record must still name in every
/// transaction before the worker reads or changes delivery state; the
/// deployment id and policy shape the events a capture writes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HookRuntimeIdentity {
    pub posture: registry_platform_config::Posture,
    pub database_id: String,
    pub package_digest: String,
    pub project_id: String,
    pub policy_revision: i64,
    pub policy_digest: String,
}

/// Validated and compiled Booking observer declarations.
#[derive(Clone, Debug)]
pub struct CompiledHooks {
    hooks: Vec<CompiledHook>,
    destination_ids: BTreeSet<String>,
    schema_fingerprint: String,
}

#[derive(Clone, Debug)]
struct CompiledHook {
    id: String,
    trigger: String,
    projection: Vec<String>,
    destination_id: String,
    data_schema: String,
}

impl CompiledHooks {
    /// Compile the shared declaration shape into Booking's closed observer
    /// contract. Callers may safely compile again at runtime even when the
    /// authored policy was checked earlier; no unchecked declaration reaches
    /// capture.
    pub fn compile(declarations: &[HookDeclaration]) -> Result<Self, HookActivationError> {
        validate_hooks(declarations).map_err(|_| HookActivationError::InvalidDeclaration)?;
        HookCapabilities::URL_ONLY.check_declarations(declarations)?;

        let mut hooks = Vec::with_capacity(declarations.len());
        let mut destination_ids = BTreeSet::new();
        for declaration in declarations {
            if !valid_identifier(&declaration.id) || declaration.phase != HookPhase::After {
                return Err(HookActivationError::UnsupportedContract);
            }
            let destination_id = match &declaration.handler {
                HookHandlerSource::Url { destination_id }
                    if valid_logical_destination_id(destination_id) =>
                {
                    destination_id.clone()
                }
                _ => return Err(HookActivationError::UnsupportedContract),
            };
            let allowed = projection_fields(&declaration.trigger)
                .ok_or(HookActivationError::UnsupportedContract)?;
            if declaration
                .projection
                .iter()
                .any(|field| !allowed.contains(&field.as_str()))
            {
                return Err(HookActivationError::UnsupportedContract);
            }
            let projection = declaration.projection.iter().cloned().collect::<Vec<_>>();
            let data_schema = data_schema(&declaration.trigger, &projection)?;
            destination_ids.insert(destination_id.clone());
            hooks.push(CompiledHook {
                id: declaration.id.clone(),
                trigger: declaration.trigger.clone(),
                projection,
                destination_id,
                data_schema,
            });
        }

        let fingerprint_value = json!({
            "schemaVersion": COMPILED_HOOK_SCHEMA,
            "hooks": hooks.iter().map(|hook| json!({
                "id": hook.id,
                "trigger": hook.trigger,
                "projection": hook.projection,
                "destinationId": hook.destination_id,
                "dataSchema": hook.data_schema,
            })).collect::<Vec<_>>(),
        });
        let schema_fingerprint = canonical_digest(&fingerprint_value)
            .map_err(|_| HookActivationError::InvalidDeclaration)?;
        Ok(Self {
            hooks,
            destination_ids,
            schema_fingerprint,
        })
    }

    #[must_use]
    pub fn schema_fingerprint(&self) -> &str {
        &self.schema_fingerprint
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.hooks.is_empty()
    }
}

/// Activated observer hooks and their exact deployment bindings.
#[derive(Clone)]
pub struct ActivatedHooks {
    compiled: Arc<CompiledHooks>,
    destinations: Arc<ActivatedDestinations>,
    identity: HookRuntimeIdentity,
    schema: String,
    delivery_source: String,
    payload_retention: Duration,
    retry_delays_ms: Arc<[i64]>,
}

impl std::fmt::Debug for ActivatedHooks {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ActivatedHooks")
            .field("hook_count", &self.compiled.hooks.len())
            .field("destination_count", &self.destinations.bindings.len())
            .field("schema_fingerprint", &self.compiled.schema_fingerprint)
            .field("identity", &self.identity)
            .field("payload_retention", &self.payload_retention)
            .finish()
    }
}

impl ActivatedHooks {
    /// Compile and activate the supplied destination inventory for one
    /// deployed Booking policy. It must cover every current declaration;
    /// additional explicit bindings remain available for retained delivery
    /// rows captured under an earlier policy. The runtime identity's posture
    /// controls which receiver responses the observer worker accepts.
    pub fn activate(
        declarations: &[HookDeclaration],
        configured: &BTreeMap<String, UrlHookDestinationConfig>,
        secrets: &SecretResolver,
        identity: HookRuntimeIdentity,
        database_schema: String,
        payload_retention: Duration,
    ) -> Result<Self, HookActivationError> {
        let compiled = Arc::new(CompiledHooks::compile(declarations)?);
        validate_identity(&identity, &database_schema, payload_retention)?;
        let destinations = Arc::new(activate_destinations(
            &compiled.destination_ids,
            configured,
            secrets,
            registry_platform_httputil::PeerPolicy::from_posture(identity.posture),
        )?);
        let delivery_source = format!("urn:registrystack:booking:{}", identity.project_id);
        Ok(Self {
            compiled,
            destinations,
            identity,
            schema: database_schema,
            delivery_source,
            payload_retention,
            retry_delays_ms: retry_delays_ms().into(),
        })
    }

    #[must_use]
    pub fn schema_fingerprint(&self) -> &str {
        self.compiled.schema_fingerprint()
    }

    /// Compile the hook declarations and activate every configured binding
    /// without a runtime identity. Plan uses these bindings to check the
    /// same signing keys a runtime would hold.
    pub fn activate_destination_bindings(
        declarations: &[HookDeclaration],
        configured: &BTreeMap<String, UrlHookDestinationConfig>,
        secrets: &SecretResolver,
    ) -> Result<ActivatedUrlHookDestinations, HookActivationError> {
        let compiled = CompiledHooks::compile(declarations)?;
        activate_destinations(
            &compiled.destination_ids,
            configured,
            secrets,
            registry_platform_httputil::PeerPolicy::RefuseDevelopmentPeer,
        )
    }

    pub(crate) fn destination_bindings(&self) -> &ActivatedUrlHookDestinations {
        &self.destinations
    }

    #[must_use]
    pub fn destination_binding_digest(&self) -> &str {
        &self.destinations.binding_digest
    }

    /// Capture one canonical envelope and one platform delivery row for every
    /// declaration matching `trigger`, in declaration order and inside the
    /// caller's appointment transaction.
    pub async fn capture(
        &self,
        transaction: &Transaction<'_>,
        trigger: &str,
        claim: &ClaimRow,
    ) -> Result<usize, HookCaptureError> {
        if projection_fields(trigger).is_none() || claim.revision <= 0 {
            return Err(HookCaptureError::InvalidCapture);
        }
        let record_reference = format!("/v1/appointments/{}", claim.claim_id);
        self.capture_projected(
            transaction,
            trigger,
            claim.revision,
            &record_reference,
            |hook| {
                projected_claim(
                    claim,
                    self.identity.policy_revision,
                    &hook.trigger,
                    &hook.projection,
                )
            },
        )
        .await
    }

    /// Capture the minimized attendance observation inside the same
    /// transaction that appends it. Corrections use the same trigger and
    /// carry their own globally monotonic attendance revision.
    pub async fn capture_attendance(
        &self,
        transaction: &Transaction<'_>,
        observation: &AttendanceObservation,
        policy_revision: i64,
    ) -> Result<usize, HookCaptureError> {
        if observation.appointment_revision <= 0 || observation.revision <= 0 {
            return Err(HookCaptureError::InvalidCapture);
        }
        let record_reference = format!("/v1/appointments/{}", observation.appointment_id);
        self.capture_projected(
            transaction,
            APPOINTMENT_ATTENDANCE_OBSERVED_TRIGGER,
            observation.appointment_revision,
            &record_reference,
            |hook| projected_attendance(observation, policy_revision, &hook.projection),
        )
        .await
    }

    async fn capture_projected(
        &self,
        transaction: &Transaction<'_>,
        trigger: &str,
        record_revision: i64,
        record_reference: &str,
        project: impl Fn(&CompiledHook) -> Result<Value, HookCaptureError>,
    ) -> Result<usize, HookCaptureError> {
        let matching = self
            .compiled
            .hooks
            .iter()
            .filter(|hook| hook.trigger == trigger)
            .collect::<Vec<_>>();
        if matching.is_empty() {
            return Ok(0);
        }

        let created_at = transaction
            .query_one(
                "SELECT date_trunc('milliseconds', transaction_timestamp())",
                &[],
            )
            .await
            .map_err(|_| HookCaptureError::Unavailable)?
            .try_get::<_, SystemTime>(0)
            .map_err(|_| HookCaptureError::Unavailable)?;
        let retention_seconds = i64::try_from(self.payload_retention.as_secs())
            .map_err(|_| HookCaptureError::InvalidCapture)?;
        let count = matching.len();
        for hook in matching {
            let event_id = Uuid::new_v4();
            let id = event_id.to_string();
            let data = project(hook)?;
            let envelope = HookEnvelope {
                id: id.clone(),
                event_type: hook.id.clone(),
                source: self.delivery_source.clone(),
                time: created_at.into(),
                subject: EventSubject::record(record_reference, record_revision),
                dataschema: hook.data_schema.clone(),
                data,
                causation: Causation::root(&id),
            };
            let payload = envelope
                .to_canonical_bytes(&EnvelopeLimits::tightened_to(MAXIMUM_PAYLOAD_BYTES))
                .map_err(|_| HookCaptureError::InvalidCapture)?;
            self.insert_outbox(
                transaction,
                event_id,
                hook,
                record_revision,
                record_reference,
                &payload,
                created_at,
                retention_seconds,
            )
            .await?;
            let destination = self
                .destinations
                .bindings
                .get(&hook.destination_id)
                .ok_or(HookCaptureError::InvalidCapture)?;
            insert_delivery(
                transaction,
                &self.schema,
                event_id,
                DeliveryCapture {
                    compiled_delivery_id: &hook.id,
                    handler_kind: HookHandlerKind::Url,
                    logical_destination_id: Some(&hook.destination_id),
                    destination_binding_digest: destination.binding_digest(),
                    package_revision: &self.identity.policy_digest,
                    schema_fingerprint: &self.compiled.schema_fingerprint,
                    data_schema: &hook.data_schema,
                    classification_ceiling: "restricted",
                    authentication_profile: "hmac-sha256-v1",
                    delivery_mode: "after-commit",
                    attempt_timeout_ms: i64::from(MAX_HOOK_ATTEMPT_TIMEOUT_MILLISECONDS),
                    initial_backoff_ms: i64::from(INITIAL_BACKOFF_MS),
                    maximum_backoff_ms: i64::from(MAXIMUM_BACKOFF_MS),
                    exponential_backoff_multiplier: i16::from(BACKOFF_MULTIPLIER),
                    maximum_attempts: i16::from(MAX_HOOK_ATTEMPTS),
                    retry_delays_ms: &self.retry_delays_ms,
                    maximum_payload_bytes: MAXIMUM_PAYLOAD_BYTES as i64,
                    payload: &payload,
                    deployed_attempt_timeout_ms: i64::try_from(
                        destination.attempt_timeout().as_millis(),
                    )
                    .map_err(|_| HookCaptureError::InvalidCapture)?,
                    deployed_maximum_attempts: i16::from(destination.maximum_attempts()),
                    dead_letter: "required",
                    operator_replay: false,
                },
            )
            .await
            .map_err(|_| HookCaptureError::Unavailable)?;
        }
        Ok(count)
    }

    #[allow(clippy::too_many_arguments)]
    async fn insert_outbox(
        &self,
        transaction: &Transaction<'_>,
        event_id: Uuid,
        hook: &CompiledHook,
        revision: i64,
        record_reference: &str,
        payload: &[u8],
        created_at: SystemTime,
        retention_seconds: i64,
    ) -> Result<(), HookCaptureError> {
        let sql = format!(
            "INSERT INTO {}.registry_outbox
                 (event_id, event_type, trigger, entity_id, record_reference,
                  record_revision, application_reference, package_revision,
                  schema_fingerprint, payload, payload_expires_at, created_at)
             VALUES ($1, $2, $3, $4, $5, $6, NULL, $7, $8, $9,
                     $10::timestamptz + $11::bigint * interval '1 second', $10)",
            self.schema
        );
        let changed = transaction
            .execute(
                &sql,
                &[
                    &event_id,
                    &hook.id,
                    &hook.trigger,
                    &ENTITY_ID,
                    &record_reference,
                    &revision,
                    &self.identity.policy_digest,
                    &self.compiled.schema_fingerprint,
                    &payload,
                    &created_at,
                    &retention_seconds,
                ],
            )
            .await
            .map_err(|_| HookCaptureError::Unavailable)?;
        if changed == 1 {
            Ok(())
        } else {
            Err(HookCaptureError::Unavailable)
        }
    }

    /// Bind the generic platform service to Booking's database identity,
    /// audit destination, destinations, and fixed wire constants.
    #[must_use]
    pub fn delivery_service(
        &self,
        store: PostgresStore,
        audit: BookingAudit,
    ) -> HookDeliveryService {
        let seams = BookingDeliverySeams {
            store,
            audit,
            destinations: Arc::clone(&self.destinations),
            identity: self.identity.clone(),
            predecessor_source: format!(
                "urn:registrystack:scheduling:{}",
                self.identity.project_id
            ),
        };
        HookDeliveryService {
            inner: DeliveryService::new(
                seams,
                DeliveryConfig {
                    schema: self.schema.clone(),
                    delivery_source: self.delivery_source.clone(),
                },
            ),
        }
    }
}

/// Booking's activated destinations: the shared URL hook destination
/// block, activated under Booking's binding schema.
type ActivatedDestinations = ActivatedUrlHookDestinations;

/// Activate the configured destination inventory, which must cover every
/// destination `expected` names.
pub(crate) fn activate_destinations(
    expected: &BTreeSet<String>,
    configured: &BTreeMap<String, UrlHookDestinationConfig>,
    secrets: &SecretResolver,
    peer_policy: registry_platform_httputil::PeerPolicy,
) -> Result<ActivatedDestinations, HookActivationError> {
    let configured_ids = configured.keys().cloned().collect::<BTreeSet<_>>();
    if !expected.is_subset(&configured_ids) {
        return Err(HookActivationError::DestinationInventoryMismatch);
    }
    activate_url_hook_destinations(
        DESTINATION_BINDING_SCHEMA,
        configured,
        secrets,
        MAXIMUM_PAYLOAD_BYTES,
        peer_policy,
    )
    .map_err(activation_error)
}

fn activation_error(error: UrlHookActivationError) -> HookActivationError {
    match error {
        UrlHookActivationError::DeliveryBudgetWidening => {
            HookActivationError::DeliveryBudgetWidening
        }
        UrlHookActivationError::DestinationRefused {
            ref code,
            ref message,
            ref suggested_action,
            ..
        } => HookActivationError::DestinationRefused {
            code: code.clone(),
            pointer: error
                .pointer_under(DESTINATIONS_POINTER)
                .expect("a refused destination names its member"),
            message: message.clone(),
            suggested_action: suggested_action.clone(),
        },
        UrlHookActivationError::InvalidDestination => HookActivationError::InvalidDestination,
        UrlHookActivationError::SigningKeyUnavailable {
            destination,
            member,
            reason,
        } => HookActivationError::SigningMaterial(format!(
            "destinations.hooks.{destination}.{member} could not be resolved: {reason}. {}",
            reason.suggested_action()
        )),
        UrlHookActivationError::InvalidSigningKey {
            destination,
            member,
            length,
            trailing_newline,
            reason,
        } => {
            let path = format!("destinations.hooks.{destination}.{member}");
            let message = if reason == DeliveryKeyError::PreviousEqualsCurrent {
                repeated_rotation_key(
                    &path,
                    &format!("destinations.hooks.{destination}.{CURRENT_KEY_MEMBER}"),
                )
            } else {
                invalid_delivery_key(&path, length, trailing_newline, reason)
            };
            HookActivationError::SigningMaterial(message)
        }
        UrlHookActivationError::RepeatedSigningKey { first, second } => {
            HookActivationError::SigningMaterial(repeated_delivery_key(
                &format!("destinations.hooks.{first}"),
                &format!("destinations.hooks.{second}"),
            ))
        }
    }
}

pub(crate) fn invalid_delivery_key(
    path: &str,
    length: usize,
    trailing_newline: bool,
    error: DeliveryKeyError,
) -> String {
    let action = match error {
        DeliveryKeyError::TooShort { .. } | DeliveryKeyError::TooLong { .. } => {
            "Supply 32 to 64 exact key bytes."
        }
        DeliveryKeyError::SecretText => "Supply the exact key bytes without the whsec_ encoding.",
        DeliveryKeyError::PreviousEqualsCurrent => unreachable!("rotation uses its own refusal"),
    };
    format!("{path} has {length} bytes (trailing newline: {trailing_newline}). {action}")
}

pub(crate) fn repeated_delivery_key(first: &str, second: &str) -> String {
    format!(
        "{first} and {second} resolve to the same key bytes. Give {second} its own key by writing 32 new random bytes to another secret and referencing it there."
    )
}

pub(crate) fn repeated_rotation_key(previous: &str, current: &str) -> String {
    format!(
        "{previous} holds the same bytes as {current}. To rotate, write 32 new random bytes to the secret {current} references and keep the old bytes behind {previous}."
    )
}

/// The delays between attempts: from 30 seconds, doubling, capped at one
/// hour, one delay between each pair of the attempt ceiling's attempts.
fn retry_delays_ms() -> Vec<i64> {
    exponential_retry_delays_ms(
        INITIAL_BACKOFF_MS,
        MAXIMUM_BACKOFF_MS,
        u32::from(BACKOFF_MULTIPLIER),
        MAX_HOOK_ATTEMPTS,
    )
    .into_iter()
    .map(i64::from)
    .collect()
}

#[derive(Clone)]
struct BookingDeliverySeams {
    store: PostgresStore,
    audit: BookingAudit,
    destinations: Arc<ActivatedDestinations>,
    identity: HookRuntimeIdentity,
    predecessor_source: String,
}

#[async_trait::async_trait]
impl DeliverySeams for BookingDeliverySeams {
    type Destination = SharedUrlDestination;
    type Handler = NoLocalHandler;

    // An observer may outlive its policy. Use the schema bound to the
    // delivery at capture, never the source or schema claimed by the body.
    // The worker still checks both fields against that binding before HTTP.
    fn expected_delivery_source<'a>(&'a self, configured: &'a str, data_schema: &str) -> &'a str {
        if data_schema
            .strip_prefix("urn:registrystack:scheduling:hook-data:")
            .is_some_and(valid_sha256_digest)
        {
            &self.predecessor_source
        } else {
            configured
        }
    }

    async fn connection(&self) -> Result<DeliveryConnection, DeliveryError> {
        let client = self
            .store
            .hook_delivery_client()
            .await
            .map_err(|error| {
                tracing::error!(error = %error, "the hook delivery worker could not reach the database");
                DeliveryError::Unavailable
            })?;
        Ok(PooledClient::boxed(client))
    }

    /// The activation record must still name the package this worker was
    /// started with, for this database.
    async fn verify_transaction(&self, transaction: &Transaction<'_>) -> Result<(), DeliveryError> {
        verify_active_package(
            transaction,
            &activation_layout(),
            &self.identity.database_id,
            &self.identity.package_digest,
            self.identity.posture,
            IDENTITY_LOCK_TIMEOUT_MS,
        )
        .await
    }

    fn destination(&self, logical_destination_id: &str) -> Option<Self::Destination> {
        self.destinations
            .bindings
            .get(logical_destination_id)
            .cloned()
            .map(SharedUrlDestination)
    }

    fn handler(&self, _binding: HookHandlerBinding<'_>) -> Option<Self::Handler> {
        None
    }

    async fn apply_proposal(
        &self,
        _application: ProposalApplication<'_>,
    ) -> Result<ProposalOutcome, DeliveryError> {
        Ok(ProposalOutcome::Refused {
            code: bounded_proposal_code(PROPOSAL_UNSUPPORTED_CODE),
            summary: bounded_proposal_summary(
                "Booking appointment observer hooks cannot propose changes",
            ),
        })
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

    /// The platform worker records an attempt's start inside the lease
    /// transaction before it commits, so an attempt is on record before its
    /// request can leave the process and a destination that refuses it rolls
    /// the lease back without egress; a lease whose commit then fails is
    /// answered with a worker interruption. A terminal disposition, an
    /// expiry, and a replay's outcome are recorded only after the transition
    /// commits, so no entry names a transition that rolled back.
    ///
    /// An attempt's start and an operator's replay request are `request`
    /// entries; the terminal disposition and the replay's committed or
    /// refused reset are `response` entries. One attempt's entries share a
    /// correlation built from the hook event, the compiled delivery, the
    /// generation, and the attempt.
    async fn record_audit(&self, record: DeliveryAuditRecord<'_>) -> Result<(), DeliveryError> {
        let mut fields = Map::new();
        fields.insert("hookEventId".to_owned(), json!(record.event_id));
        fields.insert(
            "compiledDeliveryId".to_owned(),
            json!(record.compiled_delivery_id),
        );
        fields.insert("policyDigest".to_owned(), json!(record.package_revision));
        let correlation_base = format!(
            "{}/{}/{}/{}",
            record.event_id, record.compiled_delivery_id, record.generation, record.attempt
        );
        let entry = hook_audit_entry(
            BOOKING_AUDIT_SCHEMA,
            "booking.hook-delivery",
            &correlation_base,
            fields,
            &record,
        )
        .map_err(|_| DeliveryError::Unavailable)?;
        self.audit.append(entry).await.map_err(|error| {
            tracing::error!(error = %error, "the hook delivery audit entry could not be written");
            DeliveryError::Unavailable
        })
    }

    fn operational_event(&self, event: DeliveryOperationalEvent) {
        match event {
            DeliveryOperationalEvent::IterationFailed => {
                tracing::warn!(event = "booking_hook_delivery_iteration_failed");
            }
            DeliveryOperationalEvent::TransitionFailed(code) => {
                tracing::warn!(
                    event = "booking_hook_delivery_transition_failed",
                    code = code.as_str()
                );
            }
        }
    }
}

/// Booking's usable wrapper around the generic delivery service.
#[derive(Clone)]
pub struct HookDeliveryService {
    inner: DeliveryService<BookingDeliverySeams>,
}

impl HookDeliveryService {
    pub async fn deliver_once(&self) -> Result<DeliveryOutcome, DeliveryError> {
        self.inner.deliver_once().await
    }

    /// Retained deliveries captured for a recipient the active destinations
    /// do not have. The worker leaves them pending and sends them nowhere, so
    /// they are reported and refuse nothing. A delivery that names a local
    /// handler is an error, because Booking runs none.
    pub async fn blocked_destinations(&self) -> Result<Vec<BlockedDeliveries>, DeliveryError> {
        self.inner
            .blocked_destinations()
            .await
            .map_err(|_| DeliveryError::Unavailable)
    }

    #[must_use]
    pub fn worker(&self) -> HookDeliveryWorker {
        HookDeliveryWorker {
            inner: DeliveryWorker::new(self.inner.clone()),
        }
    }
}

/// Booking's post-commit hook delivery loop.
pub struct HookDeliveryWorker {
    inner: DeliveryWorker<BookingDeliverySeams>,
}

impl HookDeliveryWorker {
    pub async fn run(self, shutdown: watch::Receiver<bool>) {
        self.inner.run(shutdown).await;
    }
}

fn projected_claim(
    claim: &ClaimRow,
    policy_revision: i64,
    trigger: &str,
    projection: &[String],
) -> Result<Value, HookCaptureError> {
    let mut values = Map::new();
    for field in projection {
        let value = match field.as_str() {
            "appointmentId" => json!(claim.claim_id),
            "offering" => json!(claim.offering),
            "start" => json!(claim.displayed_start),
            "end" => json!(claim.displayed_end),
            "revision" => json!(claim.revision),
            // Bind the event to the policy revision that authorized the
            // operation. A cancellation closes a claim minted under an older
            // revision, so the retained claim's creation revision is not the
            // relevant authority here.
            "policyRevision" => json!(policy_revision),
            "state" => match trigger {
                APPOINTMENT_CONFIRMED_TRIGGER | APPOINTMENT_RESCHEDULED_TRIGGER => {
                    json!("confirmed")
                }
                APPOINTMENT_CANCELLED_TRIGGER => json!("cancelled"),
                _ => return Err(HookCaptureError::InvalidCapture),
            },
            // Actor, reason, duplicate keys, and every credential-adjacent
            // caller value are intentionally not representable here.
            _ => return Err(HookCaptureError::InvalidCapture),
        };
        values.insert(field.clone(), value);
    }
    Ok(Value::Object(values))
}

fn projected_attendance(
    observation: &AttendanceObservation,
    policy_revision: i64,
    projection: &[String],
) -> Result<Value, HookCaptureError> {
    let mut values = Map::new();
    for field in projection {
        let value = match field.as_str() {
            "appointmentId" => json!(observation.appointment_id),
            "appointmentRevision" => json!(observation.appointment_revision),
            "attendanceRevision" => json!(observation.revision),
            "attendanceState" => json!(observation.state),
            "observedAt" => json!(observation.observed_at),
            "recordedAt" => json!(observation.recorded_at),
            "policyRevision" => json!(policy_revision),
            _ => return Err(HookCaptureError::InvalidCapture),
        };
        values.insert(field.clone(), value);
    }
    Ok(Value::Object(values))
}

fn projection_fields(trigger: &str) -> Option<&'static [&'static str]> {
    match trigger {
        APPOINTMENT_CONFIRMED_TRIGGER | APPOINTMENT_RESCHEDULED_TRIGGER => {
            Some(APPOINTMENT_OBSERVER_FIELDS)
        }
        APPOINTMENT_CANCELLED_TRIGGER => Some(CANCELLATION_OBSERVER_FIELDS),
        APPOINTMENT_ATTENDANCE_OBSERVED_TRIGGER => Some(ATTENDANCE_OBSERVER_FIELDS),
        _ => None,
    }
}

fn data_schema(trigger: &str, projection: &[String]) -> Result<String, HookActivationError> {
    let digest = canonical_digest(&json!({
        "schemaVersion": DATA_SCHEMA_BINDING,
        "trigger": trigger,
        "projection": projection,
    }))
    .map_err(|_| HookActivationError::InvalidDeclaration)?;
    Ok(format!("urn:registrystack:booking:hook-data:{digest}"))
}

fn validate_identity(
    identity: &HookRuntimeIdentity,
    schema: &str,
    payload_retention: Duration,
) -> Result<(), HookActivationError> {
    if identity.database_id.is_empty()
        || identity.package_digest.is_empty()
        || !valid_identifier(&identity.project_id)
        || identity.policy_revision <= 0
        || !valid_sha256_digest(&identity.policy_digest)
        || !valid_schema_name(schema)
        || !(MINIMUM_RETENTION..=MAXIMUM_RETENTION).contains(&payload_retention)
        || payload_retention.subsec_nanos() != 0
    {
        return Err(HookActivationError::InvalidIdentity);
    }
    Ok(())
}

fn valid_schema_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 63
        && value
            .bytes()
            .next()
            .is_some_and(|byte| byte == b'_' || byte.is_ascii_lowercase())
        && value
            .bytes()
            .all(|byte| byte == b'_' || byte.is_ascii_lowercase() || byte.is_ascii_digit())
}

fn valid_sha256_digest(value: &str) -> bool {
    value.len() == 71
        && value.starts_with("sha256:")
        && value[7..]
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

fn canonical_digest(value: &Value) -> Result<String, ()> {
    let canonical = canonicalize_json(value).map_err(|_| ())?;
    let digest = Sha256::digest(canonical);
    Ok(format!("sha256:{}", hex(&digest)))
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut encoded = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        encoded.push(char::from(DIGITS[usize::from(byte >> 4)]));
        encoded.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
    }
    encoded
}

fn bounded_proposal_code(value: &'static str) -> BoundedText<MAX_REFUSAL_CODE_BYTES> {
    BoundedText::new(value.to_owned()).expect("static proposal code fits its bound")
}

fn bounded_proposal_summary(value: &'static str) -> BoundedText<MAX_REFUSAL_SUMMARY_BYTES> {
    BoundedText::new(value.to_owned()).expect("static proposal summary fits its bound")
}

#[cfg(test)]
mod tests {
    use chrono::{TimeDelta, Utc};
    use registry_booking_core::LedgerKind;
    use registry_platform_config::{SecretProvider, SecretReference};
    use registry_platform_hooks::delivery::{
        activate_url_hook_destination, url_destination_address,
    };
    use registry_platform_hooks::HOOK_HANDLER_ABI_V1;
    use registry_platform_yaml::Url;

    use super::*;
    use crate::config::{reads_block, DestinationsConfig, MIN_HOOK_ATTEMPT_TIMEOUT_MILLISECONDS};
    use crate::store::{ClaimOwner, ClaimState};

    /// Lowercase kebab-case, the spelling of every value a machine matches.
    fn is_kebab_case(word: &str) -> bool {
        !word.is_empty()
            && word.split('-').all(|part| {
                !part.is_empty()
                    && part.chars().all(|character| {
                        character.is_ascii_lowercase() || character.is_ascii_digit()
                    })
            })
            && word.starts_with(|character: char| character.is_ascii_lowercase())
    }

    fn confirmed_observer() -> HookDeclaration {
        HookDeclaration {
            id: "notify".to_owned(),
            phase: HookPhase::After,
            trigger: APPOINTMENT_CONFIRMED_TRIGGER.to_owned(),
            when: None,
            principal: None,
            projection: ["appointmentId".to_owned()].into_iter().collect(),
            handler: HookHandlerSource::Url {
                destination_id: "receiver".to_owned(),
            },
        }
    }

    /// Seams over a database nothing listens for and an audit destination that
    /// refuses every line.
    fn unavailable_seams(directory: &std::path::Path) -> BookingDeliverySeams {
        use std::os::unix::fs::PermissionsExt as _;

        struct FullDisk;
        impl std::io::Write for FullDisk {
            fn write(&mut self, _line: &[u8]) -> std::io::Result<usize> {
                Err(std::io::ErrorKind::StorageFull.into())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        std::fs::set_permissions(directory, std::fs::Permissions::from_mode(0o700)).unwrap();
        let path = directory.join("database-url");
        std::fs::write(&path, "postgresql://canary:canary@127.0.0.1:1/canary").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let secrets = SecretResolver::new([SecretProvider::File], directory).unwrap();
        let reference = "secret:file/database-url".to_owned();
        let database = crate::config::DatabaseConfig {
            runtime_url_ref: reference.clone(),
            migration_url_ref: reference,
            ca_bundle_ref: None,
            transport: Some(
                registry_platform_config::Gated::everywhere(
                    registry_platform_config::DatabaseTransport::LoopbackPlaintext,
                )
                .unwrap(),
            ),
        };
        let posture = registry_platform_config::Posture::Production;
        BookingDeliverySeams {
            predecessor_source: "urn:registrystack:scheduling:booking".to_owned(),
            store: PostgresStore::connect_runtime(&database, &secrets, None).unwrap(),
            audit: BookingAudit::new(registry_platform_audit::AuditWriter::from_line_sink(
                Box::new(FullDisk),
                posture,
            )),
            destinations: Arc::new(
                activate_destinations(
                    &BTreeSet::new(),
                    &BTreeMap::new(),
                    &secrets,
                    registry_platform_httputil::PeerPolicy::RefuseDevelopmentPeer,
                )
                .unwrap(),
            ),
            identity: HookRuntimeIdentity {
                posture,
                database_id: "database".to_owned(),
                package_digest: "digest".to_owned(),
                project_id: "booking".to_owned(),
                policy_revision: 1,
                policy_digest: "digest".to_owned(),
            },
        }
    }

    /// The worker turns both faults into one unavailable answer, so the log is
    /// where an operator learns which of the two stopped the deliveries.
    #[tokio::test]
    async fn an_unavailable_delivery_logs_whether_the_database_or_the_audit_failed() {
        let directory = tempfile::tempdir().unwrap();
        let seams = unavailable_seams(directory.path());
        let captured = registry_platform_testing::CapturedDiagnosticLogs::default();
        let guard = tracing::dispatcher::set_default(&captured.subscriber());

        assert!(seams.connection().await.is_err());
        let database = captured.text();
        assert!(
            database.contains("could not reach the database"),
            "{database}"
        );
        assert!(!database.contains("audit entry"), "{database}");

        let record = DeliveryAuditRecord {
            event_id: Uuid::new_v4(),
            compiled_delivery_id: "delivery",
            package_revision: "revision",
            generation: 1,
            attempt: 1,
            phase: registry_platform_hooks::delivery::DeliveryAuditPhase::Attempt,
            outcome: registry_platform_hooks::delivery::DeliveryAuditOutcome::AttemptStarted,
            disposition: registry_platform_hooks::delivery::DeliveryAuditDisposition::Leased,
        };
        assert!(seams.record_audit(record).await.is_err());
        drop(guard);
        let logged = captured.text();
        assert!(
            logged.contains("audit entry could not be written"),
            "{logged}"
        );
        assert!(!logged.contains("canary"), "{logged}");
    }

    fn assert_capability_refused(mut declaration: HookDeclaration, capability: HookCapability) {
        declaration.id = "refused".to_owned();
        let error = CompiledHooks::compile(&[confirmed_observer(), declaration])
            .expect_err("a declaration outside the url-only capabilities is refused");
        assert_eq!(
            error,
            HookActivationError::UnsupportedCapability {
                index: 1,
                capability,
            }
        );
        assert_eq!(error.code(), Some("hook.capability.unsupported"));
        assert!(
            error
                .to_string()
                .starts_with("hook.capability.unsupported: "),
            "{error}"
        );
    }

    #[test]
    fn compile_accepts_a_url_observer() {
        CompiledHooks::compile(&[confirmed_observer()]).expect("a url observer compiles");
    }

    #[test]
    fn compile_refuses_a_when_condition_as_an_unsupported_capability() {
        let mut declaration = confirmed_observer();
        declaration.when = Some(json!({"type": "fields"}));
        assert_capability_refused(declaration, HookCapability::When);
    }

    #[test]
    fn compile_refuses_a_principal_as_an_unsupported_capability() {
        let mut declaration = confirmed_observer();
        declaration.principal = Some("clerk".to_owned());
        assert_capability_refused(declaration, HookCapability::Principal);
    }

    #[test]
    fn compile_refuses_a_local_rhai_handler_as_an_unsupported_capability() {
        let mut declaration = confirmed_observer();
        declaration.handler = HookHandlerSource::Rhai {
            script: "hooks/notify.rhai".to_owned(),
            abi: Some(HOOK_HANDLER_ABI_V1.to_owned()),
        };
        assert_capability_refused(declaration, HookCapability::RhaiHandler);
    }

    #[test]
    fn the_proposal_refusal_code_is_dotted_kebab_case() {
        assert_eq!(
            PROPOSAL_UNSUPPORTED_CODE,
            "booking.hook.proposal-unsupported"
        );
        assert!(PROPOSAL_UNSUPPORTED_CODE.split('.').all(is_kebab_case));
    }

    #[test]
    fn projections_disclose_only_the_requested_closed_fields() {
        let now = Utc::now();
        let claim = ClaimRow {
            claim_id: Uuid::new_v4(),
            kind: LedgerKind::Booking,
            state: ClaimState::Active,
            offering: "consultation".to_owned(),
            supply_id: "secret-resource".to_owned(),
            channel: Some("secret-channel".to_owned()),
            displayed_start: now,
            displayed_end: now + TimeDelta::minutes(30),
            occupied_start: now - TimeDelta::minutes(5),
            occupied_end: now + TimeDelta::minutes(35),
            units: 1,
            allocations: Vec::new(),
            party: None,
            party_references: Vec::new(),
            source_manager: None,
            duplicate_key: Some("secret-duplicate-key".to_owned()),
            external_references: Vec::new(),
            hold_expires_at: None,
            revision: 4,
            policy_revision: 2,
            actor: "secret-actor".to_owned(),
            reason: Some("secret-reason".to_owned()),
            created_at: now,
            closed_at: None,
            owner: Some(ClaimOwner {
                issuer: "secret-issuer".to_owned(),
                subject: "secret-subject".to_owned(),
            }),
        };
        let projection = [
            "appointmentId",
            "offering",
            "start",
            "end",
            "revision",
            "policyRevision",
            "state",
        ]
        .map(str::to_owned);

        let projected = projected_claim(&claim, 9, APPOINTMENT_CONFIRMED_TRIGGER, &projection)
            .expect("the closed projection is valid");

        assert_eq!(projected["policyRevision"], json!(9));
        assert_eq!(projected["state"], json!("confirmed"));
        let serialized = projected.to_string();
        for canary in [
            "secret-resource",
            "secret-channel",
            "secret-duplicate-key",
            "secret-actor",
            "secret-reason",
            "secret-issuer",
            "secret-subject",
        ] {
            assert!(!serialized.contains(canary), "projection leaked {canary}");
        }
    }

    #[test]
    fn cancellation_projection_uses_the_public_terminal_state() {
        let now = Utc::now();
        let claim = ClaimRow {
            claim_id: Uuid::new_v4(),
            kind: LedgerKind::Booking,
            state: ClaimState::Cancelled,
            offering: "consultation".to_owned(),
            supply_id: "resource".to_owned(),
            channel: None,
            displayed_start: now,
            displayed_end: now + TimeDelta::minutes(30),
            occupied_start: now,
            occupied_end: now + TimeDelta::minutes(30),
            units: 1,
            allocations: Vec::new(),
            party: None,
            party_references: Vec::new(),
            source_manager: None,
            duplicate_key: None,
            external_references: Vec::new(),
            hold_expires_at: None,
            revision: 5,
            policy_revision: 2,
            actor: "actor".to_owned(),
            reason: Some("private reason".to_owned()),
            created_at: now,
            closed_at: Some(now),
            owner: None,
        };
        let projection = ["appointmentId", "revision", "state"].map(str::to_owned);

        let projected = projected_claim(&claim, 9, APPOINTMENT_CANCELLED_TRIGGER, &projection)
            .expect("the cancellation projection is valid");

        assert_eq!(projected["state"], json!("cancelled"));
        assert!(!projected.to_string().contains("private reason"));
    }

    #[test]
    fn destination_parsing_accepts_only_explicit_loopback_http() {
        for url in [
            "http://localhost:8080/hooks",
            "http://127.0.0.1:8080/hooks",
            "http://[::1]:8080/hooks",
            "https://receiver.example/hooks",
        ] {
            url_destination_address(url).expect("the reviewed destination is valid");
        }
        assert!(url_destination_address("http://receiver.example/hooks").is_err());
        assert!(url_destination_address("https://receiver.example/hooks?token=secret").is_err());
    }

    /// The derived schedule is the one every retained delivery row records:
    /// from 30 seconds, doubling, capped at one hour, one delay between each
    /// pair of the attempt ceiling's attempts.
    #[test]
    fn the_retry_schedule_doubles_from_thirty_seconds_to_one_hour() {
        let mut expected = vec![
            30_000, 60_000, 120_000, 240_000, 480_000, 960_000, 1_920_000,
        ];
        expected.resize(usize::from(MAX_HOOK_ATTEMPTS) - 1, 3_600_000);
        assert_eq!(retry_delays_ms(), expected);
    }

    fn hook_key_refusal(second_key: &[u8], use_previous: bool) -> String {
        use std::os::unix::fs::PermissionsExt;

        let directory = tempfile::tempdir().unwrap();
        for (name, key) in [
            ("event-key", [0x5a; 32].as_slice()),
            ("mirror-key", second_key),
        ] {
            let path = directory.path().join(name);
            std::fs::write(&path, key).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let secrets = SecretResolver::new([SecretProvider::File], directory.path()).unwrap();
        let mut configured: DestinationsConfig = serde_json::from_value(json!({"hooks": {
            "appointment-events": {
                "url": "https://events.example.test/scheduling",
                "hmacSha256KeyRef": "secret:file/event-key"
            },
            "audit-mirror": {
                "url": "https://events.example.test/mirror",
                "hmacSha256KeyRef": "secret:file/mirror-key"
            }
        }}))
        .unwrap();
        if use_previous {
            let mirror = configured.hooks.get_mut("audit-mirror").unwrap();
            mirror.previous_hmac_sha256_key_ref = Some(mirror.hmac_sha256_key_ref.clone());
        }
        activate_destinations(
            &BTreeSet::new(),
            &configured.hooks,
            &secrets,
            registry_platform_httputil::PeerPolicy::RefuseDevelopmentPeer,
        )
        .expect_err("hook signing material is refused")
        .to_string()
    }

    #[test]
    fn a_repeated_hook_key_names_both_destinations_and_the_key_recipe() {
        let error = hook_key_refusal(&[0x5a; 32], false);
        let first = "destinations.hooks.appointment-events.hmacSha256KeyRef";
        let second = "destinations.hooks.audit-mirror.hmacSha256KeyRef";
        assert_eq!(error, format!(
            "{first} and {second} resolve to the same key bytes. Give {second} its own key by writing 32 new random bytes to another secret and referencing it there."
        ));
    }

    #[test]
    fn an_observer_previous_key_equal_to_its_current_key_names_both_paths_and_rotation() {
        let error = hook_key_refusal(&[0x5b; 32], true);
        let previous = "destinations.hooks.audit-mirror.previousHmacSha256KeyRef";
        let current = "destinations.hooks.audit-mirror.hmacSha256KeyRef";
        assert_eq!(error, format!(
            "{previous} holds the same bytes as {current}. To rotate, write 32 new random bytes to the secret {current} references and keep the old bytes behind {previous}."
        ));
    }

    #[test]
    fn invalid_hook_keys_name_the_path_size_newline_and_action_once() {
        let mut key = [0x5b; 65];
        key[64] = b'\n';
        let mut encoded = [0x5b; 32];
        encoded[..6].copy_from_slice(b"whsec_");
        let path = "destinations.hooks.audit-mirror.hmacSha256KeyRef";
        assert_eq!(
            hook_key_refusal(&key, false),
            format!(
                "{path} has 65 bytes (trailing newline: true). Supply 32 to 64 exact key bytes."
            )
        );
        assert_eq!(hook_key_refusal(&encoded, false), format!(
            "{path} has 32 bytes (trailing newline: false). Supply the exact key bytes without the whsec_ encoding."
        ));
    }

    /// The binding digests a deployed Booking runtime records with every
    /// captured delivery. A retained delivery is refused once its recorded
    /// digest no longer matches the activated destination, so these values
    /// are pinned: a change to the digest shape is a breaking change.
    #[test]
    fn hook_destination_binding_digests_are_pinned() {
        use std::os::unix::fs::PermissionsExt;

        let directory = tempfile::tempdir().expect("the test secret directory");
        let key_path = directory.path().join("hook-key");
        std::fs::write(&key_path, [0x5a; 32]).expect("write the test hook key");
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600))
            .expect("restrict the test hook key");
        let mirror_path = directory.path().join("mirror-key");
        std::fs::write(&mirror_path, [0x5b; 32]).expect("write the test mirror key");
        std::fs::set_permissions(&mirror_path, std::fs::Permissions::from_mode(0o600))
            .expect("restrict the test mirror key");
        let secrets = SecretResolver::new([SecretProvider::File], directory.path())
            .expect("the test secret resolver");
        let configured: DestinationsConfig = serde_json::from_value(json!({"hooks": {
            "appointment-events": {
                "url": "https://events.example.test/scheduling",
                "hmacSha256KeyRef": "secret:file/hook-key",
            },
            "audit-mirror": {
                "url": "http://127.0.0.1:8080/hooks",
                "hmacSha256KeyRef": "secret:file/mirror-key",
                "attemptTimeoutMilliseconds": 250,
                "maximumAttempts": 3,
            },
        }}))
        .expect("the pinned hook destinations read");
        let expected = ["appointment-events".to_owned()].into_iter().collect();

        let activated = activate_destinations(
            &expected,
            &configured.hooks,
            &secrets,
            registry_platform_httputil::PeerPolicy::RefuseDevelopmentPeer,
        )
        .expect("the pinned hook destinations activate");

        assert_eq!(
            activated.binding_digest,
            "sha256:63f9ba0e4c8368aa0a5f82253a3523ed604c0553b8f39c7e349b5277fc962782"
        );
        assert_eq!(
            activated.bindings["appointment-events"].binding_digest(),
            "sha256:519db07c7b8250700c34939c5212b9fabf77b2c37c42e72dfa997214e4da985d"
        );
        assert_eq!(
            activated.bindings["audit-mirror"].binding_digest(),
            "sha256:2f321a61540105f154d771348140d9275e1a0e2eed721f6d593a0a59f5babc9e"
        );
    }

    /// Whether the runtime configuration's reader accepts `config` bound to
    /// the hook destination `id`.
    fn configuration_accepts(id: &str, config: &UrlHookDestinationConfig) -> bool {
        reads_block::<DestinationsConfig>(&json!({"hooks": {id: {
            "url": config.url,
            "hmacSha256KeyRef": config.hmac_sha256_key_ref,
            "attemptTimeoutMilliseconds": config.attempt_timeout_milliseconds,
            "maximumAttempts": config.maximum_attempts,
        }}}))
    }

    /// Activation refuses a binding as a budget widening exactly when the
    /// runtime configuration refuses it, at each bound's edge on both sides,
    /// so a bound moved in the configuration moves activation with it.
    #[test]
    fn activation_refuses_exactly_the_bindings_the_configuration_refuses() {
        // No enabled provider resolves the signing key, so a binding inside
        // the budget is refused one step later, for its signing material.
        let secrets = SecretResolver::new([SecretProvider::Environment], "/")
            .expect("the test secret resolver");
        let binding = |timeout: u32, attempts: u8| UrlHookDestinationConfig {
            url: Url::new("https://events.example.test/scheduling").expect("the test URL"),
            transport: None,
            allowed_private_cidrs: registry_platform_config::PrivateRanges::default(),
            hmac_sha256_key_ref: SecretReference::parse("secret:file/hook-key")
                .expect("the test key reference"),
            previous_hmac_sha256_key_ref: None,
            attempt_timeout_milliseconds: timeout,
            maximum_attempts: attempts,
        };
        let id = "appointment-events".to_owned();
        let mut cases = Vec::new();
        for timeout in [
            0,
            MIN_HOOK_ATTEMPT_TIMEOUT_MILLISECONDS - 1,
            MIN_HOOK_ATTEMPT_TIMEOUT_MILLISECONDS,
            MAX_HOOK_ATTEMPT_TIMEOUT_MILLISECONDS,
            MAX_HOOK_ATTEMPT_TIMEOUT_MILLISECONDS + 1,
            u32::MAX,
        ] {
            cases.push((id.clone(), binding(timeout, 8)));
        }
        for attempts in [0, 1, MAX_HOOK_ATTEMPTS, MAX_HOOK_ATTEMPTS + 1, u8::MAX] {
            cases.push((id.clone(), binding(5_000, attempts)));
        }
        for id in [
            "a".to_owned(),
            "events_2".to_owned(),
            "a".repeat(64),
            "a".repeat(65),
            String::new(),
            "Events".to_owned(),
            "2events".to_owned(),
            "-events".to_owned(),
            "events.v1".to_owned(),
            "\u{e9}v\u{e9}nements".to_owned(),
        ] {
            cases.push((id, binding(5_000, 8)));
        }
        let mut accepted = 0;
        for (id, config) in cases {
            let configured = configuration_accepts(&id, &config);
            let activated = activate_url_hook_destination(
                DESTINATION_BINDING_SCHEMA,
                &id,
                &config,
                &secrets,
                MAXIMUM_PAYLOAD_BYTES,
                registry_platform_httputil::PeerPolicy::RefuseDevelopmentPeer,
            )
            .map(drop)
            .map_err(activation_error);
            if configured {
                accepted += 1;
                assert!(
                    matches!(activated, Err(HookActivationError::SigningMaterial(_))),
                    "activation refused {id:?} {config:?} for its budget, which the configuration accepts"
                );
            } else {
                assert!(
                    matches!(activated, Err(HookActivationError::DeliveryBudgetWidening)),
                    "activation did not refuse {id:?} {config:?}, which the configuration refuses"
                );
            }
        }
        assert_eq!(
            accepted, 7,
            "every accepted edge reached the signing material"
        );
    }
}
