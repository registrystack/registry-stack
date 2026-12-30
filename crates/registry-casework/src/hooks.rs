// SPDX-License-Identifier: Apache-2.0

//! Task hooks: telling a receiver that an officer has something to do.
//!
//! The shared hook crate owns the envelope and the delivery state machine.
//! This module owns what Casework says through it: which task change raises
//! which trigger, the closed identifiers and times an event may carry, and
//! whether a waiting event is still true. Casework never learns how, or
//! whether, a person was reached.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use chrono::{DateTime, Utc};
use registry_casework_core::{
    IssuerPrincipal, TASK_ASSIGNED_TRIGGER, TASK_OPENED_TRIGGER, TASK_REMINDER_TRIGGER,
};
use registry_platform_canonical_json::canonicalize_json;
use registry_platform_config::SecretResolver;
use registry_platform_crypto::delivery_signature::DeliveryKeyError;
use registry_platform_dispatch::postgres::PooledClient;
pub use registry_platform_hooks::delivery::BlockedDeliveries;
use registry_platform_hooks::delivery::{
    activate_url_hook_destinations, hook_audit_entry, insert_delivery, prune_terminal_deliveries,
    verify_active_package, ActivatedUrlHookDestinations, DeliveryAuditRecord, DeliveryCapture,
    DeliveryConfig, DeliveryConnection, DeliveryError, DeliveryOperationalEvent, DeliveryOutcome,
    DeliverySeams, DeliveryService, DeliveryWorker, HookHandlerBinding, NoLocalHandler,
    ProposalApplication, ProposalOutcome, ProposalReceiptRecovery, SharedUrlDestination,
    UrlHookActivationError, UrlHookDestinationConfig,
};
use registry_platform_hooks::{
    exponential_retry_delays_ms, validate_hooks, BoundedText, Causation, EnvelopeLimits,
    EventSubject, HookCapabilities, HookDeclaration, HookEnvelope, HookHandlerKind,
    HookHandlerSource,
};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use tokio::sync::watch;
use tokio_postgres::Transaction;
use uuid::Uuid;

use crate::audit::{CaseworkAudit, CASEWORK_AUDIT_SCHEMA};
use crate::{PostgresStore, StoreError};

// A captured delivery is pinned to this digest. Changing the namespace would
// strand it even when the configured destination has not changed.
const DESTINATION_BINDING_SCHEMA: &str = "registry.casework-hook-destinations/v1";
const COMPILED_HOOK_SCHEMA: &str = "registry.casework-hooks/v1";
const DATA_SCHEMA_BINDING: &str = "registry.casework-hook-data/v1";
const ENTITY_ID: &str = "review-task";
/// The refusal code kept with a delivery whose receiver answered with a
/// proposal.
const PROPOSAL_UNSUPPORTED_CODE: &str = "casework.hook.proposal-unsupported";

const INITIAL_BACKOFF_MS: u32 = 30_000;
const MAXIMUM_BACKOFF_MS: u32 = 3_600_000;
const BACKOFF_MULTIPLIER: u8 = 2;
const MAXIMUM_PAYLOAD_BYTES: usize = 16 * 1024;
const MAXIMUM_ATTEMPTS: u8 = registry_platform_config::MAX_HOOK_ATTEMPTS;
const MAXIMUM_ATTEMPT_TIMEOUT_MS: u32 =
    registry_platform_config::MAX_HOOK_ATTEMPT_TIMEOUT_MILLISECONDS;
const IDENTITY_LOCK_TIMEOUT_MS: u32 = 5_000;
/// The runtime document's pointer of the hook destinations, keyed by id.
const DESTINATIONS_POINTER: &str = "/destinations/hooks";

/// A task hook set that cannot run. No message carries a URL or a key.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum TaskHookActivationError {
    #[error("the task hook declaration is invalid")]
    InvalidDeclaration,
    #[error("destinations.hooks does not configure a destination casework.yaml hooks names")]
    UnboundDestination,
    #[error("{code}: {pointer}: {message}. {suggested_action}")]
    DestinationRefused {
        code: String,
        pointer: String,
        message: String,
        suggested_action: String,
    },
    #[error("a task hook destination binding is invalid")]
    InvalidDestination,
    #[error("{0}")]
    SigningMaterial(String),
}

/// What the activation record must still name in every delivery transaction,
/// and the project the events come from.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TaskHookIdentity {
    pub posture: registry_platform_config::Posture,
    pub database_id: String,
    pub package_digest: String,
    pub project_id: String,
}

#[derive(Clone, Debug)]
struct CompiledHook {
    id: String,
    trigger: String,
    projection: Vec<String>,
    destination_id: String,
    data_schema: String,
}

/// The project's task hooks, bound to this deployment's receivers.
#[derive(Clone)]
pub struct TaskHooks {
    hooks: Arc<[CompiledHook]>,
    destinations: Arc<ActivatedUrlHookDestinations>,
    schema_fingerprint: String,
    identity: TaskHookIdentity,
    schema: String,
    source: String,
    payload_retention: Duration,
    retry_delays_ms: Arc<[i64]>,
}

impl std::fmt::Debug for TaskHooks {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("TaskHooks")
            .field("hook_count", &self.hooks.len())
            .field("destination_count", &self.destinations.bindings.len())
            .field("identity", &self.identity)
            .finish_non_exhaustive()
    }
}

/// What a task looked like before a change, so the change can be told apart
/// from an edit that leaves the same person or queue responsible.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct TaskStanding {
    state: String,
    queue: String,
    holder: Option<IssuerPrincipal>,
    generation: i64,
}

/// The values one event may project.
struct TaskFacts {
    standing: TaskStanding,
    revision: i64,
    review_policy: String,
    stage: String,
    due_at: Option<DateTime<Utc>>,
}

/// A clock reminder that is due.
pub(crate) struct DueReminder<'a> {
    pub clock: &'a str,
    pub reminder: &'a str,
    pub at: DateTime<Utc>,
}

impl TaskHooks {
    /// Compile the project's hooks and bind every configured destination.
    /// Destinations no current hook names stay available for events captured
    /// under an earlier package. `schema` is the database schema that holds
    /// the delivery tables.
    pub fn activate(
        declarations: &[HookDeclaration],
        configured: &BTreeMap<String, UrlHookDestinationConfig>,
        secrets: &SecretResolver,
        identity: TaskHookIdentity,
        schema: String,
        payload_retention: Duration,
    ) -> Result<Self, TaskHookActivationError> {
        let hooks = compile(declarations)?;
        let named = hooks
            .iter()
            .map(|hook| hook.destination_id.as_str())
            .collect::<BTreeSet<_>>();
        if named.iter().any(|id| !configured.contains_key(*id)) {
            return Err(TaskHookActivationError::UnboundDestination);
        }
        let destinations = activate_url_hook_destinations(
            DESTINATION_BINDING_SCHEMA,
            configured,
            secrets,
            MAXIMUM_PAYLOAD_BYTES,
            registry_platform_httputil::PeerPolicy::from_posture(identity.posture),
        )
        .map_err(activation_error)?;
        let schema_fingerprint = canonical_digest(&json!({
            "schemaVersion": COMPILED_HOOK_SCHEMA,
            "hooks": hooks.iter().map(|hook| json!({
                "id": hook.id,
                "trigger": hook.trigger,
                "projection": hook.projection,
                "destinationId": hook.destination_id,
                "dataSchema": hook.data_schema,
            })).collect::<Vec<_>>(),
        }))?;
        Ok(Self {
            hooks: hooks.into(),
            destinations: Arc::new(destinations),
            schema_fingerprint,
            source: format!("urn:registrystack:casework:{}", identity.project_id),
            identity,
            schema,
            payload_retention,
            retry_delays_ms: exponential_retry_delays_ms(
                INITIAL_BACKOFF_MS,
                MAXIMUM_BACKOFF_MS,
                u32::from(BACKOFF_MULTIPLIER),
                MAXIMUM_ATTEMPTS,
            )
            .into_iter()
            .map(i64::from)
            .collect(),
        })
    }

    fn listens_to(&self, trigger: &str) -> bool {
        self.hooks.iter().any(|hook| hook.trigger == trigger)
    }

    async fn capture(
        &self,
        transaction: &Transaction<'_>,
        trigger: &str,
        task_id: Uuid,
        facts: &TaskFacts,
        reminder: Option<&DueReminder<'_>>,
    ) -> Result<(), StoreError> {
        let record_reference = format!("/v1/review-tasks/{task_id}");
        for hook in self.hooks.iter().filter(|hook| hook.trigger == trigger) {
            let created_at: SystemTime = transaction
                .query_one(
                    "SELECT date_trunc('milliseconds', transaction_timestamp())",
                    &[],
                )
                .await?
                .get(0);
            let event_id = Uuid::new_v4();
            let id = event_id.to_string();
            let payload = HookEnvelope {
                id: id.clone(),
                event_type: hook.id.clone(),
                source: self.source.clone(),
                time: created_at.into(),
                subject: EventSubject::record(&record_reference, facts.revision),
                dataschema: hook.data_schema.clone(),
                data: project(hook, task_id, facts, reminder)?,
                causation: Causation::root(&id),
            }
            .to_canonical_bytes(&EnvelopeLimits::tightened_to(MAXIMUM_PAYLOAD_BYTES))
            .map_err(|error| logged("build a task event", StoreError::Corrupt)(error.code()))?;
            let retention_seconds =
                i64::try_from(self.payload_retention.as_secs()).map_err(|_| StoreError::Corrupt)?;
            transaction
                .execute(
                    &format!(
                        "INSERT INTO {}.registry_outbox
                             (event_id, event_type, trigger, entity_id, record_reference,
                              record_revision, application_reference, package_revision,
                              schema_fingerprint, payload, payload_expires_at, created_at)
                         VALUES ($1, $2, $3, $4, $5, $6, NULL, $7, $8, $9,
                                 $10::timestamptz + $11::bigint * interval '1 second', $10)",
                        self.schema
                    ),
                    &[
                        &event_id,
                        &hook.id,
                        &hook.trigger,
                        &ENTITY_ID,
                        &record_reference,
                        &facts.revision,
                        &self.identity.package_digest,
                        &self.schema_fingerprint,
                        &payload,
                        &created_at,
                        &retention_seconds,
                    ],
                )
                .await?;
            let destination = self
                .destinations
                .bindings
                .get(&hook.destination_id)
                .ok_or(StoreError::Corrupt)?;
            insert_delivery(
                transaction,
                &self.schema,
                event_id,
                DeliveryCapture {
                    compiled_delivery_id: &hook.id,
                    handler_kind: HookHandlerKind::Url,
                    logical_destination_id: Some(&hook.destination_id),
                    destination_binding_digest: destination.binding_digest(),
                    package_revision: &self.identity.package_digest,
                    schema_fingerprint: &self.schema_fingerprint,
                    data_schema: &hook.data_schema,
                    classification_ceiling: "restricted",
                    authentication_profile: "hmac-sha256-v1",
                    delivery_mode: "after-commit",
                    attempt_timeout_ms: i64::from(MAXIMUM_ATTEMPT_TIMEOUT_MS),
                    initial_backoff_ms: i64::from(INITIAL_BACKOFF_MS),
                    maximum_backoff_ms: i64::from(MAXIMUM_BACKOFF_MS),
                    exponential_backoff_multiplier: i16::from(BACKOFF_MULTIPLIER),
                    maximum_attempts: i16::from(MAXIMUM_ATTEMPTS),
                    retry_delays_ms: &self.retry_delays_ms,
                    maximum_payload_bytes: MAXIMUM_PAYLOAD_BYTES as i64,
                    payload: &payload,
                    deployed_attempt_timeout_ms: i64::try_from(
                        destination.attempt_timeout().as_millis(),
                    )
                    .map_err(logged("read a receiver's timeout", StoreError::Corrupt))?,
                    deployed_maximum_attempts: i16::from(destination.maximum_attempts()),
                    dead_letter: "required",
                    operator_replay: false,
                },
            )
            .await
            .map_err(logged("store a task event", StoreError::Unavailable))?;
            transaction
                .execute(
                    "INSERT INTO casework_task_hook_events(
                         event_id,task_id,trigger,queue_id,assignment_generation)
                     VALUES($1,$2,$3,$4,$5)",
                    &[
                        &event_id,
                        &task_id,
                        &hook.trigger,
                        &facts.standing.queue,
                        &facts.standing.generation,
                    ],
                )
                .await?;
        }
        Ok(())
    }

    /// Bind the shared delivery worker to this database, its audit
    /// destination and the configured receivers.
    #[must_use]
    pub fn delivery(&self, store: PostgresStore, audit: CaseworkAudit) -> TaskHookDelivery {
        TaskHookDelivery {
            inner: self.service(store, Some(audit)),
        }
    }

    /// The waiting or dead-lettered events captured for a receiver this
    /// configuration no longer has. They are sent nowhere. This only reads.
    pub async fn blocked_deliveries(
        &self,
        store: PostgresStore,
    ) -> Result<Vec<BlockedDeliveries>, StoreError> {
        self.service(store, None)
            .blocked_destinations()
            .await
            .map_err(logged("read the held task events", StoreError::Unavailable))
    }

    fn service(
        &self,
        store: PostgresStore,
        audit: Option<CaseworkAudit>,
    ) -> DeliveryService<TaskHookSeams> {
        DeliveryService::new(
            TaskHookSeams {
                store,
                audit,
                destinations: Arc::clone(&self.destinations),
                identity: self.identity.clone(),
            },
            DeliveryConfig {
                schema: self.schema.clone(),
                delivery_source: self.source.clone(),
            },
        )
    }
}

impl PostgresStore {
    /// Tell receivers about task changes made through this store.
    #[must_use]
    pub fn with_task_hooks(mut self, hooks: TaskHooks) -> Self {
        self.task_hooks = Some(Arc::new(hooks));
        self
    }

    /// The schema this connection writes to, where the delivery tables live.
    pub async fn task_hook_schema(&self) -> Result<String, StoreError> {
        self.client()
            .await?
            .query_one("SELECT current_schema()", &[])
            .await?
            .try_get::<_, Option<String>>(0)?
            .ok_or(StoreError::Corrupt)
    }

    /// Read what a task looks like before a change. `None` when the project
    /// tells nobody, so a project without hooks reads nothing more.
    pub(crate) async fn task_standing(
        &self,
        transaction: &Transaction<'_>,
        task_id: Uuid,
    ) -> Result<Option<TaskStanding>, StoreError> {
        if !self.tells_task_changes() {
            return Ok(None);
        }
        Ok(task_facts(transaction, task_id)
            .await?
            .map(|facts| facts.standing))
    }

    fn tells_task_changes(&self) -> bool {
        self.task_hooks.as_ref().is_some_and(|hooks| {
            hooks.listens_to(TASK_OPENED_TRIGGER) || hooks.listens_to(TASK_ASSIGNED_TRIGGER)
        })
    }

    /// Capture who must hear about the change just made to `task_id`, inside
    /// the transaction that made it. `before` is what [`Self::task_standing`]
    /// read, or `None` for a new task. `by` is the officer who made the
    /// change; nobody is told about a task they took themselves.
    ///
    /// A new task's stage must already be the request's active stage and its
    /// deadline known, so callers capture last.
    pub(crate) async fn tell_task_change(
        &self,
        transaction: &Transaction<'_>,
        task_id: Uuid,
        before: Option<TaskStanding>,
        by: Option<&IssuerPrincipal>,
    ) -> Result<(), StoreError> {
        let Some(hooks) = self
            .task_hooks
            .as_ref()
            .filter(|_| self.tells_task_changes())
        else {
            return Ok(());
        };
        let facts = task_facts(transaction, task_id)
            .await?
            .ok_or(StoreError::Corrupt)?;
        match change(before.as_ref(), &facts.standing, by) {
            Change::Opened => {
                hooks
                    .capture(transaction, TASK_OPENED_TRIGGER, task_id, &facts, None)
                    .await
            }
            Change::Assigned => {
                hooks
                    .capture(transaction, TASK_ASSIGNED_TRIGGER, task_id, &facts, None)
                    .await
            }
            // The same person or queue still answers for the task, so an
            // event that waits is still true under the new generation.
            Change::Same(generation) => {
                transaction
                    .execute(
                        "UPDATE casework_task_hook_events SET assignment_generation=$3
                         WHERE task_id=$1 AND assignment_generation=$2",
                        &[&task_id, &generation, &facts.standing.generation],
                    )
                    .await?;
                Ok(())
            }
            Change::Nobody => Ok(()),
        }
    }

    /// Capture a due reminder in the transaction that records it.
    pub(crate) async fn tell_task_reminder(
        &self,
        transaction: &Transaction<'_>,
        task_id: Uuid,
        reminder: DueReminder<'_>,
    ) -> Result<(), StoreError> {
        let Some(hooks) = self
            .task_hooks
            .as_ref()
            .filter(|hooks| hooks.listens_to(TASK_REMINDER_TRIGGER))
        else {
            return Ok(());
        };
        let facts = task_facts(transaction, task_id)
            .await?
            .ok_or(StoreError::Corrupt)?;
        hooks
            .capture(
                transaction,
                TASK_REMINDER_TRIGGER,
                task_id,
                &facts,
                Some(&reminder),
            )
            .await
    }

    /// Remove the delivery records of task events that ended before the
    /// retention horizon. Waiting events, and those whose text is not erased
    /// yet, stay.
    pub async fn prune_task_hook_deliveries(&self) -> Result<u64, StoreError> {
        let Some(hooks) = &self.task_hooks else {
            return Ok(0);
        };
        let mut client = self.client().await?;
        let transaction = client.transaction().await?;
        let now: SystemTime = transaction
            .query_one("SELECT transaction_timestamp()", &[])
            .await?
            .get(0);
        let before = now
            .checked_sub(hooks.payload_retention)
            .ok_or(StoreError::Corrupt)?;
        let removed = prune_terminal_deliveries(&transaction, &hooks.schema, before)
            .await
            .map_err(logged(
                "remove finished task events",
                StoreError::Unavailable,
            ))?;
        transaction.commit().await?;
        Ok(removed)
    }
}

/// How many task events are in each delivery state, and how long the oldest
/// waiting one has waited.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct TaskHookBacklog {
    /// In the order of [`Self::STATES`].
    pub by_state: [i64; 5],
    pub oldest_pending_seconds: i64,
}

impl TaskHookBacklog {
    pub const STATES: [&'static str; 5] =
        ["pending", "leased", "delivered", "dead-lettered", "expired"];
}

impl PostgresStore {
    pub(crate) async fn task_hook_backlog(
        &self,
        deadline: registry_platform_metrics::ScrapeDeadline,
    ) -> Result<TaskHookBacklog, String> {
        let class = |error| crate::metrics::database_error_class(&error);
        let mut client = self.sample_client().await?;
        let transaction = crate::metrics::begin_sample(&mut client, deadline).await?;
        let counts = transaction
            .query(
                "SELECT state,count(*) FROM registry_webhook_delivery_state GROUP BY state",
                &[],
            )
            .await
            .map_err(class)?;
        let oldest_pending_seconds = transaction
            .query_one(
                "SELECT COALESCE(floor(extract(epoch FROM greatest(
                     transaction_timestamp()-min(outbox.created_at),interval '0'))),0)::bigint
                 FROM registry_webhook_delivery_state state
                 JOIN registry_outbox outbox USING(event_id) WHERE state.state='pending'",
                &[],
            )
            .await
            .map_err(class)?
            .get(0);
        transaction.commit().await.map_err(class)?;
        let counts = counts
            .into_iter()
            .map(|row| (row.get::<_, String>(0), row.get::<_, i64>(1)))
            .collect::<BTreeMap<_, _>>();
        Ok(TaskHookBacklog {
            by_state: TaskHookBacklog::STATES
                .map(|state| counts.get(state).copied().unwrap_or_default()),
            oldest_pending_seconds,
        })
    }
}

enum Change {
    Opened,
    Assigned,
    /// The generation a waiting event was captured under.
    Same(i64),
    Nobody,
}

fn change(
    before: Option<&TaskStanding>,
    after: &TaskStanding,
    by: Option<&IssuerPrincipal>,
) -> Change {
    if let Some(before) = before.filter(|before| {
        before.state == after.state && before.queue == after.queue && before.holder == after.holder
    }) {
        return Change::Same(before.generation);
    }
    match (after.state.as_str(), after.holder.as_ref()) {
        ("open", _) => Change::Opened,
        ("claimed", Some(holder)) if Some(holder) != by => Change::Assigned,
        _ => Change::Nobody,
    }
}

async fn task_facts(
    transaction: &Transaction<'_>,
    task_id: Uuid,
) -> Result<Option<TaskFacts>, StoreError> {
    let Some(row) = transaction
        .query_opt(
            "SELECT t.state,t.queue_id,t.holder_issuer,t.holder_subject,t.assignment_generation,
                    t.revision,r.policy_id,t.stage_id,t.deadline_at
             FROM casework_review_tasks t
             JOIN casework_review_requests r ON r.request_id=t.request_id
             WHERE t.task_id=$1",
            &[&task_id],
        )
        .await?
    else {
        return Ok(None);
    };
    let holder = match (row.get(2), row.get(3)) {
        (Some(issuer), Some(subject)) => Some(IssuerPrincipal { issuer, subject }),
        _ => None,
    };
    Ok(Some(TaskFacts {
        standing: TaskStanding {
            state: row.get(0),
            queue: row.get(1),
            holder,
            generation: row.get(4),
        },
        revision: row.get(5),
        review_policy: row.get(6),
        stage: row.get(7),
        due_at: row.get(8),
    }))
}

/// Project exactly the fields the author listed. Case content, notes,
/// decisions, reasons and the person who acted have no arm here.
fn project(
    hook: &CompiledHook,
    task_id: Uuid,
    facts: &TaskFacts,
    reminder: Option<&DueReminder<'_>>,
) -> Result<Value, StoreError> {
    let mut data = Map::new();
    for field in &hook.projection {
        let value = match (field.as_str(), reminder) {
            ("taskId", _) => json!(task_id),
            ("queue", _) => json!(facts.standing.queue),
            ("reviewPolicy", _) => json!(facts.review_policy),
            ("stage", _) => json!(facts.stage),
            ("dueAt", _) => json!(facts.due_at),
            ("assignee", None) if hook.trigger == TASK_ASSIGNED_TRIGGER => {
                let holder = facts.standing.holder.as_ref().ok_or(StoreError::Corrupt)?;
                json!({"issuer": holder.issuer, "subject": holder.subject})
            }
            ("clock", Some(due)) => json!(due.clock),
            ("reminder", Some(due)) => json!(due.reminder),
            ("reminderAt", Some(due)) => json!(due.at),
            _ => return Err(StoreError::Corrupt),
        };
        data.insert(field.clone(), value);
    }
    Ok(Value::Object(data))
}

fn compile(declarations: &[HookDeclaration]) -> Result<Vec<CompiledHook>, TaskHookActivationError> {
    validate_hooks(declarations).map_err(logged(
        "check the task hooks",
        TaskHookActivationError::InvalidDeclaration,
    ))?;
    HookCapabilities::URL_ONLY
        .check_declarations(declarations)
        .map_err(logged(
            "check the task hooks",
            TaskHookActivationError::InvalidDeclaration,
        ))?;
    declarations
        .iter()
        .map(|declaration| {
            let HookHandlerSource::Url { destination_id } = &declaration.handler else {
                return Err(TaskHookActivationError::InvalidDeclaration);
            };
            let projection = declaration.projection.iter().cloned().collect::<Vec<_>>();
            let allowed = registry_casework_core::task_hook_fields(&declaration.trigger)
                .ok_or(TaskHookActivationError::InvalidDeclaration)?;
            if projection
                .iter()
                .any(|field| !allowed.contains(&field.as_str()))
            {
                return Err(TaskHookActivationError::InvalidDeclaration);
            }
            let digest = canonical_digest(&json!({
                "schemaVersion": DATA_SCHEMA_BINDING,
                "trigger": declaration.trigger,
                "projection": projection,
            }))?;
            Ok(CompiledHook {
                id: declaration.id.clone(),
                trigger: declaration.trigger.clone(),
                projection,
                destination_id: destination_id.clone(),
                data_schema: format!("urn:registrystack:casework:hook-data:{digest}"),
            })
        })
        .collect()
}

/// Log why a step failed, then answer with the value-free `refusal`. Use it
/// only for errors whose text cannot hold case data, a person or a secret.
fn logged<C: std::fmt::Display, E>(step: &'static str, refusal: E) -> impl FnOnce(C) -> E {
    move |cause| {
        tracing::error!(step, cause = %cause, "a task hook step failed");
        refusal
    }
}

fn canonical_digest(value: &Value) -> Result<String, TaskHookActivationError> {
    let canonical = canonicalize_json(value).map_err(logged(
        "digest a task hook",
        TaskHookActivationError::InvalidDeclaration,
    ))?;
    Ok(Sha256::digest(canonical)
        .iter()
        .fold("sha256:".to_owned(), |text, byte| {
            format!("{text}{byte:02x}")
        }))
}

fn activation_error(error: UrlHookActivationError) -> TaskHookActivationError {
    let pointer = error.pointer_under(DESTINATIONS_POINTER);
    match error {
        UrlHookActivationError::DestinationRefused {
            code,
            message,
            suggested_action,
            ..
        } => TaskHookActivationError::DestinationRefused {
            code,
            pointer: pointer.unwrap_or_else(|| DESTINATIONS_POINTER.to_owned()),
            message,
            suggested_action,
        },
        UrlHookActivationError::SigningKeyUnavailable {
            destination,
            member,
            reason,
        } => TaskHookActivationError::SigningMaterial(format!(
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
            let action = match reason {
                DeliveryKeyError::TooShort { .. } | DeliveryKeyError::TooLong { .. } => {
                    "Supply 32 to 64 exact key bytes."
                }
                DeliveryKeyError::SecretText => {
                    "Supply the exact key bytes without the whsec_ encoding."
                }
                DeliveryKeyError::PreviousEqualsCurrent => {
                    "Give the previous key its old bytes and the current key new ones."
                }
            };
            TaskHookActivationError::SigningMaterial(format!(
                "destinations.hooks.{destination}.{member} has {length} bytes (trailing newline: {trailing_newline}). {action}"
            ))
        }
        UrlHookActivationError::RepeatedSigningKey { first, second } => {
            TaskHookActivationError::SigningMaterial(format!(
                "destinations.hooks.{first} and destinations.hooks.{second} resolve to the same key bytes. Give each destination its own key."
            ))
        }
        UrlHookActivationError::InvalidDestination
        | UrlHookActivationError::DeliveryBudgetWidening => {
            TaskHookActivationError::InvalidDestination
        }
    }
}

#[derive(Clone)]
struct TaskHookSeams {
    store: PostgresStore,
    /// Absent for a caller that only reads. A delivery is never made without
    /// its audit entry, so such a caller cannot send.
    audit: Option<CaseworkAudit>,
    destinations: Arc<ActivatedUrlHookDestinations>,
    identity: TaskHookIdentity,
}

#[async_trait::async_trait]
impl DeliverySeams for TaskHookSeams {
    type Destination = SharedUrlDestination;
    type Handler = NoLocalHandler;

    async fn connection(&self) -> Result<DeliveryConnection, DeliveryError> {
        let client = self.store.client().await.map_err(|error| {
            tracing::error!(error = %error, "the task hook worker could not reach the database");
            DeliveryError::Unavailable
        })?;
        Ok(PooledClient::boxed(client))
    }

    async fn verify_transaction(&self, transaction: &Transaction<'_>) -> Result<(), DeliveryError> {
        verify_active_package(
            transaction,
            &crate::activation::activation_layout(),
            &self.identity.database_id,
            &self.identity.package_digest,
            self.identity.posture,
            IDENTITY_LOCK_TIMEOUT_MS,
        )
        .await
    }

    /// An event says that somebody has something to do. Once the task is
    /// decided, taken, moved or erased that is no longer true, so the event
    /// ends unsent. Review rows are read without a lock: a decision never
    /// waits for this worker.
    async fn retire_obsolete_events(
        &self,
        transaction: &Transaction<'_>,
    ) -> Result<(), DeliveryError> {
        transaction
            .execute(
                "WITH obsolete AS (
                     SELECT outbox.event_id
                     FROM registry_webhook_delivery_state state
                     JOIN registry_outbox outbox ON outbox.event_id=state.event_id
                     JOIN casework_task_hook_events event ON event.event_id=state.event_id
                     WHERE state.state='pending'
                       AND state.next_attempt_at<=transaction_timestamp()
                       AND outbox.payload_expires_at>transaction_timestamp()
                       AND NOT EXISTS (
                           SELECT 1 FROM casework_review_tasks t
                           JOIN casework_review_requests r ON r.request_id=t.request_id
                           WHERE t.task_id=event.task_id
                             AND r.lifecycle='reviewing'
                             AND r.active_stage_index=t.stage_index
                             AND (r.expires_at IS NULL OR r.expires_at>transaction_timestamp())
                             AND t.queue_id=event.queue_id
                             AND CASE event.trigger
                                 WHEN 'task.opened' THEN t.state='open'
                                     AND t.assignment_generation=event.assignment_generation
                                 WHEN 'task.assigned' THEN t.state='claimed'
                                     AND t.assignment_generation=event.assignment_generation
                                 ELSE t.state IN ('open','claimed')
                             END)
                     FOR UPDATE OF outbox SKIP LOCKED
                 )
                 UPDATE registry_outbox outbox SET payload_expires_at=transaction_timestamp()
                 FROM obsolete WHERE outbox.event_id=obsolete.event_id",
                &[],
            )
            .await
            .map(drop)
            .map_err(|error| {
                // Only the SQLSTATE: a database message can quote a row value.
                let sqlstate = error.code().map_or("none", |code| code.code());
                tracing::error!(sqlstate, "the untrue task events could not be retired");
                DeliveryError::Unavailable
            })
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
            code: BoundedText::new(PROPOSAL_UNSUPPORTED_CODE.to_owned())
                .map_err(logged("refuse a hook proposal", DeliveryError::Unavailable))?,
            summary: BoundedText::new("Casework task hooks cannot propose changes".to_owned())
                .map_err(logged("refuse a hook proposal", DeliveryError::Unavailable))?,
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

    /// The entry names the event, the hook and the package, never the task,
    /// the assignee or the receiver.
    async fn record_audit(&self, record: DeliveryAuditRecord<'_>) -> Result<(), DeliveryError> {
        let audit = self.audit.as_ref().ok_or(DeliveryError::Unavailable)?;
        let mut fields = Map::new();
        fields.insert("hookEventId".to_owned(), json!(record.event_id));
        fields.insert(
            "compiledDeliveryId".to_owned(),
            json!(record.compiled_delivery_id),
        );
        fields.insert("packageDigest".to_owned(), json!(record.package_revision));
        let correlation = format!(
            "{}/{}/{}/{}",
            record.event_id, record.compiled_delivery_id, record.generation, record.attempt
        );
        let entry = hook_audit_entry(
            CASEWORK_AUDIT_SCHEMA,
            "casework.hook-delivery",
            &correlation,
            fields,
            &record,
        )
        .map_err(logged(
            "build a task hook audit entry",
            DeliveryError::Unavailable,
        ))?;
        audit.append(entry).await.map_err(|error| {
            tracing::error!(error = %error, "the task hook audit entry could not be written");
            DeliveryError::Unavailable
        })
    }

    fn operational_event(&self, event: DeliveryOperationalEvent) {
        match event {
            DeliveryOperationalEvent::IterationFailed => {
                tracing::warn!(event = "casework_hook_delivery_iteration_failed");
            }
            DeliveryOperationalEvent::TransitionFailed(code) => {
                tracing::warn!(
                    event = "casework_hook_delivery_transition_failed",
                    code = code.as_str()
                );
            }
        }
    }
}

/// The delivery side of the task hooks.
#[derive(Clone)]
pub struct TaskHookDelivery {
    inner: DeliveryService<TaskHookSeams>,
}

impl TaskHookDelivery {
    /// Attempt one due delivery.
    pub async fn deliver_once(&self) -> Result<DeliveryOutcome, DeliveryError> {
        self.inner.deliver_once().await
    }

    /// Deliver until `shutdown` says stop.
    pub async fn run(self, shutdown: watch::Receiver<bool>) {
        DeliveryWorker::new(self.inner).run(shutdown).await;
    }
}
