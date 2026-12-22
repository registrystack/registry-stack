// SPDX-License-Identifier: Apache-2.0

//! Concrete PostgreSQL mutation runtime for the compiled HTTP surface.

#[path = "proposal.rs"]
mod proposal;

use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Value};
use uuid::Uuid;

use crate::api::{
    ActionTargetConditionsInput, AuthorizedActionContext, AuthorizedRequestContext,
    BatchMutationInput, ConditionalMutationInput, CreateMutationInput, HeldReadResponse,
    ImmediateActionInput, RowBoundaryOperator as ApiRowBoundaryOperator, VerifiedRowBoundary,
};
use crate::audit::{record_http_refusal_audit, HttpRefusalAudit, RegistryAudit};
use crate::correlation::RequestCorrelation;
use crate::event_destination::ActivatedEventDestinationRegistry;
use crate::ingestion_store::{self, IngestionAttemptOutcome, IngestionRunStatus, RunParty};
use crate::model::CompiledRegistry;
use crate::mutation::{
    valid_strong_etag, BatchMutationItem, BatchMutationRequest, IngestionChunkBinding,
    MutationBody, MutationError, MutationOutcome, MutationPlan, MutationRequest,
    MutationTransaction, PatchOperation,
};
#[cfg(feature = "postgres-test")]
use crate::mutation::{MutationFaultPoint, NativeMutationCheckpoint};
use crate::problem_location::RequestLocation;

use super::cancellation::QueryCancellationGuard;
use super::{
    begin_record_transaction, ActionClaimContext, ClaimContext, ExpectedRegistryIdentity,
    RegistryLockKey, RowBoundaryContext, RuntimePool,
};

pub(super) const REQUEST_ACTION_TIMEOUT: Duration = Duration::from_secs(30);

pub(crate) enum ActionTargetMembershipObservation {
    Authorized,
    OutsideBoundary,
    ActingForNotHeld,
    Withheld,
    Missing,
}

fn action_timeout_for_http_deadline(http_request_timeout: Duration) -> Duration {
    REQUEST_ACTION_TIMEOUT.min(http_request_timeout)
}

#[cfg(feature = "postgres-test")]
#[derive(Clone)]
struct ProposalReadBarrier {
    loaded: Arc<tokio::sync::Notify>,
    resume: Arc<tokio::sync::Notify>,
}

#[derive(Clone)]
pub struct PostgresRecordMutationService {
    pool: RuntimePool,
    registry: Arc<CompiledRegistry>,
    coordinator: MutationTransaction,
    expected: ExpectedRegistryIdentity,
    lock_key: RegistryLockKey,
    lock_timeout: Duration,
    audit: RegistryAudit,
    field_encryption: Option<Arc<crate::field_encryption::FieldEncryptionService>>,
    action_timeout: Duration,
    #[cfg(feature = "postgres-test")]
    automatic_proposal_lease_for_test: Option<Duration>,
    #[cfg(feature = "postgres-test")]
    proposal_read_barrier_for_test: Option<ProposalReadBarrier>,
    #[cfg(feature = "postgres-test")]
    task_context_barrier_for_test: Option<ProposalReadBarrier>,
    #[cfg(feature = "postgres-test")]
    automatic_apply_barrier_for_test: Option<ProposalReadBarrier>,
    evidence_timeout: Duration,
    evidence_evaluator: Option<Arc<crate::action_evidence::ActionEvidenceEvaluator>>,
    review_result_source: Option<Arc<dyn crate::review_store::ReviewResultSource>>,
    fault: MutationFaultControl,
}

/// One durable ingestion-run creation as the authenticated surface admits it.
/// The caller keeps the source file and the derived counts; the run keeps the
/// binding and refuses every divergence from it.
pub struct IngestionRunCreateInput {
    pub entity_id: String,
    pub operation: String,
    pub profile_id: String,
    pub package_revision: String,
    pub schema_fingerprint: String,
    pub input_digest: String,
    pub input_length: i64,
    pub item_count: i64,
    pub chunk_count: i64,
    pub chunk_algorithm_version: String,
}

/// One chunk submission against the next expected chunk of a run.
pub struct IngestionChunkSubmitInput {
    pub run_id: Uuid,
    pub entity_id: String,
    pub chunk_index: i64,
    pub items: Vec<Value>,
    pub digest: String,
    pub prefix_digest: String,
}

/// The bounded, creator-scoped listing one caller can see.
pub struct IngestionRunListQuery {
    pub entity_id: String,
    pub status: Option<String>,
    pub input_digest: Option<String>,
    pub after_run_id: Option<Uuid>,
    pub limit: i64,
}

/// A refused ingestion-run call. `answered` is true when the call's refusal
/// is already on record as the `response` of the ingestion `request` entry it
/// wrote, so the caller must not record it again in another schema.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IngestionRefusal {
    pub error: IngestionServiceError,
    pub answered: bool,
}

/// What one ingestion-run call has recorded so far: the ingestion `request`
/// entry it wrote, or whether it handed the chunk to the batch mutation,
/// which records its own attempt and refusal.
#[derive(Default)]
struct IngestionAudit {
    run: Option<ingestion_store::RunAttempt>,
    batch: bool,
    /// The transition reached its commit. A commit that returned an error
    /// does not prove it rolled back, and a commit that succeeded before its
    /// response entry was accepted happened, so from here the request is
    /// answered unfinished, never refused.
    reached_commit: bool,
}

impl IngestionAudit {
    /// Mark the transition as committing: every later failure leaves its
    /// outcome unknown to the request entry.
    fn reach_commit(&mut self) {
        self.reached_commit = true;
    }
}

/// The closed refusal vocabulary of the ingestion-run service. It is bounded
/// and value-free: no chunk bytes, row values, or bearer material appear.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum IngestionServiceError {
    RequestInvalid,
    RequestInvalidAt(RequestLocation),
    InvalidTimerWindow {
        at_field: String,
        not_after_field: String,
    },
    /// The Record type's mutation policy sends the chunk's operation to a
    /// Proposal.
    ProposalRequired {
        operation: crate::contract::Operation,
    },
    PreconditionFailed,
    ActingForNotHeld,
    NotFound,
    ProfileMismatch,
    RunNotOpen,
    RunBlocked,
    ChunkMismatch,
    ReceiptErased,
    Unavailable,
}

impl PostgresRecordMutationService {
    pub(crate) fn pool(&self) -> RuntimePool {
        self.pool.clone()
    }

    pub(crate) fn expected(&self) -> &ExpectedRegistryIdentity {
        &self.expected
    }

    pub(crate) fn lock_key(&self) -> RegistryLockKey {
        self.lock_key
    }

    pub(crate) fn lock_timeout(&self) -> Duration {
        self.lock_timeout
    }

    pub(crate) fn audit(&self) -> &RegistryAudit {
        &self.audit
    }

    #[must_use]
    pub fn with_task_status(
        mut self,
        checker: Arc<dyn crate::task_grant::TaskGrantStatusChecker>,
    ) -> Self {
        self.coordinator = self.coordinator.with_task_status(checker);
        self
    }

    /// Spend idempotency keys under the runtime's verified issuer and keep
    /// held responses for its configured receipt horizon.
    #[must_use]
    pub fn with_idempotency_policy(
        mut self,
        policy: crate::idempotency::IdempotencyPolicy,
    ) -> Self {
        self.coordinator = self.coordinator.with_idempotency_policy(policy);
        self
    }

    #[must_use]
    pub fn with_attachment_storage(
        mut self,
        storage: crate::attachment_storage::AttachmentStorage,
    ) -> Self {
        self.coordinator = self.coordinator.with_attachment_storage(storage);
        self
    }
    #[must_use]
    pub fn with_attachment_verification(
        mut self,
        verification: crate::attachment_verification::AttachmentVerification,
    ) -> Self {
        self.coordinator = self.coordinator.with_attachment_verification(verification);
        self
    }

    /// Bind the field-encryption key state record writes seal and open under.
    #[must_use]
    pub fn with_field_encryption(
        mut self,
        service: Arc<crate::field_encryption::FieldEncryptionService>,
    ) -> Self {
        self.field_encryption = Some(Arc::clone(&service));
        self.coordinator = self.coordinator.with_field_encryption(service);
        self
    }

    /// Bind operator-approved Evidence clients for immediate actions that declare Evidence.
    #[must_use]
    pub fn with_evidence_evaluator(
        mut self,
        evaluator: Arc<crate::action_evidence::ActionEvidenceEvaluator>,
    ) -> Self {
        self.evidence_evaluator = Some(evaluator);
        self
    }

    /// Carry a review result recorded in `transaction` into the Proposal
    /// lifecycle: a rejection ends the Proposal and a changes-requested
    /// result records `review-returned`, each with its lifecycle event. A
    /// refused review request records `review-request-refused` the same way.
    pub(crate) async fn record_review_change(
        &self,
        transaction: &tokio_postgres::Transaction<'_>,
        authority: &str,
        action_id: &str,
        proposal_id: Uuid,
        version: i64,
        status: &str,
    ) -> Result<(), MutationError> {
        self.coordinator
            .record_review_change(
                transaction,
                &self.registry,
                authority,
                action_id,
                proposal_id,
                version,
                status,
            )
            .await
    }

    #[must_use]
    pub fn with_review_result_source(
        mut self,
        source: Arc<crate::review_store::ReviewAuthorityRegistry>,
    ) -> Self {
        self.coordinator = self
            .coordinator
            .with_review_authorities(Arc::clone(&source));
        let result_source: Arc<dyn crate::review_store::ReviewResultSource> = source.clone();
        self.review_result_source = Some(result_source);
        self
    }

    /// Keep the evidence lifecycle within the outer HTTP request budget.
    #[must_use]
    pub(crate) fn with_evidence_timeout(mut self, timeout: Duration) -> Self {
        self.evidence_timeout = timeout.min(self.action_timeout);
        self
    }

    /// Keep every Action inside the outer HTTP request budget.
    #[must_use]
    pub(crate) fn with_http_request_timeout(mut self, timeout: Duration) -> Self {
        self.action_timeout = action_timeout_for_http_deadline(timeout);
        self.evidence_timeout = self.evidence_timeout.min(self.action_timeout);
        self
    }

    pub async fn invoke_action(
        &self,
        input: ImmediateActionInput<'_>,
    ) -> Result<MutationOutcome, MutationError> {
        // One deadline includes admission, every queue/pool wait, external
        // processing and all SQL attempts. No phase can renew the budget.
        let started = tokio::time::Instant::now();
        let claims = strict_action_context(input.context, input.action_id)?;
        let target_authority = strict_action_target_authority(input.context)?;
        let fault = match self.fault {
            #[cfg(feature = "postgres-test")]
            MutationFaultControl::At(point) => crate::mutation::FaultControl::At(point),
            _ => crate::mutation::FaultControl::Disabled,
        };
        let is_evidence = self
            .registry
            .actions()
            .actions
            .iter()
            .find(|action| action.id == input.action_id)
            .is_some_and(|action| {
                !action.evidence.is_empty() || !action.commit_evidence.is_empty()
            });
        let deadline = started
            + if is_evidence {
                self.evidence_timeout.min(self.action_timeout)
            } else {
                self.action_timeout
            };
        if let Some(binding) = claims.task_grant() {
            tokio::time::timeout_at(deadline, self.coordinator.check_task_authority(binding))
                .await
                .map_err(|_| MutationError::Unavailable)??;
        }
        if is_evidence {
            return tokio::time::timeout_at(
                deadline,
                self.invoke_evidence_action(input, &claims, &target_authority, fault, deadline),
            )
            .await
            .unwrap_or(Err(MutationError::Unavailable));
        }
        let client = tokio::time::timeout_at(deadline, self.pool.get())
            .await
            .map_err(|_| MutationError::Unavailable)?
            .map_err(|_| MutationError::Unavailable)?;
        let mut guard = QueryCancellationGuard::new(self.pool.clone(), client);
        match tokio::time::timeout_at(
            deadline,
            self.coordinator.execute_immediate_action(
                guard.client(),
                &self.pool,
                &self.registry,
                input,
                &claims,
                &target_authority,
                fault,
                deadline,
            ),
        )
        .await
        {
            Ok(result) => {
                guard.disarm();
                result
            }
            Err(_) => {
                guard.cancel_and_discard().await;
                Err(MutationError::Unavailable)
            }
        }
    }

    async fn invoke_evidence_action(
        &self,
        input: ImmediateActionInput<'_>,
        claims: &ActionClaimContext,
        target_authority: &std::collections::BTreeMap<String, Vec<RowBoundaryContext>>,
        fault: crate::mutation::FaultControl,
        deadline: tokio::time::Instant,
    ) -> Result<MutationOutcome, MutationError> {
        let route_id = input.route_id;
        let correlation = input.correlation;
        let mut prepared = {
            let client = self
                .pool
                .get()
                .await
                .map_err(|_| MutationError::Unavailable)?;
            let mut guard = QueryCancellationGuard::new(self.pool.clone(), client);
            let result = self
                .coordinator
                .preflight_evidence_action(
                    guard.client(),
                    &self.registry,
                    input,
                    claims,
                    target_authority,
                    deadline,
                )
                .await;
            guard.disarm();
            match result? {
                Ok(prepared) => prepared,
                Err(receipt) => return Ok(receipt),
            }
        }; // Drop the entire pooled connection before evaluation or acquisition.
        let mut frozen = match (
            self.evidence_evaluator.as_ref(),
            prepared.request_plan.take(),
        ) {
            (Some(_), Some(outcome)) => crate::action_evidence::FrozenEvidenceEvaluation {
                outcome,
                acquisitions: Vec::new(),
            },
            (Some(evaluator), None) => {
                let evaluation_date = crate::action_handler::trusted_evaluation_date(
                    &prepared.action,
                    &self.registry,
                    prepared.trusted_now,
                )
                .map_err(MutationError::ActionHandlerFailure)?;
                evaluator
                    .evaluate(
                        prepared.action.clone(),
                        prepared.inputs.clone(),
                        evaluation_date,
                        deadline.into_std(),
                    )
                    .await
            }
            (None, _) => crate::action_evidence::FrozenEvidenceEvaluation {
                outcome: Err(MutationError::Unavailable),
                acquisitions: Vec::new(),
            },
        };
        if frozen.outcome.is_ok() && !prepared.commit_requests.is_empty() {
            if let Some(evaluator) = self.evidence_evaluator.as_ref() {
                match evaluator
                    .acquire_preconditions(prepared.commit_requests.clone(), deadline.into_std())
                    .await
                {
                    Ok(mut acquisitions) => frozen.acquisitions.append(&mut acquisitions),
                    Err(error) => frozen.outcome = Err(error),
                }
            }
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(MutationError::Unavailable);
        }
        if let Some(binding) = claims.task_grant() {
            self.coordinator.check_task_authority(binding).await?;
        }
        let client = self
            .pool
            .get()
            .await
            .map_err(|_| MutationError::Unavailable)?;
        let mut guard = QueryCancellationGuard::new(self.pool.clone(), client);
        // Receipt recovery is deliberately also performed for refusals and
        // dependency failures. A concurrent committed application takes priority.
        let result = self
            .coordinator
            .finalize_evidence_action(
                guard.client(),
                &self.registry,
                &mut prepared,
                &frozen,
                claims,
                target_authority,
                route_id,
                correlation,
                fault,
                deadline,
            )
            .await;
        guard.disarm();
        result
    }

    pub(crate) async fn verify_action_acting_for_held(
        &self,
        context: &AuthorizedActionContext,
    ) -> Result<(), MutationError> {
        let Some(party) = context.acting_for() else {
            return Ok(());
        };
        let claims = strict_action_context(context, context.action_id())?;
        // The probes of a Proposal Action are executable by its Proposal role
        // alone.
        let kind = if self
            .registry
            .actions()
            .actions
            .iter()
            .any(|action| action.id == claims.action_id() && action.execution.is_proposal())
        {
            crate::generated_ddl::PolicyRoleKind::Proposal
        } else {
            crate::generated_ddl::PolicyRoleKind::Action
        };
        let client = self
            .pool
            .get()
            .await
            .map_err(|_| MutationError::Unavailable)?;
        let mut guard = QueryCancellationGuard::new(self.pool.clone(), client);
        let mut guarded = super::begin_action_transaction(
            guard.client(),
            self.lock_key,
            self.lock_timeout,
            &self.expected,
            &claims,
        )
        .await
        .map_err(|_| MutationError::Unavailable)?;
        guarded
            .switch_policy_role(kind, claims.access_profile())
            .await
            .map_err(|_| MutationError::Unavailable)?;
        let held = super::verify_target_acting_for_held(
            guarded.transaction(),
            claims.access_profile(),
            claims.target_memberships(),
            party,
        )
        .await
        .map_err(|_| MutationError::Unavailable)?;
        guarded
            .reset_policy_role()
            .await
            .map_err(|_| MutationError::Unavailable)?;
        guarded
            .commit()
            .await
            .map_err(|_| MutationError::Unavailable)?;
        guard.disarm();
        if !held {
            return Err(MutationError::ActingForNotHeld);
        }
        Ok(())
    }

    pub(crate) async fn observe_action_target_membership(
        &self,
        context: &AuthorizedRequestContext,
        entity: &crate::model::CompiledEntity,
        record: uuid::Uuid,
        revision: i64,
        memberships: &[crate::model::CompiledMembershipBoundary],
        disclosed_fields: &std::collections::BTreeSet<String>,
    ) -> Result<ActionTargetMembershipObservation, MutationError> {
        let claims = strict_claim_context(&self.registry, context, &entity.id)?;
        let client = self
            .pool
            .get()
            .await
            .map_err(|_| MutationError::Unavailable)?;
        let mut guard = QueryCancellationGuard::new(self.pool.clone(), client);
        let mut guarded = super::begin_record_transaction(
            guard.client(),
            self.lock_key,
            self.lock_timeout,
            &self.expected,
            &claims,
        )
        .await
        .map_err(|_| MutationError::Unavailable)?;
        // Switch to the Record policy role for row visibility; note that
        // target_function_name probes inside this query also need membership
        // source read authority under the same role.
        guarded
            .switch_policy_role(
                crate::generated_ddl::PolicyRoleKind::Record,
                claims.access_profile(),
            )
            .await
            .map_err(|_| MutationError::Unavailable)?;
        if let Some(party) = claims.acting_for() {
            let held = super::verify_boundaries_acting_for_held(
                guarded.transaction(),
                claims.access_profile(),
                memberships,
                party,
            )
            .await
            .map_err(|_| MutationError::Unavailable)?;
            if !held {
                return Ok(ActionTargetMembershipObservation::ActingForNotHeld);
            }
        }
        let predicates = memberships
            .iter()
            .map(|boundary| {
                let is_within = boundary.is_within();
                let probe = crate::membership::RowProbe {
                    kind: if is_within {
                        crate::membership::RowProbeKind::Within
                    } else {
                        crate::membership::RowProbeKind::Membership
                    },
                    function: if is_within {
                        crate::membership::within_target_function_name(
                            claims.access_profile(),
                            &boundary.membership_entity,
                        )
                    } else {
                        crate::membership::target_function_name(
                            claims.access_profile(),
                            &boundary.membership_entity,
                        )
                    },
                    fields: boundary
                        .target_fields()
                        .into_iter()
                        .map(str::to_owned)
                        .collect(),
                    source: Some(boundary.membership_entity.clone()),
                    form: if is_within {
                        crate::membership::RowProbeForm::WithinReach
                    } else {
                        crate::membership::RowProbeForm::PerKey
                    },
                };
                probe.sql_for(|field_id| {
                    if field_id == entity.canonical_id.id {
                        "record_id".to_owned()
                    } else {
                        format!("\"{}\"", entity.fields[field_id].physical_name)
                    }
                })
            })
            .collect::<Vec<_>>()
            .join(" AND ");
        let disclosure = crate::disclosure::plan(entity, claims.access_profile());
        let mut withholds = disclosure
            .conditions()
            .iter()
            .filter_map(|condition| {
                let crate::model::DisclosureWithhold::Fields(fields) = &condition.withhold else {
                    return None;
                };
                (!fields.is_disjoint(disclosed_fields)).then(|| {
                    crate::disclosure::when_sql(entity, &condition.when, &|field| {
                        format!("\"{}\"", entity.fields[field].physical_name)
                    })
                })
            })
            .collect::<Vec<_>>();
        withholds.push("false".into());
        let withheld = withholds.join(" OR ");
        // Check the Action's boundary on the same revision as the ordinary
        // GET. Evaluate field withholding only for an admitted target.
        let sql = format!(
            "SELECT CASE WHEN ({predicates}) IS NOT TRUE THEN false
                         WHEN ({withheld}) IS TRUE THEN NULL
                         ELSE true END
               FROM registry_data.\"{}\" WHERE record_id=$1 AND record_revision=$2 AND record_lifecycle='active'",
            entity.physical_table,
        );
        let row = guarded
            .transaction()
            .query_opt(&sql, &[&record, &revision])
            .await
            .map_err(|_| MutationError::Unavailable)?;
        guarded
            .reset_policy_role()
            .await
            .map_err(|_| MutationError::Unavailable)?;
        drop(guarded);
        guard.disarm();
        let Some(row) = row else {
            return Ok(ActionTargetMembershipObservation::Missing);
        };
        match row.try_get(0).map_err(|_| MutationError::Unavailable)? {
            Some(true) => Ok(ActionTargetMembershipObservation::Authorized),
            Some(false) => Ok(ActionTargetMembershipObservation::OutsideBoundary),
            None => Ok(ActionTargetMembershipObservation::Withheld),
        }
    }

    pub async fn action_target_conditions(
        &self,
        input: ActionTargetConditionsInput<'_>,
    ) -> Result<HeldReadResponse, MutationError> {
        let claims = strict_action_context(input.context, input.action_id)?;
        let target_authority = strict_action_target_authority(input.context)?;
        if let Some(binding) = claims.task_grant() {
            self.coordinator.check_task_authority(binding).await?;
        }
        let client = self
            .pool
            .get()
            .await
            .map_err(|_| MutationError::Unavailable)?;
        let mut guard = QueryCancellationGuard::new(self.pool.clone(), client);
        match tokio::time::timeout(
            self.action_timeout,
            self.coordinator.action_target_conditions(
                guard.client(),
                &self.registry,
                input,
                &claims,
                &target_authority,
            ),
        )
        .await
        {
            Ok(result) => {
                guard.disarm();
                result
            }
            Err(_) => {
                guard.cancel_and_discard().await;
                Err(MutationError::Unavailable)
            }
        }
    }

    /// `instance_id` is the runtime file's `identity.instanceId`, which the
    /// event source of every captured envelope names.
    #[must_use]
    pub fn new(
        pool: RuntimePool,
        registry: Arc<CompiledRegistry>,
        expected: ExpectedRegistryIdentity,
        instance_id: &str,
        lock_key: RegistryLockKey,
        lock_timeout: Duration,
        audit: RegistryAudit,
    ) -> Self {
        Self::new_with_event_destinations(
            pool,
            registry,
            expected,
            instance_id,
            lock_key,
            lock_timeout,
            audit,
            None,
        )
    }

    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn new_with_event_destinations(
        pool: RuntimePool,
        registry: Arc<CompiledRegistry>,
        expected: ExpectedRegistryIdentity,
        instance_id: &str,
        lock_key: RegistryLockKey,
        lock_timeout: Duration,
        audit: RegistryAudit,
        event_destinations: Option<Arc<ActivatedEventDestinationRegistry>>,
    ) -> Self {
        let coordinator = MutationTransaction::new_with_event_destinations(
            lock_key,
            lock_timeout,
            expected.clone(),
            instance_id,
            audit.clone(),
            event_destinations,
        );
        Self {
            pool,
            registry,
            coordinator,
            expected,
            lock_key,
            lock_timeout,
            audit,
            field_encryption: None,
            action_timeout: REQUEST_ACTION_TIMEOUT,
            #[cfg(feature = "postgres-test")]
            automatic_proposal_lease_for_test: None,
            #[cfg(feature = "postgres-test")]
            proposal_read_barrier_for_test: None,
            #[cfg(feature = "postgres-test")]
            task_context_barrier_for_test: None,
            #[cfg(feature = "postgres-test")]
            automatic_apply_barrier_for_test: None,
            evidence_timeout: REQUEST_ACTION_TIMEOUT,
            evidence_evaluator: None,
            review_result_source: None,
            fault: MutationFaultControl::Disabled,
        }
    }

    #[cfg(feature = "postgres-test")]
    #[must_use]
    #[doc(hidden)]
    pub fn with_action_timeout_for_test(mut self, timeout: Duration) -> Self {
        self.action_timeout = timeout;
        self
    }
    #[cfg(feature = "postgres-test")]
    #[doc(hidden)]
    pub fn with_automatic_proposal_lease_for_test(mut self, lease: Duration) -> Self {
        assert!(!lease.is_zero());
        self.automatic_proposal_lease_for_test = Some(lease);
        self
    }

    #[cfg(feature = "postgres-test")]
    #[must_use]
    #[doc(hidden)]
    pub fn with_proposal_read_barrier_for_test(
        mut self,
        loaded: Arc<tokio::sync::Notify>,
        resume: Arc<tokio::sync::Notify>,
    ) -> Self {
        self.proposal_read_barrier_for_test = Some(ProposalReadBarrier { loaded, resume });
        self
    }

    #[cfg(feature = "postgres-test")]
    #[must_use]
    #[doc(hidden)]
    pub fn with_task_context_barrier_for_test(
        mut self,
        loaded: Arc<tokio::sync::Notify>,
        resume: Arc<tokio::sync::Notify>,
    ) -> Self {
        self.task_context_barrier_for_test = Some(ProposalReadBarrier { loaded, resume });
        self
    }

    /// Pause the automatic worker after it has read the Proposal and before
    /// it applies it, so a test can land another write in between.
    #[cfg(feature = "postgres-test")]
    #[must_use]
    #[doc(hidden)]
    pub fn with_automatic_apply_barrier_for_test(
        mut self,
        loaded: Arc<tokio::sync::Notify>,
        resume: Arc<tokio::sync::Notify>,
    ) -> Self {
        self.automatic_apply_barrier_for_test = Some(ProposalReadBarrier { loaded, resume });
        self
    }

    #[cfg(feature = "postgres-test")]
    #[must_use]
    #[doc(hidden)]
    pub fn with_fault_for_test(mut self, fault: MutationFaultPoint) -> Self {
        self.coordinator = self.coordinator.with_fault_for_test(fault);
        self.fault = MutationFaultControl::At(fault);
        self
    }

    #[cfg(feature = "postgres-test")]
    #[must_use]
    #[doc(hidden)]
    pub fn with_native_mutation_checkpoint(
        mut self,
        checkpoint: Option<NativeMutationCheckpoint>,
    ) -> Self {
        self.coordinator = self.coordinator.with_native_mutation_checkpoint(checkpoint);
        self
    }

    #[cfg(feature = "postgres-test")]
    #[must_use]
    #[doc(hidden)]
    pub fn with_refusal_audit_fault_for_test(mut self) -> Self {
        self.fault = MutationFaultControl::RefusalAudit;
        self
    }

    pub(crate) async fn record_refusal(
        &self,
        event: HttpRefusalAudit<'_>,
    ) -> Result<(), MutationError> {
        #[cfg(feature = "postgres-test")]
        if matches!(self.fault, MutationFaultControl::RefusalAudit) {
            return Err(MutationError::Unavailable);
        }
        record_http_refusal_audit(&self.audit, &self.expected, event)
            .await
            .map_err(MutationError::from)
    }

    pub(crate) async fn record_action_refusal<'a>(
        &self,
        action_id: &'a str,
        mut event: HttpRefusalAudit<'a>,
    ) -> Result<(), MutationError> {
        event.action_id = Some(action_id);
        event.target_record = None;
        self.record_refusal(event).await
    }

    pub async fn create(
        &self,
        input: CreateMutationInput<'_>,
    ) -> Result<MutationOutcome, MutationError> {
        let mut client = self
            .pool
            .get()
            .await
            .map_err(|_| MutationError::Unavailable)?;
        let claims = direct_write_claim_context(&self.registry, input.context, input.entity_id)?;
        let plan = MutationPlan::from_compiled(&self.registry, input.route_id)?;
        self.execute_request(
            &mut client,
            MutationRequest {
                plan: &plan,
                idempotency_key: input.idempotency_key,
                claims: &claims,
                record_id: None,
                expected_etag: None,
                body: MutationBody::Create(input.data),
                response_fields: input.response_fields,
                representation: input.representation,
                correlation: input.correlation.clone(),
            },
        )
        .await
    }

    pub async fn patch(
        &self,
        input: ConditionalMutationInput<'_>,
        patch: Vec<PatchOperation>,
    ) -> Result<MutationOutcome, MutationError> {
        self.conditional_mutation(input, MutationBody::Patch(patch))
            .await
    }

    pub async fn batch(
        &self,
        input: BatchMutationInput<'_>,
    ) -> Result<MutationOutcome, MutationError> {
        let mut client = self
            .pool
            .get()
            .await
            .map_err(|_| MutationError::Unavailable)?;
        let claims = direct_write_claim_context(&self.registry, input.context, input.entity_id)?;
        let plan = MutationPlan::from_compiled(&self.registry, input.route_id)?;
        let request = BatchMutationRequest {
            plan: &plan,
            idempotency_key: input.idempotency_key,
            claims: &claims,
            change_context: input.change_context,
            items: input.items,
            response_fields: input.response_fields,
            body_bytes: input.body_bytes,
            correlation: input.correlation.clone(),
            ingestion: None,
        };
        #[cfg(feature = "postgres-test")]
        if let MutationFaultControl::At(fault) = self.fault {
            return self
                .coordinator
                .execute_batch_with_fault(&mut client, request, fault)
                .await;
        }
        self.coordinator.execute_batch(&mut client, request).await
    }

    /// Parse one chunk item exactly as the compiled batch route parses its
    /// own item members, so a run chunk and a direct batch submission of the
    /// same bytes execute the same mutation.
    fn parse_ingestion_item(item: &Value) -> Option<BatchMutationItem> {
        let object = item.as_object()?;
        match object.get("operation").and_then(Value::as_str) {
            Some("create")
                if object.len() == 2 && object.get("data").is_some_and(Value::is_object) =>
            {
                Some(BatchMutationItem::Create(
                    object.get("data")?.as_object()?.clone(),
                ))
            }
            Some("patch")
                if object.len() == 4
                    && object.contains_key("recordId")
                    && object.contains_key("ifMatch")
                    && object.contains_key("patch") =>
            {
                let record_id = object.get("recordId")?.as_str()?;
                let expected_etag = object.get("ifMatch")?.as_str()?;
                if !Uuid::parse_str(record_id).is_ok_and(|id| id.to_string() == record_id)
                    || !valid_strong_etag(expected_etag)
                {
                    return None;
                }
                let patch =
                    crate::mutation::parse_json_patch_document(object.get("patch")?.clone())
                        .ok()?;
                Some(BatchMutationItem::Patch {
                    record_id: record_id.to_owned(),
                    expected_etag: expected_etag.to_owned(),
                    patch,
                })
            }
            _ => None,
        }
    }

    /// The audit pseudonym of one ingestion caller, carried by the run's audit
    /// records. It is keyed under `audit.hashKeyRef` and scoped to the
    /// database, so the same principal in another database yields an
    /// unrelated reference. It decides nothing: a run belongs to the verified
    /// issuer and subject stored with it, so rotating the audit key changes
    /// this pseudonym without hiding any run from its creator.
    fn ingestion_principal_reference(
        &self,
        principal: &str,
        caller_issuer: Option<&str>,
    ) -> Result<String, IngestionServiceError> {
        crate::audit::ingestion_principal_pseudonym(
            &self.audit.profile().key_hasher(),
            &self.expected.database_id,
            principal,
            caller_issuer,
        )
        .map_err(|_| IngestionServiceError::Unavailable)
    }

    /// The reference of the claim context one run is bound to. It covers the
    /// same members an ordinary mutation's idempotency binding covers, with
    /// the database rather than the package revision as its scope, so a
    /// committed chunk's replay still answers across a package change while a
    /// drifted context cannot replay or continue the run. It is unkeyed, so
    /// rotating the audit key leaves every run's binding unchanged.
    fn ingestion_context_reference(
        &self,
        claims: &ClaimContext,
    ) -> Result<String, IngestionServiceError> {
        ingestion_context_reference(&self.expected.database_id, claims)
    }

    fn ingestion_party(
        &self,
        claims: &ClaimContext,
    ) -> Result<Option<RunParty>, IngestionServiceError> {
        RunParty::from_claims(&self.audit, &self.expected.activation_id, claims)
            .map_err(|_| IngestionServiceError::Unavailable)
    }

    async fn verify_ingestion_acting_for_in_tx(
        &self,
        guarded: &mut super::GuardedTransaction<'_>,
        entity_id: &str,
        claims: &ClaimContext,
    ) -> Result<(), IngestionServiceError> {
        let Some(party) = claims.acting_for() else {
            return Ok(());
        };
        let entity = self
            .registry
            .entities()
            .get(entity_id)
            .ok_or(IngestionServiceError::RequestInvalid)?;
        guarded
            .switch_policy_role(
                crate::generated_ddl::PolicyRoleKind::Record,
                claims.access_profile(),
            )
            .await
            .map_err(|_| IngestionServiceError::Unavailable)?;
        let held = super::verify_record_acting_for_held(
            guarded.transaction(),
            entity,
            claims.access_profile(),
            party,
        )
        .await
        .map_err(|_| IngestionServiceError::Unavailable)?;
        guarded
            .reset_policy_role()
            .await
            .map_err(|_| IngestionServiceError::Unavailable)?;
        if !held {
            return Err(IngestionServiceError::ActingForNotHeld);
        }
        Ok(())
    }

    async fn verify_ingestion_acting_for_held(
        &self,
        entity_id: &str,
        claims: &ClaimContext,
    ) -> Result<(), IngestionServiceError> {
        if claims.acting_for().is_none() {
            return Ok(());
        }
        let mut client = self.client().await?;
        let mut transaction = begin_record_transaction(
            &mut client,
            self.lock_key,
            self.lock_timeout,
            &self.expected,
            claims,
        )
        .await
        .map_err(|_| IngestionServiceError::Unavailable)?;
        self.verify_ingestion_acting_for_in_tx(&mut transaction, entity_id, claims)
            .await?;
        transaction
            .commit()
            .await
            .map_err(|_| IngestionServiceError::Unavailable)?;
        Ok(())
    }

    /// Whether the verified caller is the one that created `run`: the issuer
    /// that verified the caller's token and its principal.
    fn created_by(
        &self,
        run: &ingestion_store::IngestionRunRecord,
        claims: &ClaimContext,
        principal: &str,
    ) -> bool {
        run.created_issuer == self.coordinator.caller_issuer(claims.caller_issuer())
            && run.created_subject == principal
    }

    async fn client(&self) -> Result<deadpool_postgres::Client, IngestionServiceError> {
        self.pool
            .get()
            .await
            .map_err(|_| IngestionServiceError::Unavailable)
    }

    /// Load one run its creator asks about. Anything else, including a run id
    /// belonging to another caller or entity, answers not found: possession
    /// of a run id grants nothing.
    async fn visible_run(
        &self,
        client: &impl tokio_postgres::GenericClient,
        context: &AuthorizedRequestContext,
        entity_id: &str,
        run_id: Uuid,
    ) -> Result<ingestion_store::IngestionRunRecord, IngestionServiceError> {
        let claims = strict_claim_context(&self.registry, context, entity_id)
            .map_err(|_| IngestionServiceError::RequestInvalid)?;
        let Some(principal) = claims.principal() else {
            return Err(IngestionServiceError::RequestInvalid);
        };
        let run = ingestion_store::load_run(client, run_id)
            .await
            .map_err(|_| IngestionServiceError::Unavailable)?
            .ok_or(IngestionServiceError::NotFound)?;
        if run.entity_id != entity_id || !self.created_by(&run, &claims, principal) {
            return Err(IngestionServiceError::NotFound);
        }
        Ok(run)
    }

    /// Record the bounded outcome of one refused attempt. The operational hint
    /// is best-effort: a failure to persist it is dropped rather than masking
    /// the original answer. Service-level refusals carry no refusal audit of
    /// their own, matching the ordinary mutation surface.
    async fn record_ingestion_attempt(
        &self,
        client: &impl tokio_postgres::GenericClient,
        run_id: Uuid,
        outcome: IngestionAttemptOutcome,
        chunk_index: i64,
    ) {
        let _ = ingestion_store::record_attempt(client, run_id, outcome, chunk_index).await;
    }

    /// Render one run against the binding that decides it. Callers pass the
    /// package identity the database holds active, never the process's own:
    /// a stale instance must report runs the way the durable state sees
    /// them, not the way its retired identity wishes it did.
    fn run_response(run: &ingestion_store::IngestionRunRecord, active: (&str, &str)) -> Value {
        run.response_json(active.0, active.1)
    }

    /// Open one ingestion run.
    pub async fn create_ingestion_run(
        &self,
        context: &AuthorizedRequestContext,
        correlation: &RequestCorrelation,
        input: IngestionRunCreateInput,
    ) -> Result<Value, IngestionRefusal> {
        let mut attempt = IngestionAudit::default();
        let result = self
            .create_ingestion_run_in(context, correlation, input, &mut attempt)
            .await;
        Self::settle_ingestion(result, attempt).await
    }

    /// Cancel one open ingestion run.
    pub async fn cancel_ingestion_run(
        &self,
        context: &AuthorizedRequestContext,
        correlation: &RequestCorrelation,
        entity_id: &str,
        run_id: Uuid,
    ) -> Result<Value, IngestionRefusal> {
        let mut attempt = IngestionAudit::default();
        let result = self
            .cancel_ingestion_run_in(context, correlation, entity_id, run_id, &mut attempt)
            .await;
        Self::settle_ingestion(result, attempt).await
    }

    /// Submit one chunk of an open ingestion run.
    pub async fn submit_ingestion_chunk(
        &self,
        context: &AuthorizedRequestContext,
        correlation: &RequestCorrelation,
        input: IngestionChunkSubmitInput,
    ) -> Result<Value, IngestionRefusal> {
        let mut attempt = IngestionAudit::default();
        let result = self
            .submit_ingestion_chunk_in(context, correlation, input, &mut attempt)
            .await;
        Self::settle_ingestion(result, attempt).await
    }

    /// Recover the retained receipt of one committed chunk.
    pub async fn ingestion_chunk_receipt(
        &self,
        context: &AuthorizedRequestContext,
        correlation: &RequestCorrelation,
        entity_id: &str,
        run_id: Uuid,
        chunk_index: i64,
    ) -> Result<Value, IngestionRefusal> {
        let mut attempt = IngestionAudit::default();
        let result = self
            .ingestion_chunk_receipt_in(
                context,
                correlation,
                entity_id,
                run_id,
                chunk_index,
                &mut attempt,
            )
            .await;
        Self::settle_ingestion(result, attempt).await
    }

    /// Refuse a committed run transition before its response entry is
    /// appended, as a lost audit append would, when the test fault after
    /// commit is configured.
    fn fail_before_run_response(&self) -> Result<(), IngestionServiceError> {
        #[cfg(feature = "postgres-test")]
        if matches!(
            self.fault,
            MutationFaultControl::At(MutationFaultPoint::AfterCommitBeforeResponseRelease)
        ) {
            return Err(IngestionServiceError::Unavailable);
        }
        Ok(())
    }

    /// Answer the ingestion `request` entry a refused call wrote, in the
    /// ingestion schema, so the refusal is never recorded only in another
    /// schema. A call refused before it wrote one leaves the refusal to its
    /// caller.
    async fn settle_ingestion(
        result: Result<Value, IngestionServiceError>,
        audit: IngestionAudit,
    ) -> Result<Value, IngestionRefusal> {
        let error = match result {
            Ok(value) => return Ok(value),
            Err(error) => error,
        };
        let answered = match audit.run {
            Some(attempt) if attempt.is_answered() => true,
            Some(attempt) if audit.reached_commit => attempt.abandon().await,
            Some(attempt) => attempt.refuse().await,
            None => audit.batch,
        };
        Err(IngestionRefusal { error, answered })
    }

    /// Create a durable ingestion run bound to the active package revision,
    /// schema fingerprint, entity, profile, operation, input digest, chunking
    /// algorithm, and announced counts.
    async fn create_ingestion_run_in(
        &self,
        context: &AuthorizedRequestContext,
        correlation: &RequestCorrelation,
        input: IngestionRunCreateInput,
        attempt: &mut IngestionAudit,
    ) -> Result<Value, IngestionServiceError> {
        if !crate::audit::profile_is_keyed(self.audit.profile()) {
            return Err(IngestionServiceError::Unavailable);
        }
        let claims = strict_claim_context(&self.registry, context, &input.entity_id)
            .map_err(|_| IngestionServiceError::RequestInvalid)?;
        let Some(principal) = claims.principal() else {
            return Err(IngestionServiceError::RequestInvalid);
        };
        if input.profile_id != claims.access_profile() {
            return Err(IngestionServiceError::ProfileMismatch);
        }
        if input.package_revision != self.expected.package_digest
            || input.schema_fingerprint != self.expected.schema_fingerprint
        {
            // The caller planned against a different active package; the run
            // is refused before it exists rather than blocked after.
            return Err(IngestionServiceError::PreconditionFailed);
        }
        if input.chunk_algorithm_version != crate::data::RUN_CHUNK_ALGORITHM_VERSION {
            return Err(IngestionServiceError::RequestInvalid);
        }
        let Some(route) =
            crate::data::ingestion_route(&self.registry, &input.entity_id, &input.profile_id)
        else {
            return Err(IngestionServiceError::RequestInvalid);
        };
        let through_import = route.operation == crate::contract::Operation::Import;
        let entity = self
            .registry
            .entities()
            .get(&input.entity_id)
            .ok_or(IngestionServiceError::RequestInvalid)?;
        let batch = entity
            .batch
            .as_ref()
            .ok_or(IngestionServiceError::RequestInvalid)?;
        // The announced operation must be one the selected profile can
        // execute to the end of every chunk, decided exactly as an import
        // binding is; otherwise the run would linger open while every chunk
        // deterministically fails item authorization.
        let announced = match input.operation.as_str() {
            "create" => crate::data::DataImportOperation::Create,
            "patch" => crate::data::DataImportOperation::Patch,
            _ => return Err(IngestionServiceError::RequestInvalid),
        };
        if !crate::data::ingestion_item_operation_admitted(
            &self.registry,
            entity,
            &input.profile_id,
            announced,
        ) {
            return Err(IngestionServiceError::RequestInvalid);
        }
        let run = ingestion_store::NewIngestionRun {
            created_issuer: self
                .coordinator
                .caller_issuer(claims.caller_issuer())
                .to_owned(),
            created_subject: principal.to_owned(),
            created_principal_reference: self
                .ingestion_principal_reference(principal, claims.caller_issuer())?,
            package_revision: input.package_revision,
            schema_fingerprint: input.schema_fingerprint,
            entity_id: input.entity_id,
            operation: input.operation,
            profile_id: input.profile_id,
            bound_context_reference: self.ingestion_context_reference(&claims)?,
            input_digest: input.input_digest,
            input_length: input.input_length,
            item_count: input.item_count,
            chunk_count: input.chunk_count,
            chunk_algorithm_version: input.chunk_algorithm_version,
            maximum_items: i64::from(batch.maximum_items),
            maximum_bytes: i64::from(batch.maximum_bytes),
            import_authority_id: None,
        };
        ingestion_store::validate_new_run(&run)
            .map_err(|_| IngestionServiceError::RequestInvalid)?;
        let party = self.ingestion_party(&claims)?;
        let request_correlation = correlation.request_id().to_string();
        // The request entry is accepted before the run is opened: an audit
        // outage refuses the creation instead of opening a run nobody
        // recorded asking for.
        attempt.run = Some(
            ingestion_store::begin_run_request(
                &self.audit,
                ingestion_store::RunRequest {
                    transition: "create",
                    run_id: None,
                    chunk_index: None,
                    package_revision: &self.expected.package_digest,
                    entity_id: &run.entity_id,
                    profile_id: &run.profile_id,
                    principal_reference: &run.created_principal_reference,
                    party: party.as_ref(),
                    audit_context: claims.audit_context(),
                    correlation: &request_correlation,
                },
            )
            .await
            .map_err(|_| IngestionServiceError::Unavailable)?,
        );
        let mut client = self.client().await?;
        // The run binding must name the package the database still holds
        // active, so creation takes the same guarded transaction ordinary
        // mutations take: a stale process cannot open runs under a retired
        // revision while activation is racing it.
        let mut transaction = begin_record_transaction(
            &mut client,
            self.lock_key,
            self.lock_timeout,
            &self.expected,
            &claims,
        )
        .await
        .map_err(|_| IngestionServiceError::Unavailable)?;
        self.verify_ingestion_acting_for_in_tx(&mut transaction, &run.entity_id, &claims)
            .await?;
        let tx: &tokio_postgres::Transaction<'_> = transaction.transaction();
        let mut run = run;
        let mut authority_records = Vec::new();
        if through_import {
            // An `import` run needs an open authority for its entity and
            // profile that admits its whole volume and pins its input. The
            // check collects any expiry or supersession it observes, so the
            // refusal commits those transitions and appends their records
            // before it answers.
            run.import_authority_id = crate::import_authority::admit_run(
                tx,
                &mut authority_records,
                &self.expected.activation_id,
                &run.entity_id,
                &run.profile_id,
                run.item_count,
                &run.input_digest,
            )
            .await
            .map_err(|_| IngestionServiceError::Unavailable)?;
            if run.import_authority_id.is_none() {
                // The run is refused whether or not the observed transitions
                // commit: no run exists either way. Their records are
                // appended only once they did commit; a transition whose
                // commit failed is observed and recorded again by the next
                // transaction that reads the authority.
                if transaction.commit().await.is_ok() {
                    crate::import_authority::append_transitions(&self.audit, authority_records)
                        .await
                        .map_err(|_| IngestionServiceError::Unavailable)?;
                }
                return Err(IngestionServiceError::PreconditionFailed);
            }
        }
        let record = ingestion_store::insert_run(tx, &run)
            .await
            .map_err(|_| IngestionServiceError::Unavailable)?;
        let audit_record = ingestion_store::run_audit_record(
            "created",
            &record,
            &self.expected.package_digest,
            &record.created_principal_reference,
            party.as_ref(),
            Some(&request_correlation),
        );
        attempt.reach_commit();
        transaction
            .commit()
            .await
            .map_err(|_| IngestionServiceError::Unavailable)?;
        // The run exists once the transaction commits; its answer leaves only
        // after the audit entry is accepted.
        self.fail_before_run_response()?;
        crate::import_authority::append_transitions(&self.audit, authority_records)
            .await
            .map_err(|_| IngestionServiceError::Unavailable)?;
        ingestion_store::append_run_audit(&self.audit, audit_record)
            .await
            .map_err(|_| IngestionServiceError::Unavailable)?;
        // The guarded transaction just proved the durable binding equals
        // this process's identity, so the created run renders under it.
        Ok(Self::run_response(
            &record,
            (
                &self.expected.package_digest,
                &self.expected.schema_fingerprint,
            ),
        ))
    }

    /// List the bounded page of runs one caller created for one entity.
    pub async fn list_ingestion_runs(
        &self,
        context: &AuthorizedRequestContext,
        query: IngestionRunListQuery,
    ) -> Result<Value, IngestionServiceError> {
        let claims = strict_claim_context(&self.registry, context, &query.entity_id)
            .map_err(|_| IngestionServiceError::RequestInvalid)?;
        let Some(principal) = claims.principal() else {
            return Err(IngestionServiceError::RequestInvalid);
        };
        let context_reference = self.ingestion_context_reference(&claims)?;
        let limit = if query.limit == 0 {
            ingestion_store::DEFAULT_RUN_PAGE_SIZE
        } else {
            query.limit
        };
        if !(0..=ingestion_store::MAX_RUN_PAGE_SIZE).contains(&limit) {
            return Err(IngestionServiceError::RequestInvalid);
        }
        let status = match query.status.as_deref() {
            None | Some("") => None,
            Some(value) => Some(
                IngestionRunStatus::parse(value).ok_or(IngestionServiceError::RequestInvalid)?,
            ),
        };
        self.verify_ingestion_acting_for_held(&query.entity_id, &claims)
            .await?;
        let client = self.client().await?;
        let after = match query.after_run_id {
            None => None,
            Some(run_id) => {
                let cursor = ingestion_store::load_run(&**client, run_id)
                    .await
                    .map_err(|_| IngestionServiceError::Unavailable)?
                    .filter(|run| {
                        self.created_by(run, &claims, principal)
                            && run.bound_context_reference == context_reference
                            && run.entity_id == query.entity_id
                    })
                    .ok_or(IngestionServiceError::RequestInvalid)?;
                Some((cursor.created_at, cursor.run_id))
            }
        };
        let page = ingestion_store::list_runs(
            &**client,
            &ingestion_store::IngestionRunListFilter {
                created_issuer: self.coordinator.caller_issuer(claims.caller_issuer()),
                created_subject: principal,
                bound_context_reference: &context_reference,
                entity_id: Some(&query.entity_id),
                profile_id: None,
                status,
                input_digest: query.input_digest.as_deref(),
                after,
                limit,
            },
        )
        .await
        .map_err(|_| IngestionServiceError::Unavailable)?;
        // The page carries the binding its effective-status filter ran
        // against, so the rendered runs answer to that same snapshot; a
        // separately fetched binding could already disagree with the rows it
        // would have rendered. That snapshot is also the durable identity
        // check: a page read under a binding this process does not serve
        // answers an outage instead of run metadata a successor's activation
        // already retired. An empty page carries no binding and discloses
        // nothing, so it serves.
        if let Some((revision, fingerprint)) = &page.active_binding {
            if revision != &self.expected.package_digest
                || fingerprint != &self.expected.schema_fingerprint
            {
                return Err(IngestionServiceError::Unavailable);
            }
        }
        let runs = match &page.active_binding {
            Some((revision, fingerprint)) => page
                .runs
                .iter()
                .map(|run| Self::run_response(run, (revision, fingerprint)))
                .collect::<Vec<_>>(),
            None => Vec::new(),
        };
        let next_after = if page.has_more {
            page.runs
                .last()
                .map(|run| json!(run.run_id.to_string()))
                .unwrap_or(Value::Null)
        } else {
            Value::Null
        };
        Ok(json!({
            "runs": runs,
            "hasMore": page.has_more,
            "nextCursor": next_after,
        }))
    }

    /// Read one run and its next expected chunk index.
    pub async fn read_ingestion_run(
        &self,
        context: &AuthorizedRequestContext,
        entity_id: &str,
        run_id: Uuid,
    ) -> Result<Value, IngestionServiceError> {
        // The read owes the run the same admission chunk submission and
        // receipt recovery owe it: a drifted profile or claim context cannot
        // read a run's binding, digest, counts, and progress it could not
        // continue. The load and the rendering take the same guarded
        // transaction run cancellation takes, so an instance whose package a
        // successor retired refuses the read with an outage instead of
        // answering run metadata under an identity the successor already
        // retired.
        let claims = strict_claim_context(&self.registry, context, entity_id)
            .map_err(|_| IngestionServiceError::RequestInvalid)?;
        let mut client = self.client().await?;
        let mut transaction = begin_record_transaction(
            &mut client,
            self.lock_key,
            self.lock_timeout,
            &self.expected,
            &claims,
        )
        .await
        .map_err(|_| IngestionServiceError::Unavailable)?;
        self.verify_ingestion_acting_for_in_tx(&mut transaction, entity_id, &claims)
            .await?;
        let tx: &tokio_postgres::Transaction<'_> = transaction.transaction();
        let run = self.visible_run(tx, context, entity_id, run_id).await?;
        if run.profile_id != claims.access_profile() {
            return Err(IngestionServiceError::ProfileMismatch);
        }
        if run.bound_context_reference != self.ingestion_context_reference(&claims)? {
            return Err(IngestionServiceError::ProfileMismatch);
        }
        // The guarded transaction just proved the durable binding equals
        // this process's identity, so the run renders under it.
        let response = Self::run_response(
            &run,
            (
                &self.expected.package_digest,
                &self.expected.schema_fingerprint,
            ),
        );
        transaction
            .commit()
            .await
            .map_err(|_| IngestionServiceError::Unavailable)?;
        Ok(response)
    }

    /// Cancel an open or blocked run, preserving the committed prefix, the
    /// counts, and the audit trail.
    async fn cancel_ingestion_run_in(
        &self,
        context: &AuthorizedRequestContext,
        correlation: &RequestCorrelation,
        entity_id: &str,
        run_id: Uuid,
        attempt: &mut IngestionAudit,
    ) -> Result<Value, IngestionServiceError> {
        if !crate::audit::profile_is_keyed(self.audit.profile()) {
            return Err(IngestionServiceError::Unavailable);
        }
        let claims = strict_claim_context(&self.registry, context, entity_id)
            .map_err(|_| IngestionServiceError::RequestInvalid)?;
        let Some(principal) = claims.principal() else {
            return Err(IngestionServiceError::RequestInvalid);
        };
        let party = self.ingestion_party(&claims)?;
        let request_correlation = correlation.request_id().to_string();
        // The request entry is accepted before the run is read or closed: an
        // audit outage leaves the run open and resumable.
        attempt.run = Some(
            ingestion_store::begin_run_request(
                &self.audit,
                ingestion_store::RunRequest {
                    transition: "cancel",
                    run_id: Some(run_id),
                    chunk_index: None,
                    package_revision: &self.expected.package_digest,
                    entity_id,
                    profile_id: claims.access_profile(),
                    principal_reference: &self
                        .ingestion_principal_reference(principal, claims.caller_issuer())?,
                    party: party.as_ref(),
                    audit_context: claims.audit_context(),
                    correlation: &request_correlation,
                },
            )
            .await
            .map_err(|_| IngestionServiceError::Unavailable)?,
        );
        self.verify_ingestion_acting_for_held(entity_id, &claims)
            .await?;
        let mut client = self.client().await?;
        let run = self
            .visible_run(&**client, context, entity_id, run_id)
            .await?;
        // Cancellation owes the run the same admission chunk submission and
        // receipt recovery owe it: a drifted profile or claim context cannot
        // terminate a run it could not continue.
        if run.profile_id != claims.access_profile() {
            return Err(IngestionServiceError::ProfileMismatch);
        }
        if run.bound_context_reference != self.ingestion_context_reference(&claims)? {
            return Err(IngestionServiceError::ProfileMismatch);
        }
        // Cancellation permanently closes an otherwise resumable run, so the
        // write takes the same guarded transaction run creation takes: the
        // registry lock plus the durable identity check inside it leave a
        // stale instance no window to cancel under an identity its successor
        // already retired.
        let mut transaction = begin_record_transaction(
            &mut client,
            self.lock_key,
            self.lock_timeout,
            &self.expected,
            &claims,
        )
        .await
        .map_err(|_| IngestionServiceError::Unavailable)?;
        self.verify_ingestion_acting_for_in_tx(&mut transaction, entity_id, &claims)
            .await?;
        let tx: &tokio_postgres::Transaction<'_> = transaction.transaction();
        let cancelled =
            ingestion_store::cancel_run(tx, run.run_id, IngestionAttemptOutcome::Refused)
                .await
                .map_err(|_| IngestionServiceError::Unavailable)?
                .ok_or(IngestionServiceError::RunNotOpen)?;
        let audit_record = ingestion_store::run_audit_record(
            "cancelled",
            &cancelled,
            &self.expected.package_digest,
            &cancelled.created_principal_reference,
            party.as_ref(),
            Some(&request_correlation),
        );
        attempt.reach_commit();
        transaction
            .commit()
            .await
            .map_err(|_| IngestionServiceError::Unavailable)?;
        self.fail_before_run_response()?;
        ingestion_store::append_run_audit(&self.audit, audit_record)
            .await
            .map_err(|_| IngestionServiceError::Unavailable)?;
        // A cancelled run is terminal, so it renders identically under any
        // active binding; the durable pair the open paths fetch is not
        // needed here.
        Ok(Self::run_response(
            &cancelled,
            (
                &self.expected.package_digest,
                &self.expected.schema_fingerprint,
            ),
        ))
    }

    /// Submit the next exact chunk of one run. The server derives the
    /// idempotency key from the run binding, so an interrupted submission
    /// replays the original receipt without a duplicate mutation.
    async fn submit_ingestion_chunk_in(
        &self,
        context: &AuthorizedRequestContext,
        correlation: &RequestCorrelation,
        input: IngestionChunkSubmitInput,
        attempt: &mut IngestionAudit,
    ) -> Result<Value, IngestionServiceError> {
        let claims = strict_claim_context(&self.registry, context, &input.entity_id)
            .map_err(|_| IngestionServiceError::RequestInvalid)?;
        let Some(principal) = claims.principal() else {
            return Err(IngestionServiceError::RequestInvalid);
        };
        if input.chunk_index < 0
            || !valid_digest(&input.digest)
            || !valid_digest(&input.prefix_digest)
        {
            return Err(IngestionServiceError::RequestInvalid);
        }
        let principal_reference =
            self.ingestion_principal_reference(principal, claims.caller_issuer())?;
        let party = self.ingestion_party(&claims)?;
        self.verify_ingestion_acting_for_held(&input.entity_id, &claims)
            .await?;
        let client = self.client().await?;
        let run = ingestion_store::load_run(&**client, input.run_id)
            .await
            .map_err(|_| IngestionServiceError::Unavailable)?
            .filter(|run| {
                run.entity_id == input.entity_id && self.created_by(run, &claims, principal)
            })
            .ok_or(IngestionServiceError::NotFound)?;
        if run.profile_id != claims.access_profile() {
            return Err(IngestionServiceError::ProfileMismatch);
        }
        if run.bound_context_reference != self.ingestion_context_reference(&claims)? {
            return Err(IngestionServiceError::ProfileMismatch);
        }
        // Every binding decision below answers to the package identity the
        // database holds active, not the one this process started under: a
        // stale instance must report and block runs a successor retired.
        let active = ingestion_store::active_binding(&**client)
            .await
            .map_err(|_| IngestionServiceError::Unavailable)?;
        // The submitted items are parsed and canonicalized once, before any
        // branch decides replay or fresh execution, so the announced digest
        // binds the body the caller actually sent in both.
        let items = input
            .items
            .iter()
            .enumerate()
            .map(|(index, item)| {
                Self::parse_ingestion_item(item).ok_or_else(|| {
                    IngestionServiceError::RequestInvalidAt(RequestLocation::batch_item(
                        index, None,
                    ))
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        if items.is_empty() {
            return Err(IngestionServiceError::RequestInvalid);
        }
        let (canonical_body, canonical_digest) = crate::data::canonical_chunk_body(&input.items)
            .map_err(|_| IngestionServiceError::RequestInvalid)?;
        let announced_body =
            canonical_digest == input.digest && canonical_body.len() <= run.maximum_bytes as usize;
        if input.chunk_index < run.next_chunk_index {
            // The checkpoint already covers this chunk, so the caller is
            // recovering a lost response: return the stored receipt, never a
            // second mutation. This holds for every terminal status and for
            // a changed active package, because the committed prefix and its
            // receipts survive completion, cancellation, and blocking.
            // A body that does not hash to the digest it announces cannot
            // borrow the retained receipt, whatever digest strings it carries.
            if !announced_body {
                self.record_ingestion_attempt(
                    &**client,
                    run.run_id,
                    IngestionAttemptOutcome::ChunkMismatch,
                    input.chunk_index,
                )
                .await;
                return Err(IngestionServiceError::ChunkMismatch);
            }
            // The replay releases the retained batch answer a second time, so
            // the release takes the same guarded transaction ordinary
            // mutations take: the registry lock plus the durable identity
            // check inside it leave an instance whose package a successor
            // retired no window to serve the receipt under permissions the
            // successor already revoked, while a current instance serves the
            // receipt the committed prefix retains. The stored receipt is
            // read inside that same transaction, after the lock is held: a
            // record-history erasure takes the lock exclusively while it
            // scrubs the receipt, so a release that parks through an erasure
            // re-reads the row after the erasure committed and answers
            // receipt_erased instead of serving the erased values. The
            // replayed attempt marker commits atomically with that check, so
            // a refused release moves no marker and writes no record. The
            // disclosure entry is appended after that commit and before the
            // receipt leaves: an audit outage gates the release instead of
            // passing silently.
            let request_correlation = correlation.request_id().to_string();
            // The request entry is accepted before the release transaction
            // opens: an audit outage moves no attempt marker and releases
            // nothing.
            attempt.run = Some(
                ingestion_store::begin_run_request(
                    &self.audit,
                    ingestion_store::RunRequest {
                        transition: "submitChunk",
                        run_id: Some(run.run_id),
                        chunk_index: Some(input.chunk_index),
                        package_revision: &self.expected.package_digest,
                        entity_id: &run.entity_id,
                        profile_id: &run.profile_id,
                        principal_reference: &principal_reference,
                        party: party.as_ref(),
                        audit_context: claims.audit_context(),
                        correlation: &request_correlation,
                    },
                )
                .await
                .map_err(|_| IngestionServiceError::Unavailable)?,
            );
            let mut disclosure_writer = self.client().await?;
            let mut disclosure_transaction = begin_record_transaction(
                &mut disclosure_writer,
                self.lock_key,
                self.lock_timeout,
                &self.expected,
                &claims,
            )
            .await
            .map_err(|_| IngestionServiceError::Unavailable)?;
            self.verify_ingestion_acting_for_in_tx(
                &mut disclosure_transaction,
                &run.entity_id,
                &claims,
            )
            .await?;
            let tx: &tokio_postgres::Transaction<'_> = disclosure_transaction.transaction();
            let stored = ingestion_store::load_chunk(tx, run.run_id, input.chunk_index)
                .await
                .map_err(|_| IngestionServiceError::Unavailable)?
                .ok_or(IngestionServiceError::Unavailable)?;
            let replayed =
                stored.chunk_digest == input.digest && stored.prefix_digest == input.prefix_digest;
            if !replayed {
                ingestion_store::record_attempt(
                    tx,
                    run.run_id,
                    IngestionAttemptOutcome::ChunkMismatch,
                    input.chunk_index,
                )
                .await
                .map_err(|_| IngestionServiceError::Unavailable)?;
                disclosure_transaction
                    .commit()
                    .await
                    .map_err(|_| IngestionServiceError::Unavailable)?;
                return Err(IngestionServiceError::ChunkMismatch);
            }
            if stored.erased && stored.receipt.is_some() {
                // Erasure and the receipt bytes must agree; a row holding
                // both is corruption, and erased material never replays.
                return Err(IngestionServiceError::Unavailable);
            }
            if !stored.committed_shape_is_valid() {
                return Err(IngestionServiceError::Unavailable);
            }
            let Some(receipt) = stored.receipt else {
                return Err(IngestionServiceError::ReceiptErased);
            };
            // A committed receipt always carries the member identities it
            // was produced under; a live row without that map is stored
            // corruption, answered as an outage rather than released.
            let Some(field_bindings) = stored.field_bindings else {
                return Err(IngestionServiceError::Unavailable);
            };
            let mut batch: Value = registry_platform_canonical_json::parse_json_strict(&receipt)
                .map_err(|_| IngestionServiceError::Unavailable)?;
            // The stored answer answers to the projection the current
            // registry grants the run's profile before the disclosure record
            // commits: each member is retained only when the field identity
            // it was committed under is still a readable field of the
            // current package under the same api name.
            self.project_receipt_readability(
                &input.entity_id,
                &run.profile_id,
                &field_bindings,
                &mut batch,
            )?;
            // The stored answer opens its sealed members before the
            // disclosure record commits, so a process without key state
            // refuses here instead of writing a disclosure record for an
            // answer it cannot serve. The guarded transaction above proved
            // the database holds this process's identity active, so the
            // receipt can carry ciphertext a successor retired only when the
            // run's own binding no longer matches it.
            self.open_receipt_members(
                &input.entity_id,
                !run.active_binding_matches(
                    &self.expected.package_digest,
                    &self.expected.schema_fingerprint,
                ),
                &mut batch,
            )?;
            ingestion_store::record_attempt(
                tx,
                run.run_id,
                IngestionAttemptOutcome::Replayed,
                input.chunk_index,
            )
            .await
            .map_err(|_| IngestionServiceError::Unavailable)?;
            let disclosure_record = ingestion_store::receipt_disclosure_record(
                &run,
                input.chunk_index,
                &principal_reference,
                party.as_ref(),
                Some(&request_correlation),
            );
            // The attempt row above moved the run's last-attempt marker, so
            // the answer describes the run as it now stands, not as this
            // request found it. It is read inside the release transaction,
            // which sees that row, and the answer is built before the
            // disclosure entry: once that entry is accepted, nothing fallible
            // stands between it and the caller. The guarded transaction
            // proved the durable binding equals this process's identity, so
            // the replayed run renders under it.
            let current = ingestion_store::load_run(tx, run.run_id)
                .await
                .map_err(|_| IngestionServiceError::Unavailable)?
                .ok_or(IngestionServiceError::Unavailable)?;
            let answer = json!({
                "run": Self::run_response(
                    &current,
                    (&self.expected.package_digest, &self.expected.schema_fingerprint),
                ),
                "receipt": receipt_json(input.chunk_index, &input.digest, true, false, batch),
            });
            attempt.reach_commit();
            disclosure_transaction
                .commit()
                .await
                .map_err(|_| IngestionServiceError::Unavailable)?;
            ingestion_store::append_run_audit(&self.audit, disclosure_record)
                .await
                .map_err(|_| IngestionServiceError::Unavailable)?;
            return Ok(answer);
        }
        // A terminal run stays terminal when the active package later
        // changes: the blocking transition belongs to open runs alone, so a
        // stale next-chunk submission answers run_not_open and never writes
        // a blocked audit record for a run whose stored status never moved.
        match run.status {
            IngestionRunStatus::Blocked => return Err(IngestionServiceError::RunBlocked),
            IngestionRunStatus::Complete | IngestionRunStatus::Cancelled => {
                return Err(IngestionServiceError::RunNotOpen);
            }
            IngestionRunStatus::Open => {}
        }
        if !run.active_binding_matches(&active.0, &active.1) {
            let request_correlation = correlation.request_id().to_string();
            // The request entry is accepted before the blocking transition
            // opens: an audit outage leaves the run open.
            attempt.run = Some(
                ingestion_store::begin_run_request(
                    &self.audit,
                    ingestion_store::RunRequest {
                        transition: "submitChunk",
                        run_id: Some(run.run_id),
                        chunk_index: Some(input.chunk_index),
                        package_revision: &active.0,
                        entity_id: &run.entity_id,
                        profile_id: &run.profile_id,
                        principal_reference: &principal_reference,
                        party: party.as_ref(),
                        audit_context: claims.audit_context(),
                        correlation: &request_correlation,
                    },
                )
                .await
                .map_err(|_| IngestionServiceError::Unavailable)?,
            );
            let mut writer = self.client().await?;
            let transaction = writer
                .transaction()
                .await
                .map_err(|_| IngestionServiceError::Unavailable)?;
            let tx: &tokio_postgres::Transaction<'_> = &transaction;
            // The blocking transition verifies it changed the row: a
            // cancellation or completion that commits between the plain run
            // read above and this update closes the run first, and the
            // guarded update then changes nothing. Answer the stored status
            // instead of writing a blocked audit record and an attempt
            // marker that would misdescribe a run this request never
            // transitioned.
            let changed = ingestion_store::mark_blocked(
                tx,
                run.run_id,
                ingestion_store::IngestionBlockedReason::ActivePackageChanged,
            )
            .await
            .map_err(|_| IngestionServiceError::Unavailable)?;
            if changed == 0 {
                let stored = ingestion_store::load_run(tx, run.run_id)
                    .await
                    .map_err(|_| IngestionServiceError::Unavailable)?
                    .ok_or(IngestionServiceError::Unavailable)?;
                return match stored.status {
                    IngestionRunStatus::Blocked => Err(IngestionServiceError::RunBlocked),
                    IngestionRunStatus::Complete | IngestionRunStatus::Cancelled => {
                        Err(IngestionServiceError::RunNotOpen)
                    }
                    // The guarded update can only miss an open row through a
                    // state the plain read above cannot explain, so the
                    // refusal stays conservative.
                    IngestionRunStatus::Open => Err(IngestionServiceError::Unavailable),
                };
            }
            ingestion_store::record_attempt(
                tx,
                run.run_id,
                IngestionAttemptOutcome::BindingChanged,
                input.chunk_index,
            )
            .await
            .map_err(|_| IngestionServiceError::Unavailable)?;
            let mut audited_run = run.clone();
            audited_run.status = IngestionRunStatus::Blocked;
            audited_run.blocked_reason =
                Some(ingestion_store::IngestionBlockedReason::ActivePackageChanged);
            let blocked_record = ingestion_store::run_audit_record(
                "blocked",
                &audited_run,
                &active.0,
                &run.created_principal_reference,
                party.as_ref(),
                Some(&request_correlation),
            );
            attempt.reach_commit();
            transaction
                .commit()
                .await
                .map_err(|_| IngestionServiceError::Unavailable)?;
            ingestion_store::append_run_audit(&self.audit, blocked_record)
                .await
                .map_err(|_| IngestionServiceError::Unavailable)?;
            return Err(IngestionServiceError::RunBlocked);
        }

        if input.chunk_index > run.next_chunk_index || input.chunk_index >= run.chunk_count {
            self.record_ingestion_attempt(
                &**client,
                run.run_id,
                IngestionAttemptOutcome::ChunkMismatch,
                input.chunk_index,
            )
            .await;
            return Err(IngestionServiceError::ChunkMismatch);
        }
        // The fresh chunk owes the run's own stored bounds, not just the
        // current package's: the API layer parses under the stable protocol
        // ceilings so committed chunks replay, so the run's per-chunk item
        // ceiling is enforced here.
        if !announced_body || items.len() > run.maximum_items as usize {
            self.record_ingestion_attempt(
                &**client,
                run.run_id,
                IngestionAttemptOutcome::ChunkMismatch,
                input.chunk_index,
            )
            .await;
            return Err(IngestionServiceError::ChunkMismatch);
        }
        let idempotency_key = crate::data::ingestion_chunk_idempotency_key(
            &run.run_id.to_string(),
            &run.input_digest,
            u64::try_from(input.chunk_index).map_err(|_| IngestionServiceError::RequestInvalid)?,
            &input.digest,
        )
        .map_err(|_| IngestionServiceError::RequestInvalid)?;
        let route = crate::data::ingestion_route(&self.registry, &run.entity_id, &run.profile_id)
            .ok_or(IngestionServiceError::Unavailable)?;
        // Both inputs are compiled package state. A plan failure cannot be
        // repaired by changing the caller's chunk body.
        let plan = MutationPlan::from_compiled(&self.registry, &route.id)
            .map_err(|_| IngestionServiceError::Unavailable)?;
        let response_fields = plan_readable_fields(&self.registry, &run.entity_id, &run.profile_id)
            .ok_or(IngestionServiceError::RequestInvalid)?;
        let chunk_binding = IngestionChunkBinding {
            run_id: run.run_id,
            chunk_index: input.chunk_index,
            chunk_digest: input.digest.clone(),
            prefix_digest: input.prefix_digest.clone(),
            item_count: i64::try_from(items.len())
                .map_err(|_| IngestionServiceError::RequestInvalid)?,
            created_principal_reference: run.created_principal_reference.clone(),
        };
        let request = BatchMutationRequest {
            plan: &plan,
            idempotency_key: &idempotency_key,
            claims: &claims,
            change_context: None,
            items,
            response_fields,
            body_bytes: canonical_body.len(),
            correlation: correlation.clone(),
            ingestion: Some(&chunk_binding),
        };
        let mut writer = self.client().await?;
        // From here the batch mutation records the chunk's attempt and its
        // refusal under this request's correlation.
        attempt.batch = true;
        #[cfg(feature = "postgres-test")]
        if let MutationFaultControl::At(fault) = self.fault {
            return self
                .finish_ingestion_submission(
                    context,
                    correlation,
                    &input,
                    self.coordinator
                        .execute_batch_with_fault(&mut writer, request, fault)
                        .await,
                )
                .await;
        }
        self.finish_ingestion_submission(
            context,
            correlation,
            &input,
            self.coordinator.execute_batch(&mut writer, request).await,
        )
        .await
    }

    /// Render the submission answer from the mutation outcome, mapping every
    /// refusal to the closed run vocabulary and recording the attempt.
    /// Open the sealed members a receipt's batch answer carries before it
    /// leaves the service. Receipts store sealed envelopes exactly as the
    /// ordinary batch route's idempotency cache does and open them at this
    /// same serve edge: an entity without encrypted fields serves unchanged
    /// without touching key state, and absent key state or any open failure
    /// refuses the release instead of handing a caller sealed envelopes.
    /// `retirement_possible` marks a receipt stored under a package the
    /// database no longer holds active, the only situation where a member
    /// that still parses as a sealed envelope can be retired ciphertext
    /// rather than plaintext the caller wrote.
    /// Project a released answer's data members through what the current
    /// registry grants the run's profile, decided on the field identity each
    /// member was committed under: the stored bindings map every member to
    /// the logical field id that produced it, and a member is retained only
    /// when that field id is still one the current profile reads and still
    /// names the same member in the current entity. A successor that revokes
    /// a readable field therefore drops the member, and a successor that
    /// retires a field while reusing its api name for a different logical
    /// field cannot have the stored answer serve the old value under the
    /// new field's name.
    fn project_receipt_readability(
        &self,
        entity_id: &str,
        profile_id: &str,
        bindings: &std::collections::BTreeMap<String, String>,
        batch: &mut Value,
    ) -> Result<(), IngestionServiceError> {
        crate::batch_result::normalize_receipt(batch).ok_or(IngestionServiceError::Unavailable)?;
        let Some(entity) = self.registry.entities().get(entity_id) else {
            return Err(IngestionServiceError::Unavailable);
        };
        // A profile the current registry no longer grants reads nothing, so
        // the release cannot answer any projection at all.
        let Some(readable) = plan_readable_fields(&self.registry, entity_id, profile_id) else {
            return Err(IngestionServiceError::Unavailable);
        };
        // A receipt stored before a disclosure condition bound the profile
        // still serves without the members the condition names.
        let readable = crate::disclosure::plan(entity, profile_id).response_fields(&readable);
        let api_names: std::collections::BTreeMap<&str, &str> = entity
            .stored_fields
            .iter()
            .map(|field| (field.logical.id.as_str(), field.logical.api_name.as_str()))
            .collect();
        let results = batch
            .get_mut("results")
            .and_then(Value::as_array_mut)
            .ok_or(IngestionServiceError::Unavailable)?;
        for result in results {
            let data = result
                .pointer_mut("/record/domainData")
                .and_then(Value::as_object_mut)
                .ok_or(IngestionServiceError::Unavailable)?;
            data.retain(|member, _| {
                bindings.get(member).is_some_and(|field_id| {
                    readable.contains(field_id)
                        && api_names.get(field_id.as_str()) == Some(&member.as_str())
                })
            });
        }
        Ok(())
    }

    fn open_receipt_members(
        &self,
        entity_id: &str,
        retirement_possible: bool,
        batch: &mut Value,
    ) -> Result<(), IngestionServiceError> {
        let results = batch
            .get_mut("results")
            .and_then(Value::as_array_mut)
            .ok_or(IngestionServiceError::Unavailable)?;
        let Some(entity) = self.registry.entities().get(entity_id) else {
            return Err(IngestionServiceError::Unavailable);
        };
        crate::field_encryption::open_batch_result_members(
            entity,
            results,
            self.field_encryption.as_deref(),
            retirement_possible,
        )
        .map_err(|_| IngestionServiceError::Unavailable)?;
        if results.iter().any(|item| {
            !item
                .pointer("/record/domainData")
                .and_then(Value::as_object)
                .is_some_and(crate::record_profile::valid_domain_data)
        }) {
            return Err(IngestionServiceError::Unavailable);
        }
        Ok(())
    }

    async fn finish_ingestion_submission(
        &self,
        context: &AuthorizedRequestContext,
        correlation: &RequestCorrelation,
        input: &IngestionChunkSubmitInput,
        outcome: Result<MutationOutcome, MutationError>,
    ) -> Result<Value, IngestionServiceError> {
        let outcome = match outcome {
            Ok(outcome) => outcome,
            Err(error) => {
                let client = self.client().await?;
                let (outcome_hint, refusal) = match error {
                    MutationError::IngestionRefusal(refusal) => match refusal {
                        crate::mutation::IngestionRefusal::RunNotOpen => (
                            IngestionAttemptOutcome::RunNotOpen,
                            Some(IngestionServiceError::RunNotOpen),
                        ),
                        crate::mutation::IngestionRefusal::ChunkMismatch => (
                            IngestionAttemptOutcome::ChunkMismatch,
                            Some(IngestionServiceError::ChunkMismatch),
                        ),
                        crate::mutation::IngestionRefusal::BindingChanged => (
                            IngestionAttemptOutcome::BindingChanged,
                            Some(IngestionServiceError::RunBlocked),
                        ),
                        crate::mutation::IngestionRefusal::AuthorityClosed => (
                            IngestionAttemptOutcome::ImportAuthorityClosed,
                            Some(IngestionServiceError::RunBlocked),
                        ),
                        crate::mutation::IngestionRefusal::ReceiptErased => (
                            IngestionAttemptOutcome::Replayed,
                            Some(IngestionServiceError::ReceiptErased),
                        ),
                    },
                    MutationError::InvalidTimerWindow {
                        at_field,
                        not_after_field,
                    } => (
                        IngestionAttemptOutcome::InvalidItem,
                        Some(IngestionServiceError::InvalidTimerWindow {
                            at_field,
                            not_after_field,
                        }),
                    ),
                    MutationError::InvalidRequest => (
                        IngestionAttemptOutcome::InvalidItem,
                        Some(IngestionServiceError::RequestInvalid),
                    ),
                    MutationError::InvalidRequestAt(location) => (
                        IngestionAttemptOutcome::InvalidItem,
                        Some(IngestionServiceError::RequestInvalidAt(location)),
                    ),
                    MutationError::ProposalRequired { operation } => (
                        IngestionAttemptOutcome::Refused,
                        Some(IngestionServiceError::ProposalRequired { operation }),
                    ),
                    MutationError::MembershipPreconditionFailed
                    | MutationError::MembershipWriteOutsideBoundary => {
                        crate::correlation::record_refusal_check(
                            registry_platform_authcommon::FailedCheck::Membership, correlation,
                        );
                        (IngestionAttemptOutcome::Refused, Some(IngestionServiceError::PreconditionFailed))
                    }
                    MutationError::ActingForNotHeld => {
                        crate::correlation::record_refusal_check(
                            registry_platform_authcommon::FailedCheck::Membership, correlation,
                        );
                        (IngestionAttemptOutcome::Refused, Some(IngestionServiceError::ActingForNotHeld))
                    }
                    MutationError::PreconditionFailed
                    | MutationError::ProposalTargetChanged
                    | MutationError::FieldGuardFailed { .. }
                    | MutationError::ProposalGuardFailed(_)
                    | MutationError::ProposalReviewResultMismatch
                    | MutationError::Conflict
                    | MutationError::MembershipValidityOverlap
                    | MutationError::HierarchyCycle
                    | MutationError::HierarchyTooDeep
                    | MutationError::HierarchyMoveTooLarge
                    | MutationError::ProposalUniqueConflict
                    | MutationError::ProposalIdentifierExhausted
                    | MutationError::ProposalRejected
                    | MutationError::ProposalSubjectNotCaller
                    | MutationError::ActingForTargetOutsideParty
                    | MutationError::ActingForTransferRefused
                    | MutationError::ProposalSubjectChanged
                    | MutationError::ProposalStartAuthorityRefused
                    | MutationError::ProposalMessageLimitReached
                    | MutationError::AuthorizationRefused(_)
                    // Ingestion consumes the batch mutation outcome through
                    // its run protocol. Its item refusal remains the generic
                    // 412 instead of the direct write route's 403.
                    | MutationError::WriteOutsideBoundary
                    | MutationError::FieldPatternViolation { .. }
                    | MutationError::RowLocalConstraintViolation(_)
                    | MutationError::FieldRuleFailed(_) => (
                        IngestionAttemptOutcome::Refused,
                        Some(IngestionServiceError::PreconditionFailed),
                    ),
                    MutationError::IdempotencyConflict
                    | MutationError::IdempotencyExpired
                    | MutationError::Unavailable
                    | MutationError::RetryableConflict
                    | MutationError::MembershipKeyDrift
                    | MutationError::CommitUnresolved
                    | MutationError::MigrationLockHeld
                    | MutationError::PostureMismatch { .. }
                    | MutationError::PackagePinMismatch(_)
                    | MutationError::FieldEncryptionUnavailable
                    | MutationError::ActionHandlerFailure(_)
                    | MutationError::ActionEvidenceFailure { .. }
                    | MutationError::ActionRefusal(_)
                    | MutationError::TimerGenerationUnsupported
                    | MutationError::ActingForNotApplicable
                    | MutationError::ProposalEvaluationContractRetired
                    // An ingestion batch never writes a file, so these
                    // refusals cannot reach a run.
                    | MutationError::AttachmentSlotWriteOnce
                    | MutationError::AttachmentTooLarge
                    | MutationError::AttachmentLimitReached
                    | MutationError::FormUndeclared
                    | MutationError::FormLimitReached
                    | MutationError::AttachmentRequired { .. }
                    | MutationError::AttachmentVerificationPending { .. }
                    | MutationError::AttachmentVerificationRejected { .. }
                    | MutationError::AttachmentContentType
                    | MutationError::AttachmentDigestMismatch => {
                        (IngestionAttemptOutcome::Unavailable, None)
                    }
                };
                self.record_ingestion_attempt(
                    &**client,
                    input.run_id,
                    outcome_hint,
                    input.chunk_index,
                )
                .await;
                return Err(refusal.unwrap_or(IngestionServiceError::Unavailable));
            }
        };
        let mut batch: Value = serde_json::from_slice(outcome.response().body())
            .map_err(|_| IngestionServiceError::Unavailable)?;
        let entity = self
            .registry
            .entities()
            .get(&input.entity_id)
            .ok_or(IngestionServiceError::Unavailable)?;
        // The member identities are bound where the receipt is finalized,
        // from the same answer the chunk commit stores, so every later
        // release of the stored answer can re-check each member against the
        // package that then reads it.
        let field_bindings = ingestion_store::parse_field_bindings(
            &ingestion_store::receipt_field_bindings(entity, outcome.response().body())
                .ok_or(IngestionServiceError::Unavailable)?,
        )
        .ok_or(IngestionServiceError::Unavailable)?;
        let client = self.client().await?;
        let run = self
            .visible_run(&**client, context, &input.entity_id, input.run_id)
            .await?;
        let active = ingestion_store::active_binding(&**client)
            .await
            .map_err(|_| IngestionServiceError::Unavailable)?;
        // The fresh answer and the coordinator's replayed receipt both reach
        // this arm with sealed members still inside; they answer to the
        // projection the current registry grants the run's profile and open
        // here, at the same serve edge the ordinary batch route opens its
        // answers. The admission gate above already refused a run the active
        // package no longer matches, so the receipt cannot carry retired
        // ciphertext.
        self.project_receipt_readability(
            &input.entity_id,
            &run.profile_id,
            &field_bindings,
            &mut batch,
        )?;
        self.open_receipt_members(
            &input.entity_id,
            !run.active_binding_matches(&active.0, &active.1),
            &mut batch,
        )?;
        Ok(json!({
            "run": Self::run_response(&run, (&active.0, &active.1)),
            "receipt": receipt_json(
                input.chunk_index,
                &input.digest,
                outcome.replayed(),
                false,
                batch,
            ),
        }))
    }

    /// Recover the stored receipt of one committed chunk after a lost
    /// response. The receipt is erased with the record history it describes.
    async fn ingestion_chunk_receipt_in(
        &self,
        context: &AuthorizedRequestContext,
        correlation: &RequestCorrelation,
        entity_id: &str,
        run_id: Uuid,
        chunk_index: i64,
        attempt: &mut IngestionAudit,
    ) -> Result<Value, IngestionServiceError> {
        if chunk_index < 0 {
            return Err(IngestionServiceError::RequestInvalid);
        }
        if !crate::audit::profile_is_keyed(self.audit.profile()) {
            return Err(IngestionServiceError::Unavailable);
        }
        let claims = strict_claim_context(&self.registry, context, entity_id)
            .map_err(|_| IngestionServiceError::RequestInvalid)?;
        let Some(principal) = claims.principal() else {
            return Err(IngestionServiceError::RequestInvalid);
        };
        let principal_reference =
            self.ingestion_principal_reference(principal, claims.caller_issuer())?;
        let party = self.ingestion_party(&claims)?;
        let request_correlation = correlation.request_id().to_string();
        // The request entry is accepted before the run or the stored chunk is
        // read: an audit outage refuses the recovery instead of releasing a
        // receipt nobody recorded asking for.
        attempt.run = Some(
            ingestion_store::begin_run_request(
                &self.audit,
                ingestion_store::RunRequest {
                    transition: "chunkReceipt",
                    run_id: Some(run_id),
                    chunk_index: Some(chunk_index),
                    package_revision: &self.expected.package_digest,
                    entity_id,
                    profile_id: claims.access_profile(),
                    principal_reference: &principal_reference,
                    party: party.as_ref(),
                    audit_context: claims.audit_context(),
                    correlation: &request_correlation,
                },
            )
            .await
            .map_err(|_| IngestionServiceError::Unavailable)?,
        );
        self.verify_ingestion_acting_for_held(entity_id, &claims)
            .await?;
        let client = self.client().await?;
        let run = self
            .visible_run(&**client, context, entity_id, run_id)
            .await?;
        if run.profile_id != claims.access_profile() {
            return Err(IngestionServiceError::ProfileMismatch);
        }
        if run.bound_context_reference != self.ingestion_context_reference(&claims)? {
            return Err(IngestionServiceError::ProfileMismatch);
        }
        // Recovery releases the same retained batch answer a replay does, so
        // the release takes the same guarded transaction the replay release
        // takes: the registry lock plus the durable identity check inside it
        // leave an instance whose package a successor retired no window to
        // serve the receipt under permissions the successor already revoked,
        // while a current instance owes the audit log the disclosure record,
        // accepted before the answer leaves, so an audit outage gates the
        // release. The stored receipt is read inside that same transaction,
        // after the lock is held: a record-history erasure takes the lock
        // exclusively while it scrubs the receipt, so a release that parks
        // through an erasure re-reads the row after the erasure committed and
        // answers receipt_erased instead of serving the erased values, and
        // writes no disclosure record for them.
        let mut writer = self.client().await?;
        let mut transaction = begin_record_transaction(
            &mut writer,
            self.lock_key,
            self.lock_timeout,
            &self.expected,
            &claims,
        )
        .await
        .map_err(|_| IngestionServiceError::Unavailable)?;
        self.verify_ingestion_acting_for_in_tx(&mut transaction, entity_id, &claims)
            .await?;
        let tx: &tokio_postgres::Transaction<'_> = transaction.transaction();
        let stored = ingestion_store::load_chunk(tx, run.run_id, chunk_index)
            .await
            .map_err(|_| IngestionServiceError::Unavailable)?
            .ok_or(IngestionServiceError::NotFound)?;
        if stored.erased {
            return Err(IngestionServiceError::ReceiptErased);
        }
        if !stored.committed_shape_is_valid() {
            return Err(IngestionServiceError::Unavailable);
        }
        let Some(receipt) = stored.receipt else {
            return Err(IngestionServiceError::ReceiptErased);
        };
        // A committed receipt always carries the member identities it was
        // produced under; a live row without that map is stored corruption,
        // answered as an outage rather than released.
        let Some(field_bindings) = stored.field_bindings else {
            return Err(IngestionServiceError::Unavailable);
        };
        let mut batch: Value = registry_platform_canonical_json::parse_json_strict(&receipt)
            .map_err(|_| IngestionServiceError::Unavailable)?;
        // The stored answer answers to the projection the current registry
        // grants the run's profile before the disclosure record commits: each
        // member is retained only when the field identity it was committed
        // under is still a readable field of the current package under the
        // same api name.
        self.project_receipt_readability(entity_id, &run.profile_id, &field_bindings, &mut batch)?;
        // The stored answer opens its sealed members before the disclosure
        // record commits, so a process without key state refuses here instead
        // of writing a disclosure record for an answer it cannot serve. The
        // guarded transaction above proved the database holds this process's
        // identity active, so the receipt can carry ciphertext a successor
        // retired only when the run's own binding no longer matches it.
        self.open_receipt_members(
            entity_id,
            !run.active_binding_matches(
                &self.expected.package_digest,
                &self.expected.schema_fingerprint,
            ),
            &mut batch,
        )?;
        let disclosure_record = ingestion_store::receipt_disclosure_record(
            &run,
            stored.chunk_index,
            &principal_reference,
            party.as_ref(),
            Some(&request_correlation),
        );
        attempt.reach_commit();
        transaction
            .commit()
            .await
            .map_err(|_| IngestionServiceError::Unavailable)?;
        ingestion_store::append_run_audit(&self.audit, disclosure_record)
            .await
            .map_err(|_| IngestionServiceError::Unavailable)?;
        Ok(receipt_json(
            stored.chunk_index,
            &stored.chunk_digest,
            true,
            false,
            batch,
        ))
    }

    pub async fn tombstone(
        &self,
        input: ConditionalMutationInput<'_>,
    ) -> Result<MutationOutcome, MutationError> {
        self.conditional_mutation(input, MutationBody::Tombstone)
            .await
    }

    async fn conditional_mutation(
        &self,
        input: ConditionalMutationInput<'_>,
        body: MutationBody,
    ) -> Result<MutationOutcome, MutationError> {
        let mut client = self
            .pool
            .get()
            .await
            .map_err(|_| MutationError::Unavailable)?;
        let claims = direct_write_claim_context(&self.registry, input.context, input.entity_id)?;
        let plan = MutationPlan::from_compiled(&self.registry, input.route_id)?;
        self.execute_request(
            &mut client,
            MutationRequest {
                plan: &plan,
                idempotency_key: input.idempotency_key,
                claims: &claims,
                record_id: Some(input.record_id),
                expected_etag: Some(input.if_match),
                body,
                response_fields: input.response_fields,
                representation: input.representation,
                correlation: input.correlation.clone(),
            },
        )
        .await
    }

    async fn execute_request(
        &self,
        client: &mut deadpool_postgres::Client,
        request: MutationRequest<'_>,
    ) -> Result<MutationOutcome, MutationError> {
        #[cfg(feature = "postgres-test")]
        if let MutationFaultControl::At(fault) = self.fault {
            return self
                .coordinator
                .execute_with_fault(client, request, fault)
                .await;
        }
        let _ = self.fault;
        self.coordinator.execute(client, request).await
    }
}

#[derive(Clone, Copy)]
enum MutationFaultControl {
    Disabled,
    #[cfg(feature = "postgres-test")]
    At(MutationFaultPoint),
    #[cfg(feature = "postgres-test")]
    RefusalAudit,
}

/// The keyed reference of the claim context one run is bound to. It
/// covers the same members an ordinary mutation's idempotency binding
/// covers, including the task grant when the claims carry one, with the
/// database rather than the package revision as its scope, so a committed
/// chunk's replay still answers across a package change while a drifted
/// context cannot replay or continue the run.
fn ingestion_context_reference(
    database_id: &str,
    claims: &ClaimContext,
) -> Result<String, IngestionServiceError> {
    let mut context = crate::idempotency::binding_claim_context(claims)
        .map_err(|_| IngestionServiceError::Unavailable)?;
    if let Some(grant) = claims.task_grant() {
        context["taskGrant"] =
            serde_json::to_value(grant).map_err(|_| IngestionServiceError::Unavailable)?;
    }
    let canonical = crate::idempotency::canonical_text(&context)
        .map_err(|_| IngestionServiceError::Unavailable)?;
    Ok(crate::idempotency::sha256_reference(
        "breg-ingestion-context-v2",
        &[database_id, &canonical],
    ))
}

fn strict_claim_context(
    registry: &CompiledRegistry,
    context: &AuthorizedRequestContext,
    entity_id: &str,
) -> Result<ClaimContext, MutationError> {
    let row_boundaries = context
        .row_boundaries()
        .iter()
        .map(api_boundary)
        .collect::<Result<Vec<_>, _>>()?;
    ClaimContext::for_compiled(
        registry,
        entity_id,
        context.principal().map(str::to_owned),
        context.selected_profile(),
        context.purpose().map(str::to_owned),
        row_boundaries,
    )
    .map(|claims| {
        claims
            .with_audit_context(context.audit_context().cloned())
            .with_party_binding(context.party_binding().cloned())
    })
    .and_then(|claims| claims.with_verified_issuer(context.caller_issuer()))
    .and_then(|claims| claims.with_human_identity(context.human_identity().cloned()))
    .and_then(|claims| claims.with_recipients(context.recipients().clone()))
    .and_then(|claims| match context.task_grant() {
        Some(grant) => claims.with_task_grant(grant.clone()),
        None => Ok(claims),
    })
    .map_err(|_| MutationError::InvalidRequest)
    .and_then(|claims| {
        context
            .reference_contexts()
            // A target claim that fails this type's compiled boundary makes
            // that type unavailable. Only a reference to it is refused.
            .filter_map(|(target, reference)| {
                strict_claim_context(registry, reference, target).ok()
            })
            .try_fold(claims, |claims, reference| {
                claims
                    .with_reference_context(&reference)
                    .map_err(|_| MutationError::InvalidRequest)
            })
    })
}

/// The claim context of a direct Create, Patch, Batch or Tombstone, which
/// carries what the subject access log records for a profile that requires an
/// access reason.
fn direct_write_claim_context(
    registry: &CompiledRegistry,
    context: &AuthorizedRequestContext,
    entity_id: &str,
) -> Result<ClaimContext, MutationError> {
    let attribution = crate::subject_access_log::WriteAttribution::of(context)
        .map_err(|()| MutationError::Unavailable)?;
    Ok(strict_claim_context(registry, context, entity_id)?.with_write_attribution(attribution))
}

fn strict_action_context(
    context: &AuthorizedActionContext,
    action_id: &str,
) -> Result<ActionClaimContext, MutationError> {
    if context.action_id() != action_id {
        return Err(MutationError::InvalidRequest);
    }
    ActionClaimContext::new(
        context.action_id().to_owned(),
        context.principal().to_owned(),
        context.selected_profile().to_owned(),
        context.purpose().map(str::to_owned),
        context.result_effects().clone(),
    )
    .map(|claims| {
        claims
            .with_target_memberships(context.target_memberships().clone())
            .with_audit_context(context.audit_context().cloned())
            .with_party_binding(context.party_binding().cloned())
            .with_write_attribution(context.write_attribution().cloned())
    })
    .and_then(|claims| claims.with_verified_issuer(context.caller_issuer()))
    .and_then(|claims| match context.task_grant() {
        Some(binding) => claims.with_task_grant(binding.clone()),
        None => Ok(claims),
    })
    .map_err(|_| MutationError::InvalidRequest)
}

fn strict_action_target_authority(
    context: &AuthorizedActionContext,
) -> Result<std::collections::BTreeMap<String, Vec<RowBoundaryContext>>, MutationError> {
    context
        .target_authority()
        .iter()
        .map(|(entity_id, boundaries)| {
            Ok((
                entity_id.clone(),
                boundaries
                    .iter()
                    .map(api_boundary)
                    .collect::<Result<Vec<_>, _>>()?,
            ))
        })
        .collect()
}

pub(crate) fn api_boundary(
    boundary: &VerifiedRowBoundary,
) -> Result<RowBoundaryContext, MutationError> {
    match boundary.operator() {
        ApiRowBoundaryOperator::Equals => {
            let value = boundary
                .values()
                .iter()
                .next()
                .ok_or(MutationError::InvalidRequest)?;
            if boundary.values().len() != 1 {
                return Err(MutationError::InvalidRequest);
            }
            Ok(RowBoundaryContext::Equals {
                field: boundary.field().to_owned(),
                value: value.clone(),
            })
        }
        ApiRowBoundaryOperator::In => Ok(RowBoundaryContext::In {
            field: boundary.field().to_owned(),
            values: boundary.values().clone(),
        }),
    }
}

/// The readable projection bound to the run profile, so the receipt carries
/// exactly the fields the profile may read and nothing wider.
fn plan_readable_fields(
    registry: &CompiledRegistry,
    entity_id: &str,
    profile_id: &str,
) -> Option<std::collections::BTreeSet<String>> {
    Some(
        registry
            .entities()
            .get(entity_id)?
            .access_profiles
            .get(profile_id)?
            .readable_fields
            .clone()
            .into(),
    )
}

fn valid_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn receipt_json(
    chunk_index: i64,
    digest: &str,
    replayed: bool,
    erased: bool,
    batch: Value,
) -> Value {
    json!({
        "chunkIndex": chunk_index,
        "digest": digest,
        "replayed": replayed,
        "erased": erased,
        "batch": batch,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::VerifiedRequestClaims;
    use crate::contract::ActingForSource;
    use crate::idempotency::PartyBinding;
    use registry_platform_oidc::ActorKind;

    #[test]
    fn strict_action_claims_keep_the_stated_actor_separate_from_the_service() {
        let verified = VerifiedRequestClaims::authenticated(
            "sub",
            "service",
            Default::default(),
            None,
            Default::default(),
        )
        .unwrap()
        .with_contextual_authority(
            Some(ActorKind::Service),
            Some("client".into()),
            None,
            None,
            Default::default(),
        )
        .unwrap();
        let mut context = AuthorizedActionContext::new(
            "file".into(),
            "service".into(),
            None,
            "writer".into(),
            Default::default(),
            Default::default(),
        )
        .with_audit_context(&verified);
        let binding = PartyBinding::stated(Uuid::from_u128(42), "person");
        let source = ActingForSource {
            source_label: "filing".into(),
        };
        context
            .bind_action_party(Some(binding.clone()), Some(&source))
            .unwrap();
        let claims = strict_action_context(&context, "file").unwrap();
        assert_eq!(claims.principal(), "service");
        assert_eq!(claims.access_profile(), "writer");
        assert!(claims.party_binding() == Some(&binding));
        let stated = claims.audit_context().unwrap().stated.as_ref().unwrap();
        assert!(stated.actor == "person");
        assert_eq!(stated.source_label.as_deref(), Some("filing"));
    }
}

#[cfg(test)]
mod action_timeout_tests {
    use super::*;

    #[test]
    fn action_budget_is_capped_to_the_http_request_deadline() {
        assert_eq!(
            action_timeout_for_http_deadline(Duration::from_secs(45)),
            REQUEST_ACTION_TIMEOUT
        );
        assert_eq!(
            action_timeout_for_http_deadline(Duration::from_secs(10)),
            Duration::from_secs(10)
        );
        assert_eq!(
            action_timeout_for_http_deadline(Duration::from_millis(1)),
            Duration::from_millis(1)
        );
    }
}

#[cfg(test)]
mod record_context_tests {
    use super::*;
    use crate::api::VerifiedRequestClaims;
    use crate::contract::{ActingForSource, ActorKindSource};
    use crate::idempotency::PartyBinding;
    use crate::postgres::read::strict_claim_context as read_claims;
    use registry_platform_oidc::ActorKind;

    const PARTY: Uuid = Uuid::from_u128(42);
    const RECORD: &str = "benefit-application";
    const PROFILE: &str = "household-head";

    fn record_context(
        kind: ActorKind,
        principal: &str,
    ) -> (CompiledRegistry, AuthorizedRequestContext) {
        let mut project = crate::parse_project_yaml(include_bytes!(
            "../../../../products/breg/examples/household-head/registry.yaml"
        ))
        .unwrap();
        if kind == ActorKind::Service {
            let profile = project
                .access_profiles
                .iter_mut()
                .find(|p| p.id == PROFILE)
                .unwrap();
            profile.actor_kind = Some(ActorKindSource::Service);
            profile.requester_clients = ["client".to_owned()].into();
            for grant in &mut profile.permissions.entities {
                grant.acting_for = Some(ActingForSource {
                    source_label: grant.entity.clone(),
                });
            }
            let marker = Some(ActingForSource {
                source_label: "filing".into(),
            });
            profile.permissions.actions[0].acting_for = marker.clone();
            profile.permissions.proposals[0].acting_for = marker;
        }
        let registry =
            crate::compile_project(&project, &[], crate::CompileProfile::Authoring).unwrap();
        let verified = VerifiedRequestClaims::authenticated(
            "sub",
            principal,
            ["registry:households:act".to_owned()].into(),
            None,
            Default::default(),
        )
        .unwrap()
        .with_contextual_authority(
            Some(kind),
            Some("client".into()),
            None,
            None,
            Default::default(),
        )
        .unwrap();
        let context =
            AuthorizedRequestContext::new(Some(principal.into()), None, PROFILE.into(), Vec::new())
                .with_audit_context(&verified);
        (registry, context)
    }

    fn stated_context() -> (CompiledRegistry, AuthorizedRequestContext) {
        let (registry, mut context) = record_context(ActorKind::Service, "service");
        let source = registry.entities()[RECORD].access_profiles[PROFILE]
            .acting_for
            .as_ref();
        context
            .bind_record_party_for_test(Some(PartyBinding::stated(PARTY, "person")), source)
            .unwrap();
        (registry, context)
    }

    fn assert_statement(claims: &ClaimContext, context: &AuthorizedRequestContext) {
        assert_eq!(claims.principal(), Some("service"));
        assert_eq!(claims.acting_for(), Some(PARTY));
        assert!(claims.party_binding().unwrap().stated_actor() == Some("person"));
        assert_eq!(claims.audit_context(), context.audit_context());
        let stated = claims.audit_context().unwrap().stated.as_ref().unwrap();
        assert!(stated.actor == "person");
        assert_eq!(stated.source_label.as_deref(), Some(RECORD));
    }

    #[test]
    fn read_keeps_the_selected_record_statement() {
        let (registry, context) = stated_context();
        let claims = read_claims(&registry, &context, RECORD).unwrap();
        assert_statement(&claims, &context);
    }

    #[test]
    fn write_with_a_reference_keeps_the_selected_record_statement() {
        let (registry, context) = stated_context();
        // Target row boundaries are admitted before the route binds its party.
        let reference = context.clone().with_acting_for(None);
        let write = context.with_reference_context("household", reference);
        let claims = direct_write_claim_context(&registry, &write, RECORD).unwrap();
        assert_eq!(claims.reference_row_boundaries("household"), Some("[]"));
        assert_statement(&claims, &write);
    }

    #[test]
    fn unmarked_record_grants_keep_direct_and_ordinary_calls_unstated() {
        let (registry, mut context) = record_context(ActorKind::Human, "person");
        let source = registry.entities()[RECORD].access_profiles[PROFILE]
            .acting_for
            .as_ref();
        assert_eq!(
            context.bind_record_party_for_test(Some(PartyBinding::stated(PARTY, "other")), source),
            Err(crate::problem::ProblemCode::RequestActingForStatementNotAccepted)
        );
        for binding in [None, Some(PartyBinding::direct(PARTY))] {
            context
                .bind_record_party_for_test(binding.clone(), source)
                .unwrap();
            for claims in [
                read_claims(&registry, &context, RECORD).unwrap(),
                direct_write_claim_context(&registry, &context, RECORD).unwrap(),
            ] {
                assert_eq!(claims.principal(), Some("person"));
                assert!(claims.party_binding() == binding.as_ref());
                assert!(claims.audit_context().unwrap().stated.is_none());
            }
        }
    }
}

#[cfg(test)]
mod ingestion_context_tests {
    use super::*;
    use crate::compiler::{compile_project, CompileProfile};
    use crate::contract::parse_project_json;
    use crate::task_grant::TaskGrantBinding;

    const CONTEXT_FIXTURE: &str = r#"{
      "apiVersion":"id.registrystack.org/formats/breg/project/v1",
      "kind":"BRegProject",
      "project":{"id":"run-context-test","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://authoring.example.test"},
      "datasets":{"test-dataset": {}},"recordTypes":{"entry": {"primaryDataset":"test-dataset","route":"entries","mutationMode":"mutable","classification":"internal",
        "fields":[{"id":"tenant","type":"string","minimumLength":1,"maximumLength":64,"required":true,"classification":"internal"}]
      }},
      "accessProfiles":{"operator": {"default":true,"principalClaim":"registry_principal","requiredScopes":"unrestricted",
        "requiredPurposes":["review"],
        "permissions":{"records":[{
          "recordType":"entry","operations":["get"],
          "readableFields":["tenant"],
          "rowBoundaries":[{"field":"tenant","claim":"tenant_claim","operator":"equals"}]
        }]}
      }}
    }"#;

    fn fixture_claims() -> ClaimContext {
        let project =
            parse_project_json(CONTEXT_FIXTURE.as_bytes()).expect("the fixture project parses");
        let registry = compile_project(&project, &[], CompileProfile::Authoring)
            .expect("the fixture project compiles");
        ClaimContext::for_compiled(
            &registry,
            "entry",
            Some("agent".to_owned()),
            "operator",
            Some("review".to_owned()),
            vec![RowBoundaryContext::Equals {
                field: "tenant".to_owned(),
                value: "tenant-a".to_owned(),
            }],
        )
        .expect("the fixture context is exact")
    }

    #[test]
    fn a_same_type_probe_requires_an_admitted_target_context() {
        use crate::subject_access_log::ACCESS_REASON_HEADER;
        use axum::http::{HeaderMap, HeaderValue};

        let project = parse_project_json(CONTEXT_FIXTURE.as_bytes()).unwrap();
        let registry = compile_project(&project, &[], CompileProfile::Authoring).unwrap();
        let context = AuthorizedRequestContext::new(
            Some("agent".to_owned()),
            Some("review".to_owned()),
            "operator".to_owned(),
            vec![VerifiedRowBoundary::equals_for_test("tenant", "tenant-a")],
        )
        .with_access_reason_requirement(true);
        let mut write = context
            .clone()
            .with_reference_context("entry", context.clone());
        let check = |context: &AuthorizedRequestContext, expected| {
            let claims = strict_claim_context(&registry, context, "entry").unwrap();
            assert!(!claims.row_boundaries().is_empty());
            assert_eq!(claims.reference_row_boundaries("entry"), expected);
        };

        let mut headers = HeaderMap::new();
        assert!(write.bind_access_reason(&headers).is_err());
        check(&write, None);

        headers.insert(ACCESS_REASON_HEADER, HeaderValue::from_static("!"));
        assert!(write.bind_access_reason(&headers).is_err());
        check(&write, None);

        headers.insert(ACCESS_REASON_HEADER, HeaderValue::from_static("cmV2aWV3"));
        let mut absent_target = context;
        absent_target.bind_access_reason(&headers).unwrap();
        check(&absent_target, None);

        write.bind_access_reason(&headers).unwrap();
        let boundaries = fixture_claims();
        check(&write, Some(boundaries.canonical_row_boundaries()));
    }

    #[test]
    fn an_invalid_target_context_does_not_invalidate_other_record_types() {
        let mut project: Value = serde_json::from_str(CONTEXT_FIXTURE).unwrap();
        project["recordTypes"]["source"] = json!({
            "primaryDataset":"test-dataset","route":"sources","mutationMode":"mutable",
            "classification":"internal","fields":[
                {"id":"entry","type":"reference","target":"entry","classification":"internal"},
                {"id":"related","type":"reference","target":"related","classification":"internal"}
            ]
        });
        project["recordTypes"]["related"] = project["recordTypes"]["entry"].clone();
        project["recordTypes"]["related"]["route"] = json!("related");
        project["recordTypes"]["entry"]["fields"][0]["maximumLength"] = json!(4);
        project["accessProfiles"]["operator"]["requiredScopes"] = json!(["records:write"]);
        project["accessProfiles"]["operator"]["permissions"]["records"]
            .as_array_mut()
            .unwrap()
            .extend([
                json!({"recordType":"source","operations":["create"],
                    "writableFields":["entry","related"],"rowBoundaries":"unrestricted"}),
                json!({"recordType":"related","operations":["reference"],
                    "rowBoundaries":"unrestricted"}),
            ]);
        let project = parse_project_json(&serde_json::to_vec(&project).unwrap()).unwrap();
        let registry = compile_project(&project, &[], CompileProfile::Authoring)
            .expect("the reference project compiles");
        let context = |row_boundaries| {
            AuthorizedRequestContext::new(
                Some("agent".to_owned()),
                Some("review".to_owned()),
                "operator".to_owned(),
                row_boundaries,
            )
        };
        let entry = |tenant| context(vec![VerifiedRowBoundary::equals_for_test("tenant", tenant)]);

        // The claim has the expected cardinality, but exceeds this type's
        // field bound. Validation of the written type must still be strict.
        assert!(strict_claim_context(&registry, &entry("area"), "entry").is_ok());
        assert!(matches!(
            strict_claim_context(&registry, &entry("tenant-a"), "entry"),
            Err(MutationError::InvalidRequest)
        ));

        let write = context(Vec::new())
            .with_reference_context("entry", entry("tenant-a"))
            .with_reference_context("related", context(Vec::new()));
        let claims = strict_claim_context(&registry, &write, "source")
            .expect("an unavailable target is local to references to that type");
        assert_eq!(claims.reference_row_boundaries("entry"), None);
        assert_eq!(claims.reference_row_boundaries("related"), Some("[]"));
        assert_eq!(claims.canonical_row_boundaries(), "[]");
    }

    fn grant(id: &str) -> TaskGrantBinding {
        serde_json::from_value(json!({
            "grantId": id,
            "sourceIssuer": "https://casework.example",
            "principal": "agent",
            "client": "task-agent",
            "resource": "urn:breg:test",
            "purpose": "review",
            "bounds": {"type": "breg", "permissions": [
                {"collection": "entries", "operations": ["get"]}
            ]},
            "subjects": {"tenant_claim": "tenant-a"},
            "expiresAt": chrono::Utc::now().timestamp() + 900,
        }))
        .expect("the fixture grant binds")
    }

    /// A write's claim context carries the issuer that verified the caller,
    /// so its keys and runs are recorded under it. A context no token produced
    /// names none.
    #[test]
    fn write_contexts_carry_the_issuer_that_verified_the_caller() {
        const ISSUER: &str = "https://issuer.example.test";
        let project = parse_project_json(
            r#"{
              "apiVersion":"id.registrystack.org/formats/breg/project/v1",
              "kind":"BRegProject",
              "project":{"id":"issuer-context","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://authoring.example.test"},
              "datasets":{"test-dataset": {}},"recordTypes":{"entry": {"primaryDataset":"test-dataset","route":"entries","mutationMode":"mutable","classification":"public",
                "fields":[{"id":"label","type":"string","required":true,"maximumLength":32,"classification":"public"}]
              }},
              "accessProfiles":{"operator": {"default":true,"principalClaim":"registry_principal","requiredScopes":"unrestricted",
                "permissions":{"records":[{
                  "recordType":"entry","operations":["get"],"readableFields":["label"],"rowBoundaries":"unrestricted"
                }]}
              }}
            }"#
            .as_bytes(),
        )
        .expect("the fixture project parses");
        let registry = compile_project(&project, &[], CompileProfile::Authoring)
            .expect("the fixture project compiles");
        let claims = crate::api::VerifiedRequestClaims::authenticated(
            "registry_principal",
            "agent",
            std::collections::BTreeSet::new(),
            None,
            std::collections::BTreeMap::new(),
        )
        .and_then(|claims| claims.with_caller_issuer(ISSUER))
        .expect("the claims are bounded");
        let record = || {
            AuthorizedRequestContext::new(
                Some("agent".to_owned()),
                None,
                "operator".to_owned(),
                Vec::new(),
            )
        };
        assert_eq!(
            strict_claim_context(&registry, &record().with_audit_context(&claims), "entry")
                .expect("the record context is exact")
                .caller_issuer(),
            Some(ISSUER)
        );
        assert_eq!(
            strict_claim_context(&registry, &record(), "entry")
                .expect("the record context is exact")
                .caller_issuer(),
            None
        );
        let action = AuthorizedActionContext::new(
            "rename".to_owned(),
            "agent".to_owned(),
            None,
            "operator".to_owned(),
            std::collections::BTreeMap::new(),
            std::collections::BTreeSet::new(),
        )
        .with_audit_context(&claims);
        assert_eq!(
            strict_action_context(&action, "rename")
                .expect("the action context is exact")
                .caller_issuer(),
            Some(ISSUER)
        );
    }

    #[test]
    fn binding_the_party_basis_changes_only_the_direct_party_run_reference() {
        let claims = fixture_claims();
        let party = Uuid::parse_str("11111111-1111-4111-8111-111111111111").expect("valid party");

        // Fixed references from the binding that recorded only the actingFor UUID.
        assert_eq!(
            ingestion_context_reference("run-database", &claims).expect("plain run reference"),
            "sha256:47b78de225dce9057545b69e256a893bbd6f6de36e2c61d720272eb726c48a86"
        );
        assert_ne!(
            ingestion_context_reference("run-database", &claims.with_acting_for(Some(party)))
                .expect("direct party run reference"),
            "sha256:c03779fa3e5775d5ccea06403ef2393768fb45a8436295c7a1dccc19a5ac4e31"
        );
    }

    /// The run context reference is total over the verified authorization
    /// inputs: two scope-identical sibling task grants differ only in grant
    /// id, and the reference must separate them exactly the way the ordinary
    /// mutation idempotency binding's taskGrant member does, while a
    /// grant-free context hashes exactly the members that binding covers.
    #[test]
    fn a_sibling_task_grant_changes_the_run_context_reference() {
        let claims = fixture_claims();
        let plain = ingestion_context_reference("run-database", &claims)
            .expect("the grant-free reference derives");
        let first = ingestion_context_reference(
            "run-database",
            &claims
                .clone()
                .with_task_grant(grant("11111111-1111-4111-8111-111111111111"))
                .expect("the first grant binds to the claims"),
        )
        .expect("the first granted reference derives");
        let second = ingestion_context_reference(
            "run-database",
            &claims
                .clone()
                .with_task_grant(grant("22222222-2222-4222-8222-222222222222"))
                .expect("the second grant binds to the claims"),
        )
        .expect("the second granted reference derives");

        assert_ne!(
            first, second,
            "scope-identical sibling grants must not share one run context reference"
        );
        assert_ne!(
            first, plain,
            "a granted context must not answer the grant-free reference"
        );

        // The grant-free shape is the spent-key binding's claim context under
        // the run's own domain and the database scope. It takes no audit key,
        // so rotating `audit.hashKeyRef` leaves every stored run reference
        // answering, and another database yields an unrelated reference.
        let context = crate::idempotency::binding_claim_context(&claims)
            .expect("the grant-free claim context derives");
        let canonical =
            crate::idempotency::canonical_text(&context).expect("the claim context encodes");
        assert_eq!(
            plain,
            crate::idempotency::sha256_reference(
                "breg-ingestion-context-v2",
                &["run-database", &canonical],
            )
        );
        assert_ne!(
            plain,
            ingestion_context_reference("other-database", &claims)
                .expect("the other database reference derives")
        );
    }
}
