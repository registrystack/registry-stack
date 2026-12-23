// SPDX-License-Identifier: Apache-2.0

//! Operator recovery for a lost review or a transient application failure.
//!
//! A review environment that was restored from an older backup, or replaced
//! by a fresh one, no longer holds the reviews BReg submitted to it. The
//! result poller names such a review `result-unknown-to-authority`, and the
//! poll budget eventually fails it. These operations give the operator two
//! supported answers: resubmit the exact retained review request, or close a
//! review that will never be answered. An existing acceptance is immutable; a
//! provider that lost it requires a new Proposal submission. An explicit Retry
//! can grant one more attempt after an outage exhausts the automatic budget,
//! preserving the frozen submission, idempotency key and consumed attempts.
//! An operator can also cancel a blocked Proposal its requester cannot reach,
//! from stored state alone, under a required operator reference.
//! Each runs in one verified migration transaction under the Registry lock,
//! with an audit `request` entry accepted before the transaction opens and its
//! `response` written after the commit.

use std::path::Path;

use registry_platform_audit::AuditEntry;
use serde::Serialize;
use serde_json::Value;
use uuid::Uuid;

use crate::history_maintenance::RegistryLockMode;
use crate::proposal_retention::{ProposalRetentionError, ProposalRetentionOperatorService};
use crate::review_store::{PREVIOUS_REVIEW_INITIATOR, REVIEW_RESULT_RECORDED};

/// Codes a failed review may carry and still be resubmitted: each one means
/// BReg gave up waiting, never that the authority refused or decided.
pub(crate) const RESUBMITTABLE_FAILURE_CODES: [&str; 3] = [
    "result-poll-attempts-exhausted",
    "submission-recovery-expired",
    "operator-closed",
];
const UNKNOWN_TO_AUTHORITY: &str = "result-unknown-to-authority";
const OPERATOR_CLOSED: &str = "operator-closed";
/// The actor a Proposal cancellation by an operator is recorded under.
const PROPOSAL_RECOVERY_ACTOR: &str = "breg:proposal-recovery-operator";
/// Keyed-hash domain of the operator reference a Proposal cancellation records.
const PROPOSAL_RECOVERY_OPERATOR_REFERENCE_DOMAIN: &str = "breg-proposal-recovery-operator-v1";

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ReviewRecoveryError {
    PostureMismatch {
        recorded: registry_platform_config::Posture,
        declared: registry_platform_config::Posture,
    },
    /// Configuration, package, database identity, or lock verification failed.
    Unavailable,
    /// No review or application exists for this exact Proposal version.
    NotFound,
    /// The retained review or application does not qualify for this operation.
    Ineligible {
        reason: ReviewRecoveryRefusal,
        state: String,
        code: Option<String>,
    },
    /// The recovery committed, but the audit destination refused its
    /// `response` entry.
    RecoveryUnaudited,
    /// The operator reference is missing or outside BReg's operator reference
    /// grammar.
    OperatorReference,
}

/// Why a retained review or application refuses an operator recovery.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReviewRecoveryRefusal {
    /// The proposal was withdrawn, so its review is being cancelled.
    Withdrawn,
    /// A review result is already recorded for the proposal.
    ResultRecorded,
    /// Retention erased the review request, so there is nothing to resubmit.
    DetailErased,
    /// The request no longer awaits review for this proposal version.
    ProposalNotSubmitted,
    /// Activation blocked the current submission; its requester must Rebase or Cancel.
    PackageChanged,
    /// Apply was refused for the current submission. Its status names the recovery.
    ApplicationRefused,
    /// The review authority ended the review without a decision; the requester
    /// revises and submits again.
    ReviewEnded,
    /// The submission's state and code do not call for this operation.
    SubmissionState,
    /// The retained initiator predates claim binding and requires the previous release.
    InitiatorUpgrade,
    /// The application job is ineligible for Retry or has reached the stored attempt limit.
    ApplicationState,
    /// The exact proposal no longer has an unexpired approval.
    ApprovalUnavailable,
    /// The Proposal is not blocked and its Action still has a Start grant, so
    /// its requester can still act on it.
    ActionOpen,
    /// The Proposal is already cancelled, applied or rejected.
    AlreadyEnded,
}

impl ReviewRecoveryRefusal {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Withdrawn => "withdrawn",
            Self::ResultRecorded => "result-recorded",
            Self::DetailErased => "detail-erased",
            Self::ProposalNotSubmitted => "proposal-not-submitted",
            Self::PackageChanged => "package-changed",
            Self::ApplicationRefused => "application-refused",
            Self::ReviewEnded => crate::mutation::REVIEW_ENDED_BLOCK,
            Self::SubmissionState => "submission-state",
            Self::InitiatorUpgrade => "initiator-upgrade",
            Self::ApplicationState => "application-state",
            Self::ApprovalUnavailable => "approval-unavailable",
            Self::ActionOpen => "action-open",
            Self::AlreadyEnded => "already-ended",
        }
    }
}

pub type Result<T> = std::result::Result<T, ReviewRecoveryError>;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReviewRecoveryScope<'a> {
    pub action_id: &'a str,
    pub proposal_id: Uuid,
    pub submission_version: i64,
}

/// The retained review or application before and after one operator recovery.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReviewRecovery {
    pub action_id: String,
    pub proposal_id: String,
    pub submission_version: i64,
    pub authority: String,
    pub previous_state: String,
    pub previous_code: Option<String>,
    pub state: &'static str,
    pub code: Option<&'static str>,
}

/// The Proposal one operator cancellation ends.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProposalCancellationScope<'a> {
    pub action_id: &'a str,
    pub proposal_id: Uuid,
    /// The operator's change or ticket identifier. The audit journal records
    /// only its keyed hash.
    pub operator_reference: &'a str,
}

/// A Proposal before and after one operator cancellation.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProposalCancellation {
    pub action_id: String,
    pub proposal_id: String,
    pub submission_version: i64,
    pub previous_state: String,
    /// Why the Proposal was blocked, or absent when its Action was closed to
    /// new work.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub blocked_reason: Option<String>,
    pub state: &'static str,
}

/// Where a recovery that did not finish stopped.
enum Stopped {
    /// Before the commit, so nothing committed.
    BeforeCommit(ReviewRecoveryError),
    /// At a commit that returned an error, which may still have committed.
    AtCommit,
}

impl From<ReviewRecoveryError> for Stopped {
    fn from(error: ReviewRecoveryError) -> Self {
        Self::BeforeCommit(error)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Operation {
    Resubmit,
    Close,
    RetryApplication,
}

impl Operation {
    fn as_str(self) -> &'static str {
        match self {
            Self::Resubmit => "resubmit",
            Self::Close => "close",
            Self::RetryApplication => "retry-application",
        }
    }
}

/// Where an operator cancellation captures its Proposal lifecycle event.
enum EventCapture {
    /// The runtime file the service was built from. Its event destinations
    /// activate only when a cancellation runs, so the other recoveries never
    /// resolve destination secrets.
    Configured(Box<crate::runtime_config::RuntimeConfig>),
    /// A fixed instance without remote destinations; local hook handlers
    /// still receive the event.
    #[cfg(feature = "postgres-test")]
    Fixed { instance_id: String },
}

/// Package-bound operator boundary used by `bregctl review-recovery`.
///
/// Construction verifies the same runtime configuration, package, database
/// identity, managed catalog, and migration role as request retention.
pub struct ReviewRecoveryOperatorService {
    verified: ProposalRetentionOperatorService,
    events: EventCapture,
}

impl ReviewRecoveryOperatorService {
    pub async fn from_runtime_config(
        path: &Path,
        posture: registry_platform_config::DeclaredPosture,
    ) -> Result<Self> {
        if !path.is_absolute() {
            return Err(ReviewRecoveryError::Unavailable);
        }
        let config = crate::runtime_config::load_runtime_config(path, posture)
            .map_err(|_| ReviewRecoveryError::Unavailable)?;
        ProposalRetentionOperatorService::from_loaded_config(config.clone())
            .await
            .map(|verified| Self {
                verified,
                events: EventCapture::Configured(Box::new(config)),
            })
            .map_err(|error| match error {
                ProposalRetentionError::PostureMismatch { recorded, declared } => {
                    ReviewRecoveryError::PostureMismatch { recorded, declared }
                }
                _ => ReviewRecoveryError::Unavailable,
            })
    }

    #[cfg(feature = "postgres-test")]
    #[doc(hidden)]
    pub fn over_retention_service_for_test(verified: ProposalRetentionOperatorService) -> Self {
        Self {
            verified,
            events: EventCapture::Fixed {
                instance_id: "review-recovery-test".to_owned(),
            },
        }
    }

    /// Returns the review to `pending` so the submission worker sends the
    /// exact retained request again under its original idempotency key.
    ///
    /// Accepted only for a review the authority answered as unknown, or one
    /// BReg failed for waiting too long, while its proposal still awaits
    /// review. A named initiator from before claim binding must be settled on
    /// the previous release. The authority that still holds the request replays its
    /// original acceptance. If a previously accepted request was lost, a new
    /// acceptance is refused and the author must submit a new Proposal version.
    pub async fn resubmit(&self, scope: ReviewRecoveryScope<'_>) -> Result<ReviewRecovery> {
        self.recover(scope, Operation::Resubmit).await
    }

    /// Fails an accepted review that will never be answered, keeping its
    /// binding so an operator can find the review at the authority. A result
    /// the authority delivers for it afterwards is refused, not recorded.
    /// BReg sends nothing to the authority.
    pub async fn close(&self, scope: ReviewRecoveryScope<'_>) -> Result<ReviewRecovery> {
        self.recover(scope, Operation::Close).await
    }

    /// Retry after operator intervention, extending an eligible exhausted budget by one.
    /// The exact job, submission, key and consumed attempts survive. The
    /// built-in coordinator checks current authority and fresh approval again.
    pub async fn retry_application(
        &self,
        scope: ReviewRecoveryScope<'_>,
    ) -> Result<ReviewRecovery> {
        self.recover(scope, Operation::RetryApplication).await
    }

    /// Cancel a blocked submitted Proposal whose requester cannot reach it,
    /// such as one whose Action changed, left Proposal mode or left the
    /// active package, or any open Proposal once its Action has no Start
    /// grant left. It works from stored state only: it never loads the
    /// target Records and installs no caller authority. In one transaction
    /// the Proposal is cancelled as a Cancel records it, its open Review is
    /// withdrawn, its application jobs close, and a `cancelled` lifecycle
    /// event with authority kind `operator` is captured.
    pub async fn cancel_proposal(
        &self,
        scope: ProposalCancellationScope<'_>,
    ) -> Result<ProposalCancellation> {
        if scope.action_id.is_empty() {
            return Err(ReviewRecoveryError::NotFound);
        }
        if !crate::migration::operator_reference_is_well_formed(scope.operator_reference) {
            return Err(ReviewRecoveryError::OperatorReference);
        }
        let registry = self.verified.registry();
        let expected = self.verified.expected();
        let (source, destinations) = match &self.events {
            EventCapture::Configured(config) => (
                crate::hooks::delivery_source(
                    &expected.package_id,
                    config.identity().instance_id(),
                ),
                Some(
                    config
                        .activate_event_destinations(registry)
                        .map_err(|_| ReviewRecoveryError::Unavailable)?,
                ),
            ),
            #[cfg(feature = "postgres-test")]
            EventCapture::Fixed { instance_id } => (
                crate::hooks::delivery_source(&expected.package_id, instance_id),
                None,
            ),
        };
        let operator_reference = self
            .verified
            .audit()
            .profile()
            .key_hasher()
            .audit_reference_hash(
                PROPOSAL_RECOVERY_OPERATOR_REFERENCE_DOMAIN,
                self.verified.package_revision(),
                scope.operator_reference,
            )
            .map_err(|_| ReviewRecoveryError::Unavailable)?;
        let mut request = self.request_entry(
            "cancel-proposal",
            PROPOSAL_RECOVERY_ACTOR,
            scope.action_id,
            scope.proposal_id,
        )?;
        request["operatorReference"] = Value::from(operator_reference);
        self.audited(
            request,
            self.cancel_in_transaction(&scope, &source, destinations.as_ref()),
            |cancellation: &ProposalCancellation| {
                serde_json::json!({
                    "submissionVersion":cancellation.submission_version,
                    "previousState":cancellation.previous_state,
                    "blockedReason":cancellation.blocked_reason,
                    "state":cancellation.state,
                })
            },
        )
        .await
    }

    async fn recover(
        &self,
        scope: ReviewRecoveryScope<'_>,
        operation: Operation,
    ) -> Result<ReviewRecovery> {
        if scope.submission_version <= 0 {
            return Err(ReviewRecoveryError::NotFound);
        }
        self.verified
            .proposal_policy(scope.action_id)
            .map_err(|_| ReviewRecoveryError::NotFound)?;
        let mut request = self.request_entry(
            operation.as_str(),
            "breg:review-recovery-operator",
            scope.action_id,
            scope.proposal_id,
        )?;
        request["submissionVersion"] = Value::from(scope.submission_version);
        self.audited(
            request,
            self.recover_in_transaction(scope, operation),
            |recovery: &ReviewRecovery| {
                serde_json::json!({
                    "authority":recovery.authority,
                    "previousState":recovery.previous_state,
                    "previousCode":recovery.previous_code,
                    "state":recovery.state, "code":recovery.code,
                })
            },
        )
        .await
    }

    /// The audit `request` record of one operator recovery. It names the
    /// Proposal only by its keyed record reference.
    fn request_entry(
        &self,
        operation: &str,
        actor: &str,
        action_id: &str,
        proposal_id: Uuid,
    ) -> Result<Value> {
        let audit = self.verified.audit();
        let package_revision = self.verified.package_revision();
        let record_reference = audit
            .profile()
            .key_hasher()
            .audit_reference_hash("breg-record-v1", package_revision, &proposal_id.to_string())
            .map_err(|_| ReviewRecoveryError::Unavailable)?;
        Ok(serde_json::json!({
            "kind":"reviewRecovery", "operation":operation,
            "activationId":package_revision,
            "actor":actor,
            "correlation":Uuid::new_v4().to_string(),
            "actionId":action_id, "recordReference":record_reference,
        }))
    }

    /// Run one recovery transaction between its audit entries.
    ///
    /// The request entry is accepted before the recovery transaction opens,
    /// so an audit outage changes nothing; the response shares its
    /// correlation. A recovery that ends without one writes the unfinished
    /// outcome when the held request is dropped.
    async fn audited<T>(
        &self,
        request: Value,
        recovery: impl std::future::Future<Output = std::result::Result<T, Stopped>>,
        committed_fields: impl FnOnce(&T) -> Value,
    ) -> Result<T> {
        let correlation = request["correlation"]
            .as_str()
            .ok_or(ReviewRecoveryError::Unavailable)?
            .to_owned();
        let mut attempt = self
            .verified
            .audit()
            .begin(
                AuditEntry::request(crate::audit::AUDIT_SCHEMA, correlation, request.clone()),
                with_outcome(&request, "unfinished", Value::Null),
            )
            .await
            .map_err(|_| ReviewRecoveryError::Unavailable)?;
        match recovery.await {
            Ok(recovered) => {
                let committed = with_outcome(&request, "committed", committed_fields(&recovered));
                attempt
                    .respond(committed)
                    .await
                    .map_err(|_| ReviewRecoveryError::RecoveryUnaudited)?;
                Ok(recovered)
            }
            Err(Stopped::BeforeCommit(error)) => {
                let outcome = if error == ReviewRecoveryError::Unavailable {
                    "failed"
                } else {
                    "refused"
                };
                if attempt
                    .respond(with_outcome(&request, outcome, Value::Null))
                    .await
                    .is_err()
                {
                    tracing::error!(
                        "the stopped review recovery's response audit entry was not recorded"
                    );
                }
                Err(error)
            }
            Err(Stopped::AtCommit) => {
                if attempt
                    .respond(with_outcome(&request, "unfinished", Value::Null))
                    .await
                    .is_err()
                {
                    tracing::error!(
                        "the unacknowledged review recovery's response audit entry was not recorded"
                    );
                }
                Err(ReviewRecoveryError::Unavailable)
            }
        }
    }

    async fn cancel_in_transaction(
        &self,
        scope: &ProposalCancellationScope<'_>,
        source: &str,
        destinations: Option<&crate::event_destination::ActivatedEventDestinationRegistry>,
    ) -> std::result::Result<ProposalCancellation, Stopped> {
        let mut client = self
            .verified
            .migration_client()
            .await
            .map_err(unavailable)?;
        let transaction = self
            .verified
            .begin_verified_transaction(&mut client, RegistryLockMode::Exclusive)
            .await
            .map_err(unavailable)?;
        let row = transaction
            .query_opt(
                "SELECT state,blocked_reason,submission_version,action_revision
                   FROM registry_internal.registry_proposal_state
                  WHERE action_id=$1 AND proposal_id=$2
                  FOR UPDATE",
                &[&scope.action_id, &scope.proposal_id],
            )
            .await
            .map_err(|_| ReviewRecoveryError::Unavailable)?
            .ok_or(ReviewRecoveryError::NotFound)?;
        let state: String = row.get(0);
        let blocked: Option<String> = row.get(1);
        let version: i64 = row.get(2);
        let action_revision: String = row.get(3);
        let registry = self.verified.registry();
        let expected = self.verified.expected();
        // The active package may no longer declare the Action in Proposal
        // mode; the event is then captured without hook deliveries.
        let action = registry
            .actions()
            .actions
            .iter()
            .find(|action| action.id == scope.action_id && action.execution.is_proposal());
        let accepts_new_work = action.is_some_and(|action| !action.permissions.is_empty());
        if let Some(reason) = cancellation_refusal(&state, blocked.as_deref(), accepts_new_work) {
            return Err(ReviewRecoveryError::Ineligible {
                reason,
                state,
                code: blocked,
            }
            .into());
        }
        let workflow =
            crate::proposal_store::load(&transaction, scope.action_id, scope.proposal_id, false)
                .await
                .map_err(|_| ReviewRecoveryError::Unavailable)?;
        let previous = i64::try_from(workflow.workflow_revision().get())
            .map_err(|_| ReviewRecoveryError::Unavailable)?;
        let context = crate::proposal_workflow::TrustedTransitionContext::from_verified_context(
            crate::proposal_workflow::TrustedActorRef::from_verified_context(
                PROPOSAL_RECOVERY_ACTOR,
            )
            .map_err(|_| ReviewRecoveryError::Unavailable)?,
            crate::proposal_workflow::TrustedTimestamp::from_server_clock(
                chrono::Utc::now().to_rfc3339(),
            )
            .map_err(|_| ReviewRecoveryError::Unavailable)?,
        );
        let workflow = workflow
            .cancel(context)
            .map_err(|_| ReviewRecoveryError::Unavailable)?
            .into_workflow();
        crate::review_store::schedule_cancellation(
            &transaction,
            scope.action_id,
            scope.proposal_id,
            version,
        )
        .await
        .map_err(|_| ReviewRecoveryError::Unavailable)?;
        crate::review_store::close_application_jobs(
            &transaction,
            scope.action_id,
            scope.proposal_id,
        )
        .await
        .map_err(|_| ReviewRecoveryError::Unavailable)?;
        crate::proposal_store::save(
            &transaction,
            scope.action_id,
            scope.proposal_id,
            previous,
            &workflow,
        )
        .await
        .map_err(|_| ReviewRecoveryError::Unavailable)?;
        let reference = format!("/v1/proposals/{}", scope.proposal_id);
        crate::proposal_events::insert_proposal_lifecycle_event(
            &transaction,
            registry,
            action,
            destinations,
            crate::proposal_events::ProposalLifecycleEvent {
                action_id: scope.action_id,
                action_revision: &action_revision,
                proposal_id: scope.proposal_id,
                version: workflow.current_version().get(),
                revision: workflow.workflow_revision().get(),
                from_state: &state,
                state: workflow.state().as_storage(),
                transition: "cancelled",
                message_from: None,
                effect_digest: workflow
                    .current_proposal()
                    .map(|proposal| proposal.effect_digest().as_str()),
                from_blocked_reason: None,
                authority_kind: "operator",
                system_grant_revision: None,
                turn: crate::lifecycle::proposal_turn(
                    workflow.state(),
                    crate::lifecycle::ProposalTurnContext::blocked(),
                )
                .as_str(),
                reference: &reference,
                package_revision: &expected.activation_id,
                schema_fingerprint: &expected.schema_fingerprint,
                source,
            },
        )
        .await
        .map_err(|_| ReviewRecoveryError::Unavailable)?;
        transaction.commit().await.map_err(|_| Stopped::AtCommit)?;
        Ok(ProposalCancellation {
            action_id: scope.action_id.to_owned(),
            proposal_id: scope.proposal_id.to_string(),
            submission_version: version,
            previous_state: state,
            blocked_reason: blocked,
            state: "cancelled",
        })
    }

    async fn recover_in_transaction(
        &self,
        scope: ReviewRecoveryScope<'_>,
        operation: Operation,
    ) -> std::result::Result<ReviewRecovery, Stopped> {
        let mut client = self
            .verified
            .migration_client()
            .await
            .map_err(unavailable)?;
        let transaction = self
            .verified
            .begin_verified_transaction(&mut client, RegistryLockMode::Exclusive)
            .await
            .map_err(unavailable)?;
        if operation == Operation::RetryApplication {
            let recovery = retry_application_in_transaction(&transaction, scope).await?;
            transaction.commit().await.map_err(|_| Stopped::AtCommit)?;
            return Ok(recovery);
        }
        let row = transaction
            .query_opt(
                &format!(
                    "SELECT s.state,s.last_error_code,s.withdrawn,s.authority,
                        s.create_request <> '{{}}'::jsonb,
                        {REVIEW_RESULT_RECORDED},
                        w.state='submitted' AND w.submission_version=s.submission_version,
                        CASE WHEN w.submission_version=s.submission_version THEN w.blocked_reason END,
                        ({PREVIOUS_REVIEW_INITIATOR}) IS TRUE
                   FROM registry_internal.registry_proposal_review_submissions s
                   LEFT JOIN registry_internal.registry_proposal_state w
                     ON (w.action_id,w.proposal_id)=(s.action_id,s.proposal_id)
                  WHERE s.action_id=$1 AND s.proposal_id=$2 AND s.submission_version=$3
                  FOR UPDATE OF s"
                ),
                &[
                    &scope.action_id,
                    &scope.proposal_id,
                    &scope.submission_version,
                ],
            )
            .await
            .map_err(|_| ReviewRecoveryError::Unavailable)?
            .ok_or(ReviewRecoveryError::NotFound)?;
        let state: String = row.get(0);
        let code: Option<String> = row.get(1);
        let withdrawn: bool = row.get(2);
        let authority: String = row.get(3);
        let request_retained: bool = row.get(4);
        let result_recorded: bool = row.get(5);
        let proposal_submitted = row.get::<_, Option<bool>>(6) == Some(true);
        if let (Operation::Resubmit, true, Some(blocked)) = (
            operation,
            proposal_submitted,
            row.get::<_, Option<String>>(7),
        ) {
            return Err(ReviewRecoveryError::Ineligible {
                reason: block_refusal(&blocked),
                state,
                code,
            }
            .into());
        }
        let refusal = eligibility(
            operation,
            &state,
            code.as_deref(),
            withdrawn,
            result_recorded,
            request_retained,
            proposal_submitted,
        );
        if let Some(reason) = refusal {
            return Err(ReviewRecoveryError::Ineligible {
                reason,
                state,
                code,
            }
            .into());
        }
        let (next_state, next_code) = match operation {
            Operation::RetryApplication => unreachable!("application recovery handled above"),
            Operation::Resubmit => {
                if row.get::<_, bool>(8) {
                    return Err(ReviewRecoveryError::Ineligible {
                        reason: ReviewRecoveryRefusal::InitiatorUpgrade,
                        state,
                        code,
                    }
                    .into());
                }
                // Retry the original request and key while preserving any concrete
                // acceptance. A different acceptance cannot replace it even
                // when the original selector delegated policy selection.
                // Only the delivery budgets and recovery window restart. The
                // authority may already hold the request, so the row is
                // uncertain: pending with no attempt always means never sent.
                transaction
                    .execute(
                        "UPDATE registry_internal.registry_proposal_review_submissions
                            SET state='uncertain',attempt_count=0,
                                result_poll_attempts=0,lease_until=NULL,last_error_code=NULL,
                                next_attempt_at=transaction_timestamp(),
                                next_result_poll_at=transaction_timestamp(),
                                recovery_deadline=transaction_timestamp()
                                    +(recovery_deadline-created_at),
                                updated_at=transaction_timestamp()
                          WHERE action_id=$1 AND proposal_id=$2 AND submission_version=$3",
                        &[
                            &scope.action_id,
                            &scope.proposal_id,
                            &scope.submission_version,
                        ],
                    )
                    .await
                    .map_err(|_| ReviewRecoveryError::Unavailable)?;
                ("uncertain", None)
            }
            Operation::Close => {
                transaction
                    .execute(
                        "UPDATE registry_internal.registry_proposal_review_submissions
                            SET state='failed',lease_until=NULL,last_error_code=$4,
                                updated_at=transaction_timestamp()
                          WHERE action_id=$1 AND proposal_id=$2 AND submission_version=$3",
                        &[
                            &scope.action_id,
                            &scope.proposal_id,
                            &scope.submission_version,
                            &OPERATOR_CLOSED,
                        ],
                    )
                    .await
                    .map_err(|_| ReviewRecoveryError::Unavailable)?;
                ("failed", Some(OPERATOR_CLOSED))
            }
        };
        transaction.commit().await.map_err(|_| Stopped::AtCommit)?;
        Ok(ReviewRecovery {
            action_id: scope.action_id.to_owned(),
            proposal_id: scope.proposal_id.to_string(),
            submission_version: scope.submission_version,
            authority,
            previous_state: state,
            previous_code: code,
            state: next_state,
            code: next_code,
        })
    }
}

async fn retry_application_in_transaction(
    transaction: &tokio_postgres::Transaction<'_>,
    scope: ReviewRecoveryScope<'_>,
) -> Result<ReviewRecovery> {
    let row = transaction
        .query_opt(
            "SELECT j.state,j.last_error_code,COALESCE(s.authority,'builtin'),COALESCE(s.withdrawn,false),
                w.state='submitted' AND w.submission_version=j.submission_version,
                p.effect_digest=j.proposal_digest AND p.snapshot IS NOT NULL
                    AND p.snapshot->>'systemGrantRevision'=j.system_grant_revision,
                CASE WHEN w.submission_version=j.submission_version THEN w.blocked_reason END
           FROM registry_internal.registry_proposal_application_jobs j
           LEFT JOIN registry_internal.registry_proposal_review_submissions s
             USING (action_id,proposal_id,submission_version)
           JOIN registry_internal.registry_proposal_submissions p
             USING (action_id,proposal_id,submission_version)
           JOIN registry_internal.registry_proposal_state w
             USING (action_id,proposal_id)
          WHERE j.action_id=$1 AND j.proposal_id=$2 AND j.submission_version=$3
          FOR UPDATE OF j,p,w",
            &[
                &scope.action_id,
                &scope.proposal_id,
                &scope.submission_version,
            ],
        )
        .await
        .map_err(|_| ReviewRecoveryError::Unavailable)?
        .ok_or(ReviewRecoveryError::NotFound)?;
    let state: String = row.get(0);
    let code: Option<String> = row.get(1);
    let blocked = row
        .get::<_, Option<String>>(6)
        .filter(|_| row.get::<_, bool>(4));
    let reason = if let Some(blocked) = blocked {
        Some(block_refusal(&blocked))
    } else if matches!(
        code.as_deref(),
        Some("target-outside-party" | "transfer-refused")
    ) {
        Some(ReviewRecoveryRefusal::ApplicationRefused)
    } else if row.get::<_, bool>(3) {
        Some(ReviewRecoveryRefusal::Withdrawn)
    } else if !row.get::<_, bool>(4) {
        Some(ReviewRecoveryRefusal::ProposalNotSubmitted)
    } else if row.get::<_, Option<bool>>(5) != Some(true) {
        Some(ReviewRecoveryRefusal::DetailErased)
    } else {
        None
    };
    if let Some(reason) = reason {
        return Err(ReviewRecoveryError::Ineligible {
            reason,
            state,
            code,
        });
    }
    let updated = crate::review_store::requeue_application(
        transaction,
        scope.action_id,
        scope.proposal_id,
        scope.submission_version,
    )
    .await
    .map_err(|_| ReviewRecoveryError::Unavailable)?;
    if updated != 1 {
        return Err(ReviewRecoveryError::Ineligible {
            reason: ReviewRecoveryRefusal::ApplicationState,
            state,
            code,
        });
    }
    Ok(ReviewRecovery {
        action_id: scope.action_id.to_owned(),
        proposal_id: scope.proposal_id.to_string(),
        submission_version: scope.submission_version,
        authority: row.get(2),
        previous_state: state,
        previous_code: code,
        state: "queued",
        code: None,
    })
}

#[cfg(feature = "postgres-test")]
#[doc(hidden)]
pub async fn retry_application_for_test(
    transaction: &tokio_postgres::Transaction<'_>,
    scope: ReviewRecoveryScope<'_>,
) -> Result<ReviewRecovery> {
    retry_application_in_transaction(transaction, scope).await
}

/// One `response` record: the request's fields with `outcome` and, for a
/// committed recovery, the submission before and after it.
fn with_outcome(request: &Value, outcome: &str, fields: Value) -> Value {
    let mut record = request.clone();
    if let Some(record) = record.as_object_mut() {
        record.insert("outcome".to_owned(), Value::from(outcome));
        if let Value::Object(fields) = fields {
            record.extend(fields);
        }
    }
    record
}

fn eligibility(
    operation: Operation,
    state: &str,
    code: Option<&str>,
    withdrawn: bool,
    result_recorded: bool,
    request_retained: bool,
    proposal_submitted: bool,
) -> Option<ReviewRecoveryRefusal> {
    if withdrawn {
        return Some(ReviewRecoveryRefusal::Withdrawn);
    }
    if result_recorded {
        return Some(ReviewRecoveryRefusal::ResultRecorded);
    }
    match operation {
        Operation::RetryApplication => Some(ReviewRecoveryRefusal::ApplicationState),
        Operation::Close => (state != "accepted").then_some(ReviewRecoveryRefusal::SubmissionState),
        Operation::Resubmit => {
            let lost = match (state, code) {
                ("accepted", Some(code)) => code == UNKNOWN_TO_AUTHORITY,
                ("failed", Some(code)) => RESUBMITTABLE_FAILURE_CODES.contains(&code),
                _ => false,
            };
            if !lost {
                Some(ReviewRecoveryRefusal::SubmissionState)
            } else if !request_retained {
                Some(ReviewRecoveryRefusal::DetailErased)
            } else if !proposal_submitted {
                Some(ReviewRecoveryRefusal::ProposalNotSubmitted)
            } else {
                None
            }
        }
    }
}

/// Why an operator may not cancel a Proposal in this stored state: only a
/// submitted Proposal that carries a block qualifies, or any open one once
/// its Action accepts no new work.
fn cancellation_refusal(
    state: &str,
    blocked_reason: Option<&str>,
    action_accepts_new_work: bool,
) -> Option<ReviewRecoveryRefusal> {
    match (state, blocked_reason) {
        ("submitted", Some(_)) => None,
        ("submitted" | "draft", _) => {
            action_accepts_new_work.then_some(ReviewRecoveryRefusal::ActionOpen)
        }
        _ => Some(ReviewRecoveryRefusal::AlreadyEnded),
    }
}

/// The refusal for a Proposal whose lifecycle row carries `blocked_reason`.
fn block_refusal(blocked_reason: &str) -> ReviewRecoveryRefusal {
    if crate::mutation::ApplicationRefusal::from_storage(blocked_reason).is_some() {
        ReviewRecoveryRefusal::ApplicationRefused
    } else if blocked_reason == crate::mutation::REVIEW_ENDED_BLOCK {
        ReviewRecoveryRefusal::ReviewEnded
    } else {
        ReviewRecoveryRefusal::PackageChanged
    }
}

fn unavailable(_error: ProposalRetentionError) -> ReviewRecoveryError {
    ReviewRecoveryError::Unavailable
}

#[cfg(test)]
mod tests {
    use super::*;

    fn resubmit(state: &str, code: Option<&str>) -> Option<ReviewRecoveryRefusal> {
        eligibility(Operation::Resubmit, state, code, false, false, true, true)
    }

    #[test]
    fn resubmit_accepts_only_reviews_the_authority_lost_or_breg_stopped_waiting_for() {
        assert_eq!(resubmit("accepted", Some(UNKNOWN_TO_AUTHORITY)), None);
        for code in RESUBMITTABLE_FAILURE_CODES {
            assert_eq!(resubmit("failed", Some(code)), None, "{code}");
        }
        for (state, code) in [
            ("accepted", None),
            ("accepted", Some("result-lookup-uncertain")),
            ("failed", Some("remote-refused")),
            ("failed", Some("result-expired")),
            ("pending", None),
            ("uncertain", Some("remote-uncertain")),
            ("uncertain", Some("remote-outdated")),
            ("cancelling", None),
            ("cancelled", None),
        ] {
            assert_eq!(
                resubmit(state, code),
                Some(ReviewRecoveryRefusal::SubmissionState),
                "{state} {code:?}"
            );
        }
        let lost = ("accepted", Some(UNKNOWN_TO_AUTHORITY));
        for (withdrawn, result, retained, submitted, refusal) in [
            (true, false, true, true, ReviewRecoveryRefusal::Withdrawn),
            (
                false,
                true,
                true,
                true,
                ReviewRecoveryRefusal::ResultRecorded,
            ),
            (
                false,
                false,
                false,
                true,
                ReviewRecoveryRefusal::DetailErased,
            ),
            (
                false,
                false,
                true,
                false,
                ReviewRecoveryRefusal::ProposalNotSubmitted,
            ),
        ] {
            assert_eq!(
                eligibility(
                    Operation::Resubmit,
                    lost.0,
                    lost.1,
                    withdrawn,
                    result,
                    retained,
                    submitted
                ),
                Some(refusal)
            );
        }
    }

    #[test]
    fn a_refused_apply_block_is_its_own_refusal_not_a_package_change() {
        assert_eq!(
            block_refusal("application-rebase"),
            ReviewRecoveryRefusal::ApplicationRefused
        );
        assert_eq!(
            block_refusal("application-refused"),
            ReviewRecoveryRefusal::ApplicationRefused
        );
        for code in ["target-outside-party", "transfer-refused"] {
            assert_eq!(
                block_refusal(code),
                ReviewRecoveryRefusal::ApplicationRefused
            );
        }
        assert_eq!(
            block_refusal("package-changed"),
            ReviewRecoveryRefusal::PackageChanged
        );
        assert_eq!(
            ReviewRecoveryRefusal::ApplicationRefused.as_str(),
            "application-refused"
        );
    }

    #[test]
    fn operator_cancellation_accepts_a_blocked_submission_or_work_on_a_closed_action() {
        for open in [true, false] {
            for blocked in [
                "package-changed",
                "application-refused",
                "application-rebase",
                "target-outside-party",
                "transfer-refused",
            ] {
                assert_eq!(cancellation_refusal("submitted", Some(blocked), open), None);
            }
            for state in ["submitted", "draft"] {
                assert_eq!(
                    cancellation_refusal(state, None, open),
                    open.then_some(ReviewRecoveryRefusal::ActionOpen),
                    "{state}, open: {open}"
                );
            }
            for blocked in [None, Some("package-changed")] {
                for state in ["cancelled", "applied", "rejected"] {
                    assert_eq!(
                        cancellation_refusal(state, blocked, open),
                        Some(ReviewRecoveryRefusal::AlreadyEnded),
                        "{state}"
                    );
                }
            }
        }
        assert_eq!(ReviewRecoveryRefusal::ActionOpen.as_str(), "action-open");
        assert_eq!(
            ReviewRecoveryRefusal::AlreadyEnded.as_str(),
            "already-ended"
        );
    }

    #[test]
    fn a_blocked_proposal_waits_on_its_party_until_it_ends() {
        use crate::lifecycle::{proposal_turn, ProposalTurnContext};
        use crate::proposal_workflow::ProposalState;
        let blocked = ProposalTurnContext::blocked();
        assert_eq!(
            proposal_turn(ProposalState::Submitted, blocked).as_str(),
            "party"
        );
        assert_eq!(
            proposal_turn(ProposalState::Cancelled, blocked).as_str(),
            "nobody"
        );
    }

    #[test]
    fn close_accepts_only_an_accepted_review_without_a_result() {
        let close = |state, withdrawn, result| {
            eligibility(Operation::Close, state, None, withdrawn, result, true, true)
        };
        assert_eq!(close("accepted", false, false), None);
        assert_eq!(
            close("accepted", true, false),
            Some(ReviewRecoveryRefusal::Withdrawn)
        );
        assert_eq!(
            close("accepted", false, true),
            Some(ReviewRecoveryRefusal::ResultRecorded)
        );
        for state in ["pending", "submitting", "uncertain", "cancelling", "failed"] {
            assert_eq!(
                close(state, false, false),
                Some(ReviewRecoveryRefusal::SubmissionState),
                "{state}"
            );
        }
    }
}
