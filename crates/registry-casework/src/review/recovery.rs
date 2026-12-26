// SPDX-License-Identifier: Apache-2.0
//! The operator's way out of a blocked review.
//!
//! An operator can end a review nobody can decide any more, and nothing else:
//! a review that can continue is refused, and there is no outcome to give.
use super::*;
use crate::activation::{latest_activation, OPERATOR_PROFILE, OPERATOR_REFERENCE_HASH_CLASS};
use crate::audit::AuditOutcome;
use crate::store::MIGRATION_LOCK_KEY;
use crate::ActivationCandidate;

/// The operator audit schema of a review ended from the command line.
pub const REVIEW_RECOVERY_AUDIT_SCHEMA: &str = "casework-review-recovery-audit/v1";

const REVIEW_CANCELLED_EVENT: &str = "casework.review-cancelled";

/// What `caseworkctl review-recovery cancel-review` did.
#[derive(Clone, Debug, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(extend("additionalProperties" = false)))]
#[serde(rename_all = "camelCase")]
pub struct CancelledReview {
    pub request_id: Uuid,
    pub policy: String,
    pub policy_version: String,
    pub producer: String,
    /// Always `cancelled`, as the producer reads it.
    pub review_status: ReviewResultStatus,
    pub result_id: Uuid,
    /// Why the review was blocked.
    pub blocked_by: Vec<String>,
}

/// Why an operator's cancel changed nothing, or could not be shown to.
#[derive(Debug, Error)]
pub enum CancelBlockedReviewError {
    #[error("the operator reference is invalid")]
    OperatorReference,
    #[error("{0}")]
    NotActive(String),
    #[error("no review has this request id")]
    NotFound,
    #[error("this review is already settled, so there is nothing to cancel")]
    Settled,
    #[error("this review can continue, so an operator cannot cancel it; its producer can")]
    NotBlocked,
    #[error(transparent)]
    Review(#[from] ReviewRuntimeError),
}

impl From<StoreError> for CancelBlockedReviewError {
    fn from(error: StoreError) -> Self {
        Self::Review(error.into())
    }
}

impl PostgresStore {
    /// Cancel one blocked review for the operator `operator_reference` names.
    /// Call it on a store connected with the migration credential and holding
    /// the operator audit destination.
    ///
    /// Everything is decided in one transaction: `candidate` is still the
    /// active package, the review is open, and it is blocked. The migration
    /// lock keeps another package from becoming active meanwhile, and the
    /// review's row lock keeps a reviewer from moving it on.
    pub async fn cancel_blocked_review(
        &self,
        candidate: &ActivationCandidate<'_>,
        request_id: Uuid,
        operator_reference: &str,
    ) -> Result<CancelledReview, CancelBlockedReviewError> {
        crate::validate_operator_reference(operator_reference)
            .map_err(|_| CancelBlockedReviewError::OperatorReference)?;
        let operator_reference_hash = self
            .audit_identifiers()?
            .audit_reference_hash(
                OPERATOR_REFERENCE_HASH_CLASS,
                &request_id.to_string(),
                operator_reference,
            )
            .map_err(|_| CancelBlockedReviewError::OperatorReference)?;
        let mut audit = self
            .begin_audit_with_schema(
                REVIEW_RECOVERY_AUDIT_SCHEMA,
                json!({
                    "event": REVIEW_CANCELLED_EVENT,
                    "profileId": OPERATOR_PROFILE,
                    "reviewRequestId": request_id,
                    "operatorReferenceHash": operator_reference_hash,
                }),
            )
            .await?;
        let mut client = self.client().await?;
        let transaction = client.transaction().await.map_err(StoreError::from)?;
        match cancel_blocked_in(
            &transaction,
            &mut audit,
            candidate,
            request_id,
            &operator_reference_hash,
        )
        .await
        {
            Ok(cancelled) => {
                audit.commit(transaction).await?.settle(client).await?;
                Ok(cancelled)
            }
            Err(error) => {
                drop(transaction);
                audit
                    .conclude_without_change(match error {
                        CancelBlockedReviewError::Review(_) => AuditOutcome::Failed,
                        _ => AuditOutcome::Refused,
                    })
                    .await?;
                Err(error)
            }
        }
    }
}

async fn cancel_blocked_in(
    transaction: &Transaction<'_>,
    audit: &mut crate::audit::AuditOperation,
    candidate: &ActivationCandidate<'_>,
    request_id: Uuid,
    operator_reference_hash: &str,
) -> Result<CancelledReview, CancelBlockedReviewError> {
    transaction
        .query_one("SELECT pg_advisory_xact_lock($1)", &[&MIGRATION_LOCK_KEY])
        .await
        .map_err(StoreError::from)?;
    // A review counts as blocked by the package that is running. Any other
    // configuration could make a working review look blocked.
    let active = latest_activation(transaction).await?;
    if !active.is_some_and(|active| {
        active.package_digest == candidate.package_digest
            && active.database_id == candidate.database_id
            && active.posture == candidate.posture
    }) {
        return Err(CancelBlockedReviewError::NotActive(
            "the configured package, database identity and posture are not the ones active in this database; run `caseworkctl status --runtime-config FILE`, then use the runtime configuration that is serving".to_owned(),
        ));
    }
    let record = load_request_by_id(transaction, request_id, true)
        .await
        .map_err(|error| match error {
            ReviewRuntimeError::NotFound => CancelBlockedReviewError::NotFound,
            error => error.into(),
        })?;
    if record.lifecycle != ReviewRequestLifecycle::Reviewing {
        return Err(CancelBlockedReviewError::Settled);
    }
    let reasons = record.block_reasons(&candidate.configuration());
    if reasons.is_empty() {
        return Err(CancelBlockedReviewError::NotBlocked);
    }
    // The package is active, so the process that serves may bind what this
    // runtime configuration does not, and people may be deciding the review.
    if let Some(entries) = crate::open_work::missing_bindings(&reasons) {
        return Err(CancelBlockedReviewError::NotActive(format!(
            "only this runtime configuration blocks the review, because it has no {entries} entry; use the runtime configuration that is serving, or add the entry"
        )));
    }
    let now = owner_time(transaction).await?;
    if record.is_due(now) {
        return Err(CancelBlockedReviewError::Settled);
    }
    let result = settle_review(
        transaction,
        &record,
        ReviewResultStatus::Cancelled,
        None,
        None,
        None,
        now,
    )
    .await?;
    let event_id = Uuid::new_v4();
    // The requester can read this history, so it holds neither the operator
    // nor the configuration.
    transaction
        .execute(
            "INSERT INTO casework_review_history(event_id,request_id,task_id,kind,actor_ref,detail,occurred_at)
             VALUES($1,$2,NULL,'review-cancelled',NULL,$3,$4)",
            &[
                &event_id,
                &request_id,
                &json!({"reason": "the review could not continue"}),
                &now,
            ],
        )
        .await
        .map_err(StoreError::from)?;
    audit.record(
        event_id,
        json!({
            "event": REVIEW_CANCELLED_EVENT,
            "eventId": event_id,
            "reviewRequestId": request_id,
            "profileId": OPERATOR_PROFILE,
            "operatorReferenceHash": operator_reference_hash,
            "resultId": result.result_id,
            "blockedBy": reasons.iter().map(BlockReason::code).collect::<Vec<_>>(),
        }),
    )?;
    ask_clocks::audit_events(transaction, request_id, audit).await?;
    Ok(CancelledReview {
        request_id,
        policy: record.policy.binding.id,
        policy_version: record.policy.binding.version,
        producer: record.producer_id,
        review_status: ReviewResultStatus::Cancelled,
        result_id: result.result_id,
        blocked_by: reasons.iter().map(BlockReason::message).collect(),
    })
}
