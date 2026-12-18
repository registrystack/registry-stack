// SPDX-License-Identifier: Apache-2.0

//! Operator recovery for a change-request review its authority will not answer.
//!
//! The CLI owns argument validation and rendering only. The recovery itself is
//! delegated to Base Registry Engine so package, catalog, lock, audit, and SQL
//! boundaries stay in the product runtime.

use std::path::Path;

use registry_breg::migration::operator_reference_is_well_formed;
use registry_breg::review_recovery::{
    ProposalCancellation, ProposalCancellationScope, ReviewRecovery, ReviewRecoveryError,
    ReviewRecoveryOperatorService, ReviewRecoveryScope,
};
use serde::Serialize;
use uuid::Uuid;

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum ReviewRecoveryCliError {
    Operator,
    NotFound,
    Ineligible {
        reason: &'static str,
        state: String,
        code: Option<String>,
    },
    RecoveryUnaudited,
    /// The operator reference is outside BReg's operator reference grammar.
    OperatorReference,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ReviewRecoveryOperation {
    Resubmit,
    Close,
    RetryApplication,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ReviewRecoveryOutcome {
    #[serde(flatten)]
    pub recovery: ReviewRecovery,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ProposalCancellationOutcome {
    #[serde(flatten)]
    pub cancellation: ProposalCancellation,
}

/// Cancel one blocked submitted Proposal as an operator. The reference is
/// checked against the shared grammar before any configuration is read.
pub(crate) fn cancel_proposal(
    posture: registry_platform_config::DeclaredPosture,
    runtime_config: &Path,
    action_id: &str,
    proposal_id: &str,
    operator_reference: &str,
) -> Result<ProposalCancellationOutcome, ReviewRecoveryCliError> {
    if !operator_reference_is_well_formed(operator_reference) {
        return Err(ReviewRecoveryCliError::OperatorReference);
    }
    if !runtime_config.is_absolute() || action_id.is_empty() {
        return Err(ReviewRecoveryCliError::Operator);
    }
    let proposal_id = Uuid::parse_str(proposal_id).map_err(|_| ReviewRecoveryCliError::Operator)?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| ReviewRecoveryCliError::Operator)?;
    let cancellation = runtime.block_on(async {
        ReviewRecoveryOperatorService::from_runtime_config(runtime_config, posture)
            .await
            .map_err(map_error)?
            .cancel_proposal(ProposalCancellationScope {
                action_id,
                proposal_id,
                operator_reference,
            })
            .await
            .map_err(map_error)
    })?;
    Ok(ProposalCancellationOutcome { cancellation })
}

pub(crate) fn recover(
    posture: registry_platform_config::DeclaredPosture,
    operation: ReviewRecoveryOperation,
    runtime_config: &Path,
    action_id: &str,
    proposal_id: &str,
    submission_version: i64,
) -> Result<ReviewRecoveryOutcome, ReviewRecoveryCliError> {
    if !runtime_config.is_absolute() || action_id.is_empty() || submission_version <= 0 {
        return Err(ReviewRecoveryCliError::Operator);
    }
    let proposal_id = Uuid::parse_str(proposal_id).map_err(|_| ReviewRecoveryCliError::Operator)?;
    let scope = ReviewRecoveryScope {
        action_id,
        proposal_id,
        submission_version,
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| ReviewRecoveryCliError::Operator)?;
    let recovery = runtime.block_on(async {
        let service = ReviewRecoveryOperatorService::from_runtime_config(runtime_config, posture)
            .await
            .map_err(map_error)?;
        match operation {
            ReviewRecoveryOperation::Resubmit => service.resubmit(scope).await,
            ReviewRecoveryOperation::Close => service.close(scope).await,
            ReviewRecoveryOperation::RetryApplication => service.retry_application(scope).await,
        }
        .map_err(map_error)
    })?;
    Ok(ReviewRecoveryOutcome { recovery })
}

fn map_error(error: ReviewRecoveryError) -> ReviewRecoveryCliError {
    match error {
        ReviewRecoveryError::Unavailable | ReviewRecoveryError::PostureMismatch { .. } => {
            ReviewRecoveryCliError::Operator
        }
        ReviewRecoveryError::NotFound => ReviewRecoveryCliError::NotFound,
        ReviewRecoveryError::Ineligible {
            reason,
            state,
            code,
        } => ReviewRecoveryCliError::Ineligible {
            reason: reason.as_str(),
            state,
            code,
        },
        ReviewRecoveryError::RecoveryUnaudited => ReviewRecoveryCliError::RecoveryUnaudited,
        ReviewRecoveryError::OperatorReference => ReviewRecoveryCliError::OperatorReference,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use registry_breg::review_recovery::ReviewRecoveryRefusal;

    #[test]
    fn ineligible_refusal_keeps_its_reason_state_and_code() {
        assert_eq!(
            map_error(ReviewRecoveryError::Ineligible {
                reason: ReviewRecoveryRefusal::DetailErased,
                state: "failed".to_owned(),
                code: Some("result-poll-attempts-exhausted".to_owned()),
            }),
            ReviewRecoveryCliError::Ineligible {
                reason: "detail-erased",
                state: "failed".to_owned(),
                code: Some("result-poll-attempts-exhausted".to_owned()),
            }
        );
    }

    #[test]
    fn cancel_proposal_refuses_a_malformed_reference_or_scope_before_any_connection() {
        let id = "00000000-0000-0000-0000-000000000001";
        for reference in ["", " OPS-1", "OPS 1", &"a".repeat(65)] {
            assert_eq!(
                cancel_proposal(
                    crate::DEFAULT_POSTURE,
                    Path::new("/runtime.yaml"),
                    "e",
                    id,
                    reference
                ),
                Err(ReviewRecoveryCliError::OperatorReference),
                "{reference:?}"
            );
        }
        for (config, action, proposal) in [
            ("runtime.yaml", "e", id),
            ("/runtime.yaml", "", id),
            ("/runtime.yaml", "e", "not-a-uuid"),
        ] {
            assert_eq!(
                cancel_proposal(
                    crate::DEFAULT_POSTURE,
                    Path::new(config),
                    action,
                    proposal,
                    "OPS-1042"
                ),
                Err(ReviewRecoveryCliError::Operator)
            );
        }
        assert_eq!(
            map_error(ReviewRecoveryError::OperatorReference),
            ReviewRecoveryCliError::OperatorReference
        );
    }

    #[test]
    fn an_unaudited_recovery_stays_distinct_from_a_refused_one() {
        assert_eq!(
            map_error(ReviewRecoveryError::RecoveryUnaudited),
            ReviewRecoveryCliError::RecoveryUnaudited
        );
    }

    #[test]
    fn a_relative_configuration_or_malformed_scope_is_refused_before_any_connection() {
        for (config, entity, id, version) in [
            (
                "runtime.yaml",
                "e",
                "00000000-0000-0000-0000-000000000001",
                1,
            ),
            (
                "/runtime.yaml",
                "",
                "00000000-0000-0000-0000-000000000001",
                1,
            ),
            ("/runtime.yaml", "e", "not-a-uuid", 1),
            (
                "/runtime.yaml",
                "e",
                "00000000-0000-0000-0000-000000000001",
                0,
            ),
        ] {
            assert_eq!(
                recover(
                    crate::DEFAULT_POSTURE,
                    ReviewRecoveryOperation::Close,
                    Path::new(config),
                    entity,
                    id,
                    version
                ),
                Err(ReviewRecoveryCliError::Operator)
            );
        }
    }
}
