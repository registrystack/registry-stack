// SPDX-License-Identifier: Apache-2.0
//! The one gate on a frozen submission under the active activation.
use crate::model::{CompiledAction, CompiledActionExecution};
use crate::mutation::MutationError;
use crate::postgres::ExpectedRegistryIdentity;
use tokio_postgres::GenericClient;
use uuid::Uuid;

/// How the active Action admits a frozen submission.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum SubmissionAdmission {
    /// The submission was frozen under the active Action's revision.
    SameRevision,
    /// The active activation carried the submission across a changed
    /// Action: Apply evaluates its frozen rules, never the active Action's.
    Carried,
}

/// Apply, Retry and the automatic worker admit a frozen submission only
/// when it is not blocked, and then by revision equality first, else by a
/// ledger row of the active activation; `None` refuses it. One read: the
/// row condition is the one the row-level policies apply.
pub(crate) async fn submission_admission(
    client: &impl GenericClient,
    expected: &ExpectedRegistryIdentity,
    action: &CompiledAction,
    id: Uuid,
    frozen: &crate::proposal_workflow::ProposalSnapshot,
) -> Result<Option<SubmissionAdmission>, MutationError> {
    let CompiledActionExecution::Proposal { proposal } = &action.execution else {
        return Ok(None);
    };
    let current_grant = proposal
        .system_apply_grant
        .as_ref()
        .map(|grant| grant.revision.as_str());
    let activation =
        Uuid::parse_str(&expected.activation_id).map_err(|_| MutationError::Unavailable)?;
    let version = i64::from(frozen.version().get());
    let carried = crate::generated_ddl::carried_submission_sql(
        "$5",
        "c.current_system_grant_revision IS NOT DISTINCT FROM $6",
    );
    let row = client
        .query_opt(
            &format!(
                "SELECT p_state.blocked_reason IS NULL, {carried}
                   FROM registry_internal.registry_proposal_state p_state
                   JOIN registry_internal.registry_proposal_submissions p_frozen
                     ON p_frozen.action_id=p_state.action_id AND p_frozen.proposal_id=p_state.proposal_id
                    AND p_frozen.submission_version=p_state.submission_version
                   JOIN registry_internal.registry_state active ON active.singleton
                  WHERE p_state.action_id=$1 AND p_state.proposal_id=$2
                    AND p_state.submission_version=$3
                    AND p_frozen.effect_digest=$4 AND p_state.action_revision=$7
                    AND active.active_package_digest=$8 AND active.active_activation_id=$9"
            ),
            &[
                &action.id,
                &id,
                &version,
                &frozen.effect_digest().as_str(),
                &action.definition_revision,
                &current_grant,
                &frozen.contract_fingerprint().as_str(),
                &expected.package_digest,
                &activation,
            ],
        )
        .await
        .map_err(|_| MutationError::Unavailable)?;
    let Some(row) = row else {
        return Ok(None);
    };
    if !row.get::<_, bool>(0) {
        return Ok(None);
    }
    if frozen.contract_fingerprint().as_str() == action.definition_revision {
        return Ok(Some(SubmissionAdmission::SameRevision));
    }
    Ok(row
        .get::<_, bool>(1)
        .then_some(SubmissionAdmission::Carried))
}
