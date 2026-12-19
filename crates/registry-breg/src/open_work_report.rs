// SPDX-License-Identifier: Apache-2.0
//! What a successor activation does to the open submitted Proposals of each
//! changed Proposal Action, as `bregctl plan` and `bregctl apply` report it.
//!
//! The report adds no rule of its own: the blocks come from the count the
//! activation guard uses, and the carried submissions are the ones the same
//! per-submission predicate does not block. The unsettled review requests and
//! the dropped recovery targets come from the counts kept beside it.

use std::collections::BTreeMap;

use serde::Serialize;
use serde_json::Value;
use tokio_postgres::GenericClient;
use uuid::Uuid;

use crate::model::{CompiledAction, CompiledCommitEvidence, CompiledRegistry};
use crate::package::CompiledRegistryMigrationBaseline;
use crate::postgres::ExpectedRegistryIdentity;
use crate::proposal_retention::{
    count_blocks_reading, count_dropped_recovery_targets, count_unsettled_reading, ActivationCarry,
    OpenWorkStatements, ProposalRetentionError, RecordReads, Result,
};

/// The open submitted Proposals of one changed Proposal Action, as one
/// activation would leave them. The Action id is authored configuration and
/// the counts carry no Proposal content.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OpenProposalImpact {
    pub action_id: String,
    /// Submissions the activation carries under the candidate's Action.
    pub carried: u64,
    /// Submissions the activation would newly block `package-changed`.
    pub blocked: u64,
    /// The blocked submissions by detail code.
    pub blocked_by_detail: BTreeMap<String, u64>,
    /// Carried submissions whose frozen Evidence rule names another
    /// configuration revision than the candidate's for the same capability.
    pub evidence_revision_changed: u64,
    /// Carried submissions under an exact review pin the candidate replaces,
    /// whose review request may have been sent with no outcome known yet.
    pub review_requests_unsettled: u64,
    /// Record types the candidate leaves out of a recovery grant on the
    /// Action that open Proposals still store as an input target.
    pub dropped_recovery_targets: Vec<DroppedTarget>,
}

/// One Record type a profile's Get and Cancel grants on an Action no longer
/// name.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DroppedTarget {
    pub profile_id: String,
    pub record_type: String,
    /// Drafts and submissions, blocked ones included, that store it.
    pub open: u64,
}

/// Report every Proposal Action of the candidate whose revision differs from
/// the verified `predecessor`'s, and any other with a submission frozen under
/// another revision than the candidate's, one the candidate's review context
/// schema blocks, or a dropped recovery target. `replaced` is the activation the
/// candidate replaces.
///
/// This reads no target record, so a submission activation blocks
/// `target-changed` counts as carried. A Proposal already blocked
/// `package-changed` is in no count.
pub async fn open_proposal_impacts(
    client: &impl GenericClient,
    candidate: &CompiledRegistry,
    predecessor: Option<&CompiledRegistryMigrationBaseline>,
    replaced: &ExpectedRegistryIdentity,
    statements: &OpenWorkStatements,
) -> Result<Vec<OpenProposalImpact>> {
    open_proposal_impacts_reading(
        client,
        candidate,
        predecessor,
        replaced,
        statements,
        RecordReads::LeftOut,
    )
    .await
}

/// See [`open_proposal_impacts`]. With [`RecordReads::Included`] the caller
/// passes a transaction whose record tables the migration role can read, and
/// a submission whose target moved before the reviewed migrations counts as
/// blocked.
pub(crate) async fn open_proposal_impacts_reading(
    client: &impl GenericClient,
    candidate: &CompiledRegistry,
    predecessor: Option<&CompiledRegistryMigrationBaseline>,
    replaced: &ExpectedRegistryIdentity,
    statements: &OpenWorkStatements,
    reads: RecordReads,
) -> Result<Vec<OpenProposalImpact>> {
    let installed: bool = client
        .query_one(
            "SELECT to_regclass('registry_internal.registry_proposal_submissions') IS NOT NULL",
            &[],
        )
        .await
        .map_err(|_| ProposalRetentionError::Unavailable)?
        .get(0);
    if !installed {
        return Ok(Vec::new());
    }
    let mut blocks =
        count_blocks_reading(client, candidate, predecessor, statements, reads).await?;
    let mut unsettled =
        count_unsettled_reading(client, candidate, predecessor, statements, reads).await?;
    let mut dropped = BTreeMap::<String, Vec<DroppedTarget>>::new();
    if let Some(predecessor) = predecessor {
        for target in count_dropped_recovery_targets(client, candidate, predecessor).await? {
            dropped
                .entry(target.action_id)
                .or_default()
                .push(DroppedTarget {
                    profile_id: target.profile_id,
                    record_type: target.record_type,
                    open: target.open,
                });
        }
    }
    let carries = ActivationCarry::new(candidate, predecessor);
    let mut impacts = Vec::new();
    for action in &candidate.actions().actions {
        if !action.execution.is_proposal() {
            continue;
        }
        let carried =
            carried_evidence(client, &carries, action, statements, replaced, reads).await?;
        let blocked_by_detail = blocks.remove(&action.id).unwrap_or_default();
        let impact = OpenProposalImpact {
            action_id: action.id.clone(),
            carried: carried.iter().map(|(count, _)| count).sum(),
            blocked: blocked_by_detail.values().sum(),
            blocked_by_detail,
            evidence_revision_changed: carried
                .iter()
                .filter(|(_, frozen)| {
                    crate::commit_evidence::configuration_revision_changed(
                        frozen,
                        &action.commit_evidence,
                    )
                })
                .map(|(count, _)| count)
                .sum(),
            review_requests_unsettled: unsettled.remove(&action.id).unwrap_or_default(),
            dropped_recovery_targets: dropped.remove(&action.id).unwrap_or_default(),
        };
        let changed = predecessor.is_some_and(|predecessor| {
            predecessor.actions.actions.iter().any(|before| {
                before.id == action.id && before.definition_revision != action.definition_revision
            })
        });
        if changed
            || impact.carried > 0
            || impact.blocked > 0
            || !impact.dropped_recovery_targets.is_empty()
        {
            impacts.push(impact);
        }
    }
    Ok(impacts)
}

/// The submissions of `action` the activation carries, counted by the
/// Evidence rules they froze.
async fn carried_evidence(
    client: &impl GenericClient,
    carries: &ActivationCarry<'_>,
    action: &CompiledAction,
    statements: &OpenWorkStatements,
    replaced: &ExpectedRegistryIdentity,
    reads: RecordReads,
) -> Result<Vec<(u64, Vec<CompiledCommitEvidence>)>> {
    let replaced_activation = Uuid::parse_str(&replaced.activation_id)
        .map_err(|_| ProposalRetentionError::Unavailable)?;
    let checks = carries
        .checks(action, statements.get(&action.id))?
        .reading(reads);
    client
        .query(
            &format!(
                "SELECT count(*)::bigint,evidence FROM (
                   SELECT p.snapshot#>'{{applicationPreconditions,evidence}}' AS evidence,
                          ({}) AS detail
                     FROM registry_internal.registry_proposal_state s
                     JOIN registry_internal.registry_proposal_submissions p
                       USING(action_id,proposal_id,submission_version)
                    WHERE s.action_id=$1 AND s.state='submitted'
                      AND s.action_revision<>$2
                      AND s.blocked_reason IS DISTINCT FROM 'package-changed') d
                 WHERE detail IS NULL GROUP BY evidence",
                checks.detail_sql(3)
            ),
            &[
                &action.id as &(dyn tokio_postgres::types::ToSql + Sync),
                &action.definition_revision,
            ]
            .into_iter()
            .chain(checks.params(&replaced.package_digest, &replaced_activation))
            .collect::<Vec<_>>(),
        )
        .await
        .map_err(|_| ProposalRetentionError::Unavailable)?
        .into_iter()
        .map(|row| {
            let count = u64::try_from(row.get::<_, i64>(0))
                .map_err(|_| ProposalRetentionError::Unavailable)?;
            let frozen = row
                .get::<_, Option<Value>>(1)
                .map(serde_json::from_value)
                .transpose()
                .map_err(|_| ProposalRetentionError::Unavailable)?
                .unwrap_or_default();
            Ok((count, frozen))
        })
        .collect()
}
