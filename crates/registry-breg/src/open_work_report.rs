// SPDX-License-Identifier: Apache-2.0
//! What an activation does to open work, as `bregctl plan` and
//! `bregctl apply` report it: the open submitted Proposals of each changed
//! Proposal Action, the open import runs, and the events whose answer an
//! activation refuses.
//!
//! The report adds no rule of its own: the blocks come from the count the
//! activation guard uses, and the submissions that continue are the ones the
//! same per-submission predicate does not block. The unsettled review requests
//! and the dropped recovery targets come from the counts kept beside it, and
//! the import runs from the check that blocks them when the activation
//! commits.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Utc};
use serde::Serialize;
use tokio_postgres::GenericClient;
use uuid::Uuid;

use crate::model::{
    record_type_delivery_id, CompiledAction, CompiledActionExecution, CompiledRegistry,
};
use crate::package::CompiledRegistryMigrationBaseline;
use crate::postgres::ExpectedRegistryIdentity;
use crate::proposal_retention::{
    count_blocks_reading, count_dropped_recovery_targets, count_unsettled_reading, ActivationCarry,
    BlockDetail, OpenWorkStatements, ProposalRetentionError, RecordReads, ReplacedPackage, Result,
};

/// The open submitted Proposals of one changed Proposal Action, as one
/// activation would leave them. The Action id is authored configuration and
/// the counts carry no Proposal content.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OpenProposalImpact {
    pub action_id: String,
    /// Whether the package leaves nobody who can start the Action. Rebase needs
    /// Start, so its requester can only cancel a Proposal blocked on it.
    pub closed_to_new_work: bool,
    /// Submissions frozen under another revision of the Action that continue
    /// under the candidate's.
    pub continues: u64,
    /// Submissions the activation would newly block `package-changed`.
    pub blocked: u64,
    /// When the oldest blocked submission was submitted.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub oldest_blocked_at: Option<DateTime<Utc>>,
    /// The blocked submissions by detail code.
    pub blocked_by_detail: BTreeMap<String, u64>,
    /// Submissions `blocked` leaves out that change a Record of a type a
    /// reviewed migration of the package rewrites. Activation blocks those
    /// whose own Record the migration rewrote, which only running it tells, so
    /// this is an upper bound.
    pub may_be_blocked: u64,
    /// `may_be_blocked` by each Record type the migration rewrites. A
    /// submission that changes Records of two such types counts under both.
    pub may_be_blocked_by_record_type: BTreeMap<String, u64>,
    /// Continuing submissions under an exact review pin the candidate
    /// replaces, whose review request may have been sent with no outcome known
    /// yet.
    pub review_requests_unsettled: u64,
    /// Open Proposals, drafts included, that hold an additional form entry the
    /// candidate asks for in another form. They continue, and the entry shows
    /// as `contractChanged` with no content.
    pub additional_forms_changed: u64,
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

/// The open import runs, as one activation would leave them.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OpenImportRunImpact {
    pub continues: u64,
    /// Runs whose Record type or access profile the activation changes a rule
    /// of, or removes, and every patch run.
    pub blocked: u64,
    /// When the oldest blocked run was opened.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub oldest_blocked_at: Option<DateTime<Utc>>,
}

/// The events of one `url` hook that can answer with a change, captured under
/// the active activation. BReg refuses an answer that arrives after the next
/// one, also after a replay, so somebody makes that change again. The id is
/// authored configuration.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OpenHookAnswers {
    pub compiled_delivery_id: String,
    /// Events that are pending or leased. They end by themselves while the
    /// registry serves.
    pub unfinished: u64,
    /// Dead letters that a replay can still send. An operator replays the ones
    /// that matter before the activation and leaves the others.
    pub dead_lettered: u64,
}

/// The events that end by themselves and whose answer an activation refuses.
#[must_use]
pub fn unfinished_hook_answers(answers: &[OpenHookAnswers]) -> u64 {
    answers.iter().map(|hook| hook.unfinished).sum()
}

/// Reads [`OpenHookAnswers`] for each hook that has any. `active` names the
/// hooks that declare a principal, and only those can answer with a change.
/// Without it every `url` hook counts. A successor runs a local hook itself, so
/// its answer stands.
pub(crate) async fn read_open_hook_answers(
    client: &impl GenericClient,
    active_activation_id: &str,
    active: Option<&CompiledRegistryMigrationBaseline>,
) -> std::result::Result<Vec<OpenHookAnswers>, tokio_postgres::Error> {
    let proposing: Option<Vec<String>> = active.map(|active| {
        active
            .entities
            .iter()
            .flat_map(|(record_type, entity)| {
                entity
                    .hooks
                    .iter()
                    .filter(|(_, hook)| hook.principal.is_some())
                    .map(|(hook, _)| record_type_delivery_id(record_type, hook))
            })
            .collect()
    });
    let rows = client
        .query(
            "SELECT delivery.compiled_delivery_id,
                    pg_catalog.count(*) FILTER (WHERE state.state <> 'dead-lettered'),
                    pg_catalog.count(*) FILTER (WHERE state.state = 'dead-lettered')
               FROM registry_internal.registry_webhook_deliveries AS delivery
               JOIN registry_internal.registry_webhook_delivery_state AS state
                 ON state.event_id = delivery.event_id
                AND state.compiled_delivery_id = delivery.compiled_delivery_id
               JOIN registry_internal.registry_outbox AS outbox
                 ON outbox.event_id = delivery.event_id
              WHERE delivery.handler_kind = 'url'
                AND delivery.package_revision = $1
                AND ($2::text[] IS NULL OR delivery.compiled_delivery_id = ANY($2))
                AND (state.state IN ('pending', 'leased')
                     OR (state.state = 'dead-lettered'
                         AND delivery.operator_replay
                         AND outbox.payload IS NOT NULL
                         AND outbox.payload_expires_at > transaction_timestamp()))
              GROUP BY delivery.compiled_delivery_id
              ORDER BY delivery.compiled_delivery_id",
            &[&active_activation_id, &proposing],
        )
        .await?;
    rows.iter()
        .map(|row| {
            Ok(OpenHookAnswers {
                compiled_delivery_id: row.try_get(0)?,
                unfinished: row.try_get::<_, i64>(1)?.unsigned_abs(),
                dead_lettered: row.try_get::<_, i64>(2)?.unsigned_abs(),
            })
        })
        .collect()
}

/// The open work an activation did block, as `bregctl apply` reports it and the
/// audit entry of the activation records it.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BlockedOpenWork {
    /// The Proposals newly blocked, by detail code.
    pub proposals: BTreeMap<String, u64>,
    pub import_runs: usize,
}

/// Open work an activation would block because of what the package changes,
/// which is what `--accept-blocked` accepts. It counts every submission the
/// package's own migration may block, so it is an upper bound.
///
/// A submission whose target Record was edited after Submit is left out. A
/// plan reads no Record, so it cannot count one, and Apply refuses to write at
/// a moved target with or without the block.
#[must_use]
pub fn blocked_open_work(proposals: &[OpenProposalImpact], runs: &OpenImportRunImpact) -> u64 {
    blocked_by_reason(proposals).values().sum::<u64>() + may_be_blocked(proposals) + runs.blocked
}

fn may_be_blocked(proposals: &[OpenProposalImpact]) -> u64 {
    proposals.iter().map(|impact| impact.may_be_blocked).sum()
}

/// An activation refused because it would block more open work than the
/// operator accepted.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OpenWorkBlocked {
    /// The count `--accept-blocked` accepted.
    pub accepted: u64,
    /// The submissions the package blocks, by detail code.
    pub proposals: BTreeMap<String, u64>,
    /// The submissions the package's own migration may block.
    pub proposals_that_may_be_blocked: u64,
    /// The import runs the package blocks.
    pub import_runs: u64,
}

impl OpenWorkBlocked {
    /// The refusal of an activation that accepts `accepted` blocks, when it
    /// finds more.
    pub(crate) fn check(
        accepted: u64,
        proposals: &[OpenProposalImpact],
        runs: &OpenImportRunImpact,
    ) -> Option<Self> {
        (blocked_open_work(proposals, runs) > accepted).then(|| Self {
            accepted,
            proposals: blocked_by_reason(proposals),
            proposals_that_may_be_blocked: may_be_blocked(proposals),
            import_runs: runs.blocked,
        })
    }

    /// The count to accept, as [`blocked_open_work`] answers it.
    #[must_use]
    pub fn blocked(&self) -> u64 {
        self.proposals.values().sum::<u64>() + self.proposals_that_may_be_blocked + self.import_runs
    }
}

impl std::fmt::Display for OpenWorkBlocked {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut items = self
            .proposals
            .iter()
            .map(|(detail, count)| format!("{count} Proposal(s) `{detail}`"))
            .collect::<Vec<_>>();
        if self.import_runs > 0 {
            items.push(format!("{} import run(s)", self.import_runs));
        }
        let mut up_to = "";
        if self.proposals_that_may_be_blocked > 0 {
            up_to = "up to ";
            items.push(format!(
                "up to {} Proposal(s) whose Record a migration of this package rewrites",
                self.proposals_that_may_be_blocked
            ));
        }
        write!(
            formatter,
            "this package would block {up_to}{} item(s) of open work ({}) and --accept-blocked accepts {}, so nothing was changed",
            self.blocked(),
            items.join(", "),
            self.accepted
        )
    }
}

/// The submissions the package blocks for certain, by detail code.
#[must_use]
pub fn blocked_by_reason(proposals: &[OpenProposalImpact]) -> BTreeMap<String, u64> {
    let mut reasons = BTreeMap::new();
    for (detail, count) in proposals
        .iter()
        .flat_map(|impact| &impact.blocked_by_detail)
        .filter(|(detail, _)| detail.as_str() != BlockDetail::TargetChanged.code())
    {
        *reasons.entry(detail.clone()).or_default() += count;
    }
    reasons
}

/// Report every Proposal Action of the candidate whose revision differs from
/// the verified `predecessor`'s, and any other with a submission frozen under
/// another revision than the candidate's, one the candidate's review context
/// schema blocks, a changed additional form, or a dropped recovery target.
/// `replaced` is the activation the candidate replaces.
///
/// This reads no target record, so a submission activation blocks
/// `target-changed` counts as continuing. A Proposal already blocked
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
        predecessor.map(ReplacedPackage::from),
        replaced,
        statements,
        RecordReads::LeftOut,
        &BTreeSet::new(),
    )
    .await
}

/// See [`open_proposal_impacts`]. With [`RecordReads::Included`] the caller
/// passes a transaction whose record tables the migration role can read, and
/// a submission carried from another revision whose target moved before the
/// reviewed migrations counts as blocked. `rewritten` names the Record types
/// those migrations rewrite.
pub(crate) async fn open_proposal_impacts_reading(
    client: &impl GenericClient,
    candidate: &CompiledRegistry,
    predecessor: Option<ReplacedPackage<'_>>,
    replaced: &ExpectedRegistryIdentity,
    statements: &OpenWorkStatements,
    reads: RecordReads,
    rewritten: &BTreeSet<String>,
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
        for target in count_dropped_recovery_targets(client, candidate, predecessor.model).await? {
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
        let before = predecessor.and_then(|predecessor| {
            predecessor
                .model
                .actions
                .actions
                .iter()
                .find(|before| before.id == action.id)
        });
        let counts = count_submissions(
            client, &carries, action, statements, replaced, reads, rewritten,
        )
        .await?;
        let blocked_by_detail = blocks.remove(&action.id).unwrap_or_default();
        let impact = OpenProposalImpact {
            action_id: action.id.clone(),
            closed_to_new_work: action.permissions.is_empty(),
            continues: counts.continues,
            blocked: blocked_by_detail.values().sum(),
            oldest_blocked_at: counts.oldest_blocked_at,
            blocked_by_detail,
            may_be_blocked: counts.may_be_blocked,
            may_be_blocked_by_record_type: counts.may_be_blocked_by_record_type,
            review_requests_unsettled: unsettled.remove(&action.id).unwrap_or_default(),
            additional_forms_changed: match before {
                Some(before) => count_changed_forms(client, before, action).await?,
                None => 0,
            },
            dropped_recovery_targets: dropped.remove(&action.id).unwrap_or_default(),
        };
        let changed =
            before.is_some_and(|before| before.definition_revision != action.definition_revision);
        if changed
            || impact.continues > 0
            || impact.blocked > 0
            || impact.may_be_blocked > 0
            || impact.additional_forms_changed > 0
            || !impact.dropped_recovery_targets.is_empty()
        {
            impacts.push(impact);
        }
    }
    Ok(impacts)
}

struct SubmissionCounts {
    continues: u64,
    may_be_blocked: u64,
    may_be_blocked_by_record_type: BTreeMap<String, u64>,
    oldest_blocked_at: Option<DateTime<Utc>>,
}

/// The submissions of `action` frozen under another revision that continue,
/// those under any revision a rewrite of the `rewritten` types can still
/// block, and when the oldest submission the activation blocks was submitted.
async fn count_submissions(
    client: &impl GenericClient,
    carries: &ActivationCarry<'_>,
    action: &CompiledAction,
    statements: &OpenWorkStatements,
    replaced: &ExpectedRegistryIdentity,
    reads: RecordReads,
    rewritten: &BTreeSet<String>,
) -> Result<SubmissionCounts> {
    let replaced_activation = Uuid::parse_str(&replaced.activation_id)
        .map_err(|_| ProposalRetentionError::Unavailable)?;
    let checks = carries
        .checks(action, statements.get(&action.id))?
        .reading(reads);
    let detail = checks.detail_sql(3);
    let checks = checks.assuming_rewritten(rewritten);
    let submissions = format!(
        "SELECT ({detail}) AS detail,({assumed}) AS assumed,
                s.action_revision,p.created_at,
                p.action_id,p.proposal_id,p.submission_version
           FROM registry_internal.registry_proposal_state s
           JOIN registry_internal.registry_proposal_submissions p
             USING(action_id,proposal_id,submission_version)
          WHERE s.action_id=$1 AND s.state='submitted'
            AND s.blocked_reason IS DISTINCT FROM 'package-changed'",
        assumed = checks.detail_sql(3),
    );
    let may_be_blocked = format!(
        "detail IS NULL AND assumed='{}'",
        BlockDetail::TargetChanged.code()
    );
    let params = [
        &action.id as &(dyn tokio_postgres::types::ToSql + Sync),
        &action.definition_revision,
    ]
    .into_iter()
    .chain(checks.params(&replaced.package_digest, &replaced_activation))
    .collect::<Vec<_>>();
    let count = |row: &tokio_postgres::Row, index| {
        u64::try_from(row.get::<_, i64>(index)).map_err(|_| ProposalRetentionError::Unavailable)
    };
    let row = client
        .query_one(
            &format!(
                "SELECT count(*) FILTER (WHERE detail IS NULL AND action_revision<>$2)::bigint,
                        min(created_at) FILTER (WHERE detail IS NOT NULL),
                        count(*) FILTER (WHERE {may_be_blocked})::bigint
                   FROM ({submissions}) d"
            ),
            &params,
        )
        .await
        .map_err(|_| ProposalRetentionError::Unavailable)?;
    let mut counts = SubmissionCounts {
        continues: count(&row, 0)?,
        may_be_blocked: count(&row, 2)?,
        may_be_blocked_by_record_type: BTreeMap::new(),
        oldest_blocked_at: row.get(1),
    };
    if counts.may_be_blocked > 0 {
        let types = rewritten.iter().cloned().collect::<Vec<_>>();
        let types_parameter = params.len() + 1;
        let rows = client
            .query(
                &format!(
                    "SELECT t.target_entity_id,
                            count(DISTINCT (t.proposal_id,t.submission_version))::bigint
                       FROM ({submissions}) d
                       JOIN registry_internal.registry_proposal_targets t
                         USING(action_id,proposal_id,submission_version)
                      WHERE {may_be_blocked}
                        AND t.operation='patch'
                        AND t.target_entity_id=ANY(${types_parameter}::text[])
                      GROUP BY t.target_entity_id"
                ),
                &params
                    .into_iter()
                    .chain([&types as &(dyn tokio_postgres::types::ToSql + Sync)])
                    .collect::<Vec<_>>(),
            )
            .await
            // new-code: allow(discarded-cause): every query of this report gives this one refusal
            .map_err(|_| ProposalRetentionError::Unavailable)?;
        for row in &rows {
            counts
                .may_be_blocked_by_record_type
                .insert(row.get(0), count(row, 1)?);
        }
    }
    Ok(counts)
}

/// The open Proposals of `candidate` that hold an entry of an additional form
/// this activation changes or removes. An entry an earlier activation already
/// left behind is not counted again.
async fn count_changed_forms(
    client: &impl GenericClient,
    predecessor: &CompiledAction,
    candidate: &CompiledAction,
) -> Result<u64> {
    let digests = |action: &CompiledAction| -> BTreeMap<String, String> {
        let CompiledActionExecution::Proposal { proposal } = &action.execution else {
            return BTreeMap::new();
        };
        proposal
            .additional_forms
            .iter()
            .map(|(id, form)| {
                let digest = crate::mutation::additional_form_digest(&action.id, id, form);
                (id.clone(), digest)
            })
            .collect()
    };
    let after = digests(candidate);
    let (form_ids, form_digests): (Vec<_>, Vec<_>) = digests(predecessor)
        .into_iter()
        .filter(|(id, digest)| after.get(id) != Some(digest))
        .unzip();
    if form_ids.is_empty() {
        return Ok(0);
    }
    // An earlier release may have left the database without the table.
    let installed: bool = client
        .query_one(
            "SELECT to_regclass('registry_internal.registry_proposal_form_entries') IS NOT NULL",
            &[],
        )
        .await
        .map_err(|_| ProposalRetentionError::Unavailable)?
        .get(0);
    if !installed {
        return Ok(0);
    }
    let row = client
        .query_one(
            "SELECT count(*)::bigint
               FROM registry_internal.registry_proposal_state s
              WHERE s.action_id=$1 AND s.state IN ('draft','submitted')
                AND EXISTS (
                    SELECT 1
                      FROM registry_internal.registry_proposal_form_entries f
                      JOIN unnest($2::text[],$3::text[]) AS changed(form_id,contract_digest)
                        USING(form_id,contract_digest)
                     WHERE f.action_id=s.action_id AND f.proposal_id=s.proposal_id
                       AND f.submission_version=s.submission_version
                       AND f.detail_erased_at IS NULL)",
            &[&candidate.id, &form_ids, &form_digests],
        )
        .await
        .map_err(|_| ProposalRetentionError::Unavailable)?;
    u64::try_from(row.get::<_, i64>(0)).map_err(|_| ProposalRetentionError::Unavailable)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn impact(blocked: &[(&str, u64)]) -> OpenProposalImpact {
        OpenProposalImpact {
            action_id: "correct-name".to_owned(),
            closed_to_new_work: false,
            continues: 4,
            blocked: blocked.iter().map(|(_, count)| count).sum(),
            oldest_blocked_at: None,
            blocked_by_detail: blocked
                .iter()
                .map(|(detail, count)| ((*detail).to_owned(), *count))
                .collect(),
            review_requests_unsettled: 0,
            may_be_blocked: 0,
            may_be_blocked_by_record_type: BTreeMap::new(),
            additional_forms_changed: 2,
            dropped_recovery_targets: Vec::new(),
        }
    }

    #[test]
    fn the_accepted_count_is_what_the_package_blocks() {
        let proposals = [
            impact(&[("shape-changed", 2), ("target-changed", 5)]),
            impact(&[("evidence-changed", 1), ("shape-changed", 1)]),
        ];
        let runs = OpenImportRunImpact {
            continues: 7,
            blocked: 3,
            oldest_blocked_at: None,
        };
        assert_eq!(
            blocked_by_reason(&proposals),
            BTreeMap::from([
                ("evidence-changed".to_owned(), 1),
                ("shape-changed".to_owned(), 3),
            ]),
            "a moved target Record is not this package's doing"
        );
        assert_eq!(blocked_open_work(&proposals, &runs), 7);
        assert_eq!(blocked_open_work(&[], &OpenImportRunImpact::default()), 0);
        assert_eq!(OpenWorkBlocked::check(7, &proposals, &runs), None);
        let refused = OpenWorkBlocked::check(6, &proposals, &runs).expect("one more than accepted");
        assert_eq!(refused.blocked(), 7);
        assert_eq!(
            refused.to_string(),
            "this package would block 7 item(s) of open work (1 Proposal(s) `evidence-changed`, 3 Proposal(s) `shape-changed`, 3 import run(s)) and --accept-blocked accepts 6, so nothing was changed"
        );
    }

    #[test]
    fn the_accepted_count_includes_what_a_migration_of_the_package_may_block() {
        let mut proposals = [impact(&[("shape-changed", 1)]), impact(&[])];
        proposals[1].may_be_blocked = 2;
        let runs = OpenImportRunImpact::default();
        assert_eq!(blocked_open_work(&proposals, &runs), 3);
        assert_eq!(OpenWorkBlocked::check(3, &proposals, &runs), None);
        let refused = OpenWorkBlocked::check(1, &proposals, &runs).expect("two more than accepted");
        assert_eq!(refused.blocked(), 3);
        assert_eq!(
            refused.to_string(),
            "this package would block up to 3 item(s) of open work (1 Proposal(s) `shape-changed`, up to 2 Proposal(s) whose Record a migration of this package rewrites) and --accept-blocked accepts 1, so nothing was changed"
        );
    }
}
