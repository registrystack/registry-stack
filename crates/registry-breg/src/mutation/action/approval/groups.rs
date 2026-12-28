// SPDX-License-Identifier: Apache-2.0
//! The authority verifies the final answers. BReg pins the signed decision
//! to its own role contract and checks the full live relationship on commit.

use super::*;
use crate::contract::ApprovalAnswerGroupSource;
use registry_review_protocol::{ReviewContext, ReviewGroupSnapshot, ReviewGroupWork, ReviewMember};

#[derive(Eq, PartialEq)]
pub(super) struct Membership {
    relationship: String,
    entries: Vec<ReviewMember>,
}

pub(super) fn members(
    context: &ReviewContext,
    display: &Value,
    policy: &PolicyBinding,
    required: &BTreeSet<String>,
    groups: &BTreeMap<String, ApprovalAnswerGroupSource>,
) -> Result<Vec<Membership>, MutationError> {
    let ReviewContext::Submitted { snapshot } = context else {
        return Err(MutationError::PreconditionFailed);
    };
    // This also checks the cross-role proof identities, nonempty sets,
    // positive versions, strict UUID order and singleton cardinality.
    let group = ReviewGroupSnapshot::read(snapshot)
        .map_err(|_invalid_group_proof| MutationError::PreconditionFailed)?;
    let ReviewGroupWork::Decision { answers } = group.work else {
        return Err(MutationError::PreconditionFailed);
    };
    if &group.display != display
        || &group.decision_policy != policy
        || !answers.keys().eq(required.iter())
    {
        return Err(MutationError::PreconditionFailed);
    }
    let mut sets = Vec::new();
    for (role, bound) in answers {
        match (groups.get(&role), bound.relationship) {
            (None, None) => {}
            (Some(expected), Some(relationship))
                if relationship == expected.relationship
                    && bound.entries.len() <= expected.maximum_items.get() as usize =>
            {
                let entries = bound
                    .entries
                    .into_iter()
                    .map(|entry| entry.item.ok_or(MutationError::PreconditionFailed))
                    .collect::<Result<_, _>>()?;
                sets.push(Membership {
                    relationship,
                    entries,
                });
            }
            _ => return Err(MutationError::PreconditionFailed),
        }
    }
    if sets.len() != groups.len() {
        return Err(MutationError::PreconditionFailed);
    }
    Ok(sets)
}

impl Membership {
    fn matches(&self, current: &[(Option<Uuid>, Option<i64>)]) -> bool {
        self.entries.len() == current.len()
            && self
                .entries
                .iter()
                .zip(current)
                .all(|(item, (id, version))| {
                    *id == Some(item.key)
                        && version.and_then(|v| u64::try_from(v).ok()) == Some(item.version)
                })
    }

    async fn recheck(
        &self,
        transaction: &Transaction<'_>,
        registry: &CompiledRegistry,
        subject: &SubjectBinding,
    ) -> Result<(), MutationError> {
        let entities = registry.entities();
        let path = entities
            .get(&subject.subject_type)
            .and_then(|root| root.read_paths.get(&self.relationship))
            .ok_or(MutationError::Unavailable)?;
        let edge = entities
            .get(&path.through)
            .ok_or(MutationError::Unavailable)?;
        let target = entities.get(&path.to).ok_or(MutationError::Unavailable)?;
        let column = |id: &str| {
            edge.fields
                .get(id)
                .filter(|field| valid_physical_identifier(&field.physical_name))
                .map(|field| quote_identifier(&field.physical_name))
                .ok_or(MutationError::Unavailable)
        };
        if !valid_physical_identifier(&edge.physical_table)
            || !valid_physical_identifier(&target.physical_table)
        {
            return Err(MutationError::Unavailable);
        }
        crate::postgres::install_read_path_context(transaction, &path.id, &subject.id)
            .await
            .map_err(|_| MutationError::Unavailable)?;
        // Keep duplicate links and unresolved targets visible to the
        // comparison. One extra row is enough to reject an enlarged set.
        let sql = format!(
            "SELECT member.record_id, member.record_revision
               FROM registry_data.{} AS edge
               LEFT JOIN registry_data.{} AS member
                 ON member.record_id = edge.{} AND member.record_lifecycle = 'active'
              WHERE edge.{} = $1::text::uuid AND edge.record_lifecycle = 'active'
              ORDER BY member.record_id LIMIT $2",
            quote_identifier(&edge.physical_table),
            quote_identifier(&target.physical_table),
            column(&path.target_ref)?,
            column(&path.source_ref)?,
        );
        let limit = self.entries.len() as i64 + 1;
        let rows = transaction
            .query(&sql, &[&subject.id, &limit])
            .await
            .map_err(map_database_error)?;
        let members = rows
            .iter()
            .map(|row| Ok((row.try_get(0)?, row.try_get(1)?)))
            .collect::<Result<Vec<_>, tokio_postgres::Error>>()
            .map_err(|_| MutationError::Unavailable)?;
        if !self.matches(&members) {
            return Err(MutationError::PreconditionFailed);
        }
        Ok(())
    }
}

impl Decision {
    pub(in super::super) async fn verify_membership(
        &self,
        transaction: &mut GuardedTransaction<'_>,
        registry: &CompiledRegistry,
        profile: &str,
    ) -> Result<(), MutationError> {
        if self.expected.membership.is_empty() {
            return Ok(());
        }
        transaction
            .switch_policy_role(crate::generated_ddl::PolicyRoleKind::Record, profile)
            .await
            .map_err(|_role_switch_failed| MutationError::Unavailable)?;
        let tx = transaction.transaction();
        let outcome = async {
            for set in &self.expected.membership {
                set.recheck(tx, registry, &self.expected.accepted.subject)
                    .await?;
            }
            tx.execute(
                "SELECT set_config('registry.read_path_id', '', true),
                        set_config('registry.read_path_root_id', '', true)",
                &[],
            )
            .await
            .map_err(map_database_error)?;
            Ok(())
        }
        .await;
        transaction
            .leave_policy_role(outcome, MutationError::Unavailable)
            .await
    }
}

#[cfg(test)]
mod tests;
