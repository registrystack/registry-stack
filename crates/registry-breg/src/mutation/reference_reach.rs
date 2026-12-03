// SPDX-License-Identifier: Apache-2.0

//! A direct write that sets a reference field must name a record the caller
//! can read now, as an Action's reference targets must. The check reads the
//! referenced row under the caller's own row security for that Record type,
//! inside the write transaction. A record the caller cannot read answers as a
//! missing one does.

use super::*;
use crate::contract::FieldTypeSource;
use crate::generated_ddl::REFERENCE_PROBE_ENTITY_SETTING;

/// The references a body sets: every non-null reference value of a create,
/// and each reference a patch adds or replaces. Unchanged stored references
/// are not rechecked.
pub(super) fn set_references(
    entity: &CompiledEntity,
    body: &MutationBody,
) -> Result<Vec<(String, Uuid)>, MutationError> {
    let target = |field: &str| match entity.fields.get(field).map(|field| &field.field_type) {
        Some(FieldTypeSource::Reference { target, .. }) => Some(target.clone()),
        _ => None,
    };
    let key = |value: &Value| value.as_str().and_then(|value| Uuid::parse_str(value).ok());
    let mut references = Vec::new();
    match body {
        MutationBody::Create(data) => {
            for (field, value) in data {
                if let (Some(target), Some(id)) = (target(field), key(value)) {
                    references.push((target, id));
                }
            }
        }
        MutationBody::Patch(operations) => {
            for operation in operations {
                if let PatchOperation::Add { path, value }
                | PatchOperation::Replace { path, value } = operation
                {
                    if let (Some(target), Some(id)) = (target(&patch_field(path)?), key(value)) {
                        references.push((target, id));
                    }
                }
            }
        }
        MutationBody::Tombstone => {}
    }
    Ok(references)
}

/// Refuse a write naming a record the caller cannot read now. The answer is
/// the one a missing or tombstoned record gets from the reference's foreign
/// key, so the three cannot be told apart. Deduplicate within this item only.
/// Later items must check against the transaction state at their own write.
pub(super) async fn require_readable_references(
    transaction: &Transaction<'_>,
    plan: &MutationPlan,
    claims: &ClaimContext,
    references: &[(String, Uuid)],
) -> Result<(), MutationError> {
    let mut by_target = BTreeMap::<&str, BTreeSet<Uuid>>::new();
    for (target, id) in references {
        by_target.entry(target).or_default().insert(*id);
    }
    for (target, ids) in by_target {
        let table = plan
            .reference_tables
            .get(target)
            .ok_or(MutationError::Unavailable)?;
        let Some(boundaries) = claims.reference_row_boundaries(target) else {
            return Err(MutationError::Conflict);
        };
        let install_context = format!(
            "SELECT set_config('registry.row_boundaries', $1, true),
                    set_config('{REFERENCE_PROBE_ENTITY_SETTING}', $2, true)"
        );
        transaction
            .execute(&install_context, &[&boundaries, &target])
            .await
            .map_err(map_database_error)?;
        let ids = ids.into_iter().collect::<Vec<_>>();
        let readable = transaction
            .query_one(
                &format!(
                    "SELECT count(*) FROM registry_data.{} WHERE record_id = ANY($1)",
                    quote_identifier(table)
                ),
                &[&ids],
            )
            .await
            .map_err(map_database_error)?;
        // Close the probe and restore the written Record type's boundaries
        // before any further work. A SQL failure aborts the transaction.
        transaction
            .execute(&install_context, &[&claims.canonical_row_boundaries(), &""])
            .await
            .map_err(map_database_error)?;
        let readable = readable.try_get::<_, i64>(0).map_err(map_database_error)?;
        if usize::try_from(readable).ok() != Some(ids.len()) {
            return Err(MutationError::Conflict);
        }
    }
    Ok(())
}
