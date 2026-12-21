// SPDX-License-Identifier: Apache-2.0

use super::*;
use crate::membership::lock_function_name;
use crate::model::CompiledMembershipBoundary;

pub(super) type LockKey = (String, Uuid);

#[derive(Default)]
pub(super) struct MembershipLocks(BTreeMap<LockKey, Option<(Uuid, i64)>>);

impl MembershipLocks {
    pub(super) fn collect(
        keys: &mut BTreeSet<LockKey>,
        profile: &str,
        boundary: &CompiledMembershipBoundary,
        key: Option<Uuid>,
    ) {
        if let Some(key) = key {
            keys.insert((
                lock_function_name(profile, &boundary.membership_entity),
                key,
            ));
        }
    }

    pub(super) async fn acquire(
        transaction: &Transaction<'_>,
        keys: BTreeSet<LockKey>,
    ) -> Result<Self, MutationError> {
        let mut answers = BTreeMap::new();
        for (helper, key) in keys {
            let answer = probe_lock(transaction, &helper, key).await?;
            answers.insert((helper, key), answer);
        }
        Ok(Self(answers))
    }

    pub(super) fn allows(
        &self,
        profile: &str,
        boundary: &CompiledMembershipBoundary,
        key: Option<Uuid>,
    ) -> bool {
        self.locked_row(profile, boundary, key).is_some()
    }

    pub(super) fn locked_row(
        &self,
        profile: &str,
        boundary: &CompiledMembershipBoundary,
        key: Option<Uuid>,
    ) -> Option<crate::audit::AuditedMembershipRow> {
        let key = key?;
        let (record_id, record_revision) = self
            .0
            .get(&(
                lock_function_name(profile, &boundary.membership_entity),
                key,
            ))?
            .as_ref()
            .copied()?;
        Some(crate::audit::AuditedMembershipRow {
            record_type: boundary.membership_entity.clone(),
            record_id,
            record_revision,
        })
    }
}

pub(super) async fn probe_lock(
    transaction: &Transaction<'_>,
    helper: &str,
    key: Uuid,
) -> Result<Option<(Uuid, i64)>, MutationError> {
    let row = transaction
        .query_opt(
            &format!(
                "SELECT record_id, record_revision FROM registry_context.{}($1) LIMIT 1",
                quote_identifier(helper)
            ),
            &[&key],
        )
        .await
        .map_err(map_database_error)?;
    match row {
        Some(row) => Ok(Some((
            row.try_get(0).map_err(map_database_error)?,
            row.try_get(1).map_err(map_database_error)?,
        ))),
        None => Ok(None),
    }
}

pub(crate) async fn verify_record_acting_for_held(
    transaction: &Transaction<'_>,
    entity: &CompiledEntity,
    profile: &str,
    party: Uuid,
) -> Result<(), MutationError> {
    let held = crate::postgres::verify_record_acting_for_held(transaction, entity, profile, party)
        .await
        .map_err(map_database_error)?;
    if held {
        Ok(())
    } else {
        Err(MutationError::ActingForNotHeld)
    }
}

pub(crate) async fn verify_target_acting_for_held(
    transaction: &Transaction<'_>,
    profile: &str,
    target_memberships: &BTreeMap<String, Vec<CompiledMembershipBoundary>>,
    party: Uuid,
) -> Result<(), MutationError> {
    let held = crate::postgres::verify_target_acting_for_held(
        transaction,
        profile,
        target_memberships,
        party,
    )
    .await
    .map_err(map_database_error)?;
    if held {
        Ok(())
    } else {
        Err(MutationError::ActingForNotHeld)
    }
}

pub(super) async fn probe(
    transaction: &Transaction<'_>,
    helper: &str,
    key: Uuid,
) -> Result<bool, MutationError> {
    transaction
        .query_one(
            &format!("SELECT registry_context.{}($1)", quote_identifier(helper)),
            &[&key],
        )
        .await
        .map_err(map_database_error)?
        .try_get(0)
        .map_err(map_database_error)
}

pub(crate) async fn probe_action_memberships(
    transaction: &Transaction<'_>,
    profile: &str,
    boundaries: &[CompiledMembershipBoundary],
    record_id: Option<Uuid>,
    snapshot: &Map<String, Value>,
) -> Result<(), MutationError> {
    for boundary in boundaries {
        if !probe_action_membership(
            transaction,
            profile,
            boundary,
            boundary_key(boundary, record_id, snapshot),
        )
        .await?
        {
            return Err(MutationError::MembershipPreconditionFailed);
        }
    }
    Ok(())
}

pub(super) async fn probe_action_membership(
    transaction: &Transaction<'_>,
    profile: &str,
    boundary: &CompiledMembershipBoundary,
    key: Option<Uuid>,
) -> Result<bool, MutationError> {
    let Some(key) = key else {
        return Ok(false);
    };
    probe(
        transaction,
        &crate::membership::target_function_name(profile, &boundary.membership_entity),
        key,
    )
    .await
}

pub(super) fn json_key(value: Option<&Value>) -> Option<Uuid> {
    value
        .and_then(Value::as_str)
        .and_then(|value| Uuid::parse_str(value).ok())
}

/// The membership key one boundary reads from a row. The canonical
/// identifier names the row itself, so its key is the row's own UUID, which
/// a proposed write that has none cannot supply.
pub(super) fn boundary_key(
    boundary: &CompiledMembershipBoundary,
    record_id: Option<Uuid>,
    row: &Map<String, Value>,
) -> Option<Uuid> {
    if boundary.field == crate::membership::CANONICAL_ID {
        record_id
    } else {
        json_key(row.get(&boundary.field))
    }
}

pub(super) fn keys_for_row(
    boundaries: &[CompiledMembershipBoundary],
    record_id: Option<Uuid>,
    row: &Map<String, Value>,
) -> Vec<Option<Uuid>> {
    boundaries
        .iter()
        .map(|boundary| boundary_key(boundary, record_id, row))
        .collect()
}

pub(super) struct RecordMembership<'a> {
    profile: &'a str,
    boundaries: &'a [CompiledMembershipBoundary],
    observed: BTreeMap<Uuid, Vec<Option<Uuid>>>,
    locks: MembershipLocks,
}

impl<'a> RecordMembership<'a> {
    pub(super) async fn prepare(
        transaction: &Transaction<'_>,
        entity: &'a CompiledEntity,
        profile: &'a str,
        items: impl IntoIterator<Item = (Option<&'a str>, MutationBody)>,
    ) -> Result<Option<Self>, MutationError> {
        let boundaries = crate::membership::boundaries(entity, profile);
        if boundaries.is_empty() {
            return Ok(None);
        }
        let mut record_ids = BTreeSet::new();
        let mut keys = BTreeSet::new();
        for (id, body) in items {
            if let Some(id) = id {
                record_ids.insert(Uuid::parse_str(id).map_err(|_| MutationError::InvalidRequest)?);
            }
            for boundary in boundaries {
                match &body {
                    MutationBody::Create(data) => MembershipLocks::collect(
                        &mut keys,
                        profile,
                        boundary,
                        boundary_key(boundary, None, data),
                    ),
                    MutationBody::Patch(operations) => {
                        for operation in operations {
                            if let PatchOperation::Add { path, value }
                            | PatchOperation::Replace { path, value } = operation
                            {
                                if patch_field(path)? == boundary.field {
                                    MembershipLocks::collect(
                                        &mut keys,
                                        profile,
                                        boundary,
                                        json_key(Some(value)),
                                    );
                                }
                            }
                        }
                    }
                    MutationBody::Tombstone => {}
                }
            }
        }
        let mut observed = BTreeMap::new();
        if !record_ids.is_empty() {
            let columns = boundaries
                .iter()
                .map(|boundary| {
                    if boundary.field == crate::membership::CANONICAL_ID {
                        "record_id".to_owned()
                    } else {
                        quote_identifier(&entity.fields[&boundary.field].physical_name)
                    }
                })
                .collect::<Vec<_>>()
                .join(", ");
            let table = quote_identifier(&entity.physical_table);
            let ids = record_ids.into_iter().collect::<Vec<_>>();
            let rows = transaction
                .query(
                    &format!(
                        "SELECT record_id, {columns} FROM registry_data.{table}
                           WHERE record_id = ANY($1::uuid[]) AND record_lifecycle = 'active'"
                    ),
                    &[&ids],
                )
                .await
                .map_err(map_database_error)?;
            for row in rows {
                let current = boundaries
                    .iter()
                    .enumerate()
                    .map(|(index, boundary)| {
                        let key = row.try_get(index + 1).map_err(map_database_error)?;
                        MembershipLocks::collect(&mut keys, profile, boundary, key);
                        Ok(key)
                    })
                    .collect::<Result<Vec<_>, MutationError>>()?;
                observed.insert(row.try_get(0).map_err(map_database_error)?, current);
            }
        }
        Ok(Some(Self {
            profile,
            boundaries,
            observed,
            locks: MembershipLocks::acquire(transaction, keys).await?,
        }))
    }

    pub(super) fn authorize_existing(&self, id: Option<&str>) -> Result<(), MutationError> {
        let id = Uuid::parse_str(id.ok_or(MutationError::InvalidRequest)?)
            .map_err(|_| MutationError::InvalidRequest)?;
        let keys = self
            .observed
            .get(&id)
            .ok_or(MutationError::PreconditionFailed)?;
        if self.allows(keys) {
            Ok(())
        } else {
            Err(MutationError::MembershipPreconditionFailed)
        }
    }

    pub(super) fn verify_locked(&self, current: &CurrentRow) -> Result<(), MutationError> {
        let keys = keys_for_row(self.boundaries, Some(current.record_uuid), &current.data);
        if self.observed.get(&current.record_uuid) != Some(&keys) {
            return Err(MutationError::MembershipKeyDrift);
        }
        if !self.allows(&keys) {
            return Err(MutationError::MembershipPreconditionFailed);
        }
        Ok(())
    }

    pub(super) fn record_batch_write(&mut self, current: &CurrentRow) {
        if let Some(keys) = self.observed.get_mut(&current.record_uuid) {
            *keys = keys_for_row(self.boundaries, Some(current.record_uuid), &current.data);
        }
    }

    pub(super) fn authorize_proposed(
        &self,
        data: &Map<String, Value>,
    ) -> Result<(), MutationError> {
        if self.allows(&keys_for_row(self.boundaries, None, data)) {
            Ok(())
        } else {
            Err(MutationError::MembershipWriteOutsideBoundary)
        }
    }

    fn allows(&self, keys: &[Option<Uuid>]) -> bool {
        self.boundaries
            .iter()
            .zip(keys)
            .all(|(boundary, key)| self.locks.allows(self.profile, boundary, *key))
    }

    pub(super) fn audited_memberships(&self) -> Vec<crate::audit::AuditedMembershipRow> {
        let mut rows = BTreeSet::new();
        for boundary in self.boundaries {
            let helper = lock_function_name(self.profile, &boundary.membership_entity);
            for ((locked_helper, _), locked) in &self.locks.0 {
                if locked_helper == &helper {
                    if let Some((record_id, record_revision)) = *locked {
                        rows.insert(crate::audit::AuditedMembershipRow {
                            record_type: boundary.membership_entity.clone(),
                            record_id,
                            record_revision,
                        });
                    }
                }
            }
        }
        rows.into_iter().collect()
    }
}

/// The records a stored Record or Batch response names, by `recordId`.
pub(super) fn replayed_record_ids(body: &[u8]) -> Result<Vec<Uuid>, MutationError> {
    let value = registry_platform_canonical_json::parse_json_strict(body)
        .map_err(|_| MutationError::Unavailable)?;
    if value.get("results").is_some() {
        return crate::batch_result::results(&value)
            .ok_or(MutationError::Unavailable)?
            .iter()
            .map(|result| {
                crate::batch_result::position(result)
                    .map(|(id, _)| id)
                    .ok_or(MutationError::Unavailable)
            })
            .collect();
    }
    let id = value.pointer("/data/recordId");
    Ok(vec![json_key(id).ok_or(MutationError::Unavailable)?])
}

/// A replay returns a stored write only while the caller still holds the
/// membership each written row needs now. A removed member who resends a
/// key gets the refusal a fresh request would.
///
/// The key comes from the record's latest revision, not the live row: a
/// tombstoned row, or one a create-only profile cannot read back, still has
/// its key there. A revision whose snapshot was erased cannot be rechecked,
/// so its replay is refused.
pub(super) async fn recheck_replayed_membership(
    guarded: &mut crate::postgres::GuardedTransaction<'_>,
    entity: &CompiledEntity,
    profile: &str,
    record_ids: &[Uuid],
) -> Result<(), MutationError> {
    let boundaries = crate::membership::boundaries(entity, profile);
    if boundaries.is_empty() {
        return Ok(());
    }
    let mut snapshots = Vec::with_capacity(record_ids.len());
    for record_id in record_ids {
        let snapshot: Option<String> = guarded
            .transaction()
            .query_opt(
                "SELECT convert_from(snapshot, 'UTF8')
                   FROM registry_internal.registry_revisions
                  WHERE entity_id = $1::text AND record_id = $2::uuid
                  ORDER BY record_revision DESC
                  LIMIT 1",
                &[&entity.id, record_id],
            )
            .await
            .map_err(map_database_error)?
            .map(|row| row.try_get(0))
            .transpose()
            .map_err(map_database_error)?
            .flatten();
        let snapshot: Map<String, Value> = snapshot
            .as_deref()
            .and_then(|text| serde_json::from_str(text).ok())
            .ok_or(MutationError::MembershipPreconditionFailed)?;
        snapshots.push((*record_id, snapshot));
    }
    guarded
        .switch_policy_role(crate::generated_ddl::PolicyRoleKind::Record, profile)
        .await
        .map_err(|_| MutationError::Unavailable)?;
    let probe_result = async {
        for (record_id, snapshot) in &snapshots {
            for (index, key) in keys_for_row(boundaries, Some(*record_id), snapshot)
                .into_iter()
                .enumerate()
            {
                let Some(key) = key else {
                    return Err(MutationError::MembershipPreconditionFailed);
                };
                let helper = crate::membership::function_name(&entity.id, profile, index);
                if !probe(guarded.transaction(), &helper, key).await? {
                    return Err(MutationError::MembershipPreconditionFailed);
                }
            }
        }
        Ok(())
    }
    .await;
    guarded
        .reset_policy_role()
        .await
        .map_err(|_| MutationError::Unavailable)?;
    probe_result
}
