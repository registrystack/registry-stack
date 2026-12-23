// SPDX-License-Identifier: Apache-2.0

use super::*;
use crate::membership::{lock_function_name, within_lock_function_name};
use crate::model::CompiledMembershipBoundary;

pub(super) type LockKey = (String, Uuid);

fn lock_helper(profile: &str, boundary: &CompiledMembershipBoundary) -> String {
    if boundary.is_within() {
        within_lock_function_name(profile, &boundary.membership_entity)
    } else {
        lock_function_name(profile, &boundary.membership_entity)
    }
}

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
            keys.insert((lock_helper(profile, boundary), key));
        }
    }

    pub(super) fn collect_many(
        keys: &mut BTreeSet<LockKey>,
        profile: &str,
        boundary: &CompiledMembershipBoundary,
        field_keys: &[Option<Uuid>],
    ) {
        for key in field_keys {
            Self::collect(keys, profile, boundary, *key);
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

    pub(super) fn allows_any(
        &self,
        profile: &str,
        boundary: &CompiledMembershipBoundary,
        field_keys: &[Option<Uuid>],
    ) -> bool {
        self.locked_row_any(profile, boundary, field_keys).is_some()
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
            .get(&(lock_helper(profile, boundary), key))?
            .as_ref()
            .copied()?;
        Some(crate::audit::AuditedMembershipRow {
            record_type: boundary.membership_entity.clone(),
            record_id,
            record_revision,
        })
    }

    pub(super) fn locked_row_any(
        &self,
        profile: &str,
        boundary: &CompiledMembershipBoundary,
        field_keys: &[Option<Uuid>],
    ) -> Option<crate::audit::AuditedMembershipRow> {
        field_keys
            .iter()
            .find_map(|key| self.locked_row(profile, boundary, *key))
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

pub(crate) async fn probe_within_keys(
    transaction: &Transaction<'_>,
    helper: &str,
    keys: &[Uuid],
) -> Result<bool, MutationError> {
    if keys.is_empty() {
        return Ok(false);
    }
    transaction
        .query_one(
            &format!(
                "SELECT EXISTS (SELECT 1 FROM registry_context.{}() AS r(node) WHERE r.node = ANY($1::uuid[]))",
                quote_identifier(helper)
            ),
            &[&keys],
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
        if boundary.is_within() {
            let keys: Vec<Uuid> = boundary
                .target_fields()
                .into_iter()
                .filter_map(|field_id| {
                    if field_id == crate::membership::CANONICAL_ID {
                        record_id
                    } else {
                        json_key(snapshot.get(field_id))
                    }
                })
                .collect();
            let helper = crate::membership::within_target_function_name(
                profile,
                &boundary.membership_entity,
            );
            if !probe_within_keys(transaction, &helper, &keys).await? {
                return Err(MutationError::MembershipPreconditionFailed);
            }
            continue;
        }
        if !probe_action_membership(
            transaction,
            profile,
            boundary,
            boundary_keys(boundary, record_id, snapshot)
                .into_iter()
                .next()
                .flatten(),
        )
        .await?
        {
            return Err(MutationError::MembershipPreconditionFailed);
        }
    }
    Ok(())
}

/// Whether an Action may leave a row as `after`, tested without locks for a
/// dry run. `base` is the row before the write, or `None` for a create. Every
/// `within` field the write changes must lie in reach before and after.
pub(crate) async fn action_write_stays_in_reach(
    transaction: &Transaction<'_>,
    profile: &str,
    boundaries: &[CompiledMembershipBoundary],
    record_id: Option<Uuid>,
    base: Option<&Map<String, Value>>,
    after: &Map<String, Value>,
) -> Result<bool, MutationError> {
    match probe_action_memberships(transaction, profile, boundaries, record_id, after).await {
        Ok(()) => {}
        Err(MutationError::MembershipPreconditionFailed) => return Ok(false),
        Err(error) => return Err(error),
    }
    let Some(base) = base else {
        return Ok(true);
    };
    for boundary in boundaries.iter().filter(|boundary| boundary.is_within()) {
        let before = boundary_keys(boundary, record_id, base);
        let after = boundary_keys(boundary, record_id, after);
        for (before, after) in before.into_iter().zip(after) {
            if before == after {
                continue;
            }
            let Some(after) = after else {
                return Ok(false);
            };
            for key in before.into_iter().chain([after]) {
                if !probe_action_membership(transaction, profile, boundary, Some(key)).await? {
                    return Ok(false);
                }
            }
        }
    }
    Ok(true)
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
    if boundary.is_within() {
        let helper =
            crate::membership::within_target_function_name(profile, &boundary.membership_entity);
        return probe_within_keys(transaction, &helper, &[key]).await;
    }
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

/// The membership keys one boundary reads from a row (one entry per target field).
pub(super) fn boundary_keys(
    boundary: &CompiledMembershipBoundary,
    record_id: Option<Uuid>,
    row: &Map<String, Value>,
) -> Vec<Option<Uuid>> {
    boundary
        .target_fields()
        .into_iter()
        .map(|field_id| {
            if field_id == crate::membership::CANONICAL_ID {
                record_id
            } else {
                json_key(row.get(field_id))
            }
        })
        .collect()
}

pub(super) fn keys_for_row(
    boundaries: &[CompiledMembershipBoundary],
    record_id: Option<Uuid>,
    row: &Map<String, Value>,
) -> Vec<Vec<Option<Uuid>>> {
    boundaries
        .iter()
        .map(|boundary| boundary_keys(boundary, record_id, row))
        .collect()
}

pub(super) struct RecordMembership<'a> {
    profile: &'a str,
    boundaries: &'a [CompiledMembershipBoundary],
    observed: BTreeMap<Uuid, Vec<Vec<Option<Uuid>>>>,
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
                let target_fields = boundary.target_fields();
                match &body {
                    MutationBody::Create(data) => MembershipLocks::collect_many(
                        &mut keys,
                        profile,
                        boundary,
                        &boundary_keys(boundary, None, data),
                    ),
                    MutationBody::Patch(operations) => {
                        for operation in operations {
                            if let PatchOperation::Add { path, value }
                            | PatchOperation::Replace { path, value } = operation
                            {
                                let field = patch_field(path)?;
                                if target_fields.iter().any(|candidate| *candidate == field) {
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
            let mut select_cols = Vec::new();
            let mut boundary_col_indices = Vec::with_capacity(boundaries.len());
            for boundary in boundaries {
                let mut indices = Vec::new();
                for field_id in boundary.target_fields() {
                    let expr = if field_id == crate::membership::CANONICAL_ID {
                        "record_id".to_owned()
                    } else {
                        quote_identifier(&entity.fields[field_id].physical_name)
                    };
                    let idx = match select_cols.iter().position(|existing| existing == &expr) {
                        Some(idx) => idx,
                        None => {
                            select_cols.push(expr);
                            select_cols.len() - 1
                        }
                    };
                    indices.push(idx + 1);
                }
                boundary_col_indices.push(indices);
            }
            let columns = select_cols.join(", ");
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
                let mut current = Vec::with_capacity(boundaries.len());
                for (boundary, indices) in boundaries.iter().zip(&boundary_col_indices) {
                    let mut field_keys = Vec::with_capacity(indices.len());
                    for &col_idx in indices {
                        let key = row.try_get(col_idx).map_err(map_database_error)?;
                        MembershipLocks::collect(&mut keys, profile, boundary, key);
                        field_keys.push(key);
                    }
                    current.push(field_keys);
                }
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

    fn allows(&self, keys: &[Vec<Option<Uuid>>]) -> bool {
        self.boundaries
            .iter()
            .zip(keys)
            .all(|(boundary, field_keys)| self.locks.allows_any(self.profile, boundary, field_keys))
    }

    pub(super) fn audited_memberships(&self) -> Vec<crate::audit::AuditedMembershipRow> {
        let mut rows = BTreeSet::new();
        for boundary in self.boundaries {
            let helper = lock_helper(self.profile, boundary);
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

/// Whether the caller's profile bounds the rows a direct write may touch, or a
/// disclosure condition may hide one from it, so a replay has to check each
/// written record again.
pub(super) fn replay_is_bounded(entity: &CompiledEntity, claims: &ClaimContext) -> bool {
    !claims.row_boundaries().is_empty()
        || crate::disclosure::plan(entity, claims.access_profile()).may_withhold_record()
        || !crate::membership::boundaries(entity, claims.access_profile()).is_empty()
}

/// A replay returns a stored write only while each written record is inside
/// the caller's row boundaries, no disclosure condition hides it from the
/// caller, and the caller still holds the membership each needs now. A removed member who resends a key gets the refusal a fresh
/// request would.
///
/// The values come from the record's latest revision, not the live row: a
/// tombstoned row, or one a create-only profile cannot read back, still has
/// them there. A revision whose snapshot was erased cannot be rechecked,
/// so its replay is refused.
pub(super) async fn recheck_replayed_boundaries(
    guarded: &mut crate::postgres::GuardedTransaction<'_>,
    entity: &CompiledEntity,
    claims: &ClaimContext,
    record_ids: &[Uuid],
) -> Result<(), MutationError> {
    let profile = claims.access_profile();
    let boundaries = crate::membership::boundaries(entity, profile);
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
            .ok_or(MutationError::PreconditionFailed)?;
        if !claims
            .authorizes_record_snapshot(entity, &snapshot, *record_id)
            .map_err(|_| MutationError::Unavailable)?
        {
            return Err(MutationError::ReplayOutsideBoundary);
        }
        snapshots.push((*record_id, snapshot));
    }
    if boundaries.is_empty() {
        return Ok(());
    }
    guarded
        .switch_policy_role(crate::generated_ddl::PolicyRoleKind::Record, profile)
        .await
        .map_err(|_| MutationError::Unavailable)?;
    let probe_result = async {
        for (record_id, snapshot) in &snapshots {
            for (index, (boundary, field_keys)) in boundaries
                .iter()
                .zip(keys_for_row(boundaries, Some(*record_id), snapshot))
                .enumerate()
            {
                if boundary.is_within() {
                    let keys: Vec<Uuid> = field_keys.into_iter().flatten().collect();
                    let helper =
                        crate::membership::within_function_name(&entity.id, profile, index);
                    if !probe_within_keys(guarded.transaction(), &helper, &keys).await? {
                        return Err(MutationError::MembershipPreconditionFailed);
                    }
                    continue;
                }
                let Some(key) = field_keys.into_iter().next().flatten() else {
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
        .leave_policy_role(probe_result, MutationError::Unavailable)
        .await
}
