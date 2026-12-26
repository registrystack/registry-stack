// SPDX-License-Identifier: Apache-2.0

use super::*;
use crate::action_outcome::{decode_slot_mutations, ProposedValue};
use crate::membership::{target_function_name, within_target_function_name};
use crate::model::{CompiledMembershipBoundary, CompiledPlanWrite};
use crate::mutation::membership::{
    action_write_stays_in_reach, boundary_keys, json_key, keys_for_row, probe,
    probe_action_membership, probe_action_memberships, probe_within_keys, LockKey, MembershipLocks,
};
use crate::postgres::snapshot_matches_boundaries;

pub(super) struct ActionMembership {
    keys: BTreeMap<(String, Uuid), Vec<Vec<Option<Uuid>>>>,
    locks: MembershipLocks,
    used: BTreeSet<LockKey>,
    audited: BTreeSet<crate::audit::AuditedMembershipRow>,
}

impl ActionMembership {
    pub(super) async fn acquire(
        transaction: &Transaction<'_>,
        claims: &ActionClaimContext,
        observed: &LockedActionTargets,
        effects: &[CompiledPlanEffect],
        inputs: &ActionInputs,
        reserved: &BTreeMap<String, Uuid>,
    ) -> Result<Self, MutationError> {
        let profile = claims.access_profile();
        let mut needed = BTreeSet::new();
        let mut keys = BTreeMap::new();
        for ((entity, id), row) in &observed.rows {
            let boundaries = claims.target_membership(entity);
            if boundaries.is_empty() {
                continue;
            }
            let existing = keys_for_row(boundaries, Some(*id), &row.data);
            for (boundary, field_keys) in boundaries.iter().zip(&existing) {
                MembershipLocks::collect_many(&mut needed, profile, boundary, field_keys);
            }
            keys.insert((entity.clone(), *id), existing);
        }
        for effect in effects {
            for boundary in claims.target_membership(&effect.target.entity_id) {
                let target_fields = boundary.target_fields();
                for mutation in &effect.mutations {
                    if let CompiledPlanMutation::Set { field, value } = mutation {
                        if target_fields.iter().any(|candidate| *candidate == field) {
                            let key = match value {
                                CompiledPlanValue::FromSystem { .. } => {
                                    return Err(MutationError::PreconditionFailed)
                                }
                                CompiledPlanValue::FromInput { input }
                                | CompiledPlanValue::FromInputOrClear { input } => {
                                    json_key(inputs.get(input))
                                }
                                CompiledPlanValue::FromEffect { effect, .. } => {
                                    reserved.get(effect).copied()
                                }
                                CompiledPlanValue::Literal { value } => json_key(Some(value)),
                            };
                            MembershipLocks::collect(&mut needed, profile, boundary, key);
                        }
                    }
                }
            }
        }
        let mut membership = Self {
            keys,
            locks: MembershipLocks::acquire(transaction, needed).await?,
            used: BTreeSet::new(),
            audited: BTreeSet::new(),
        };
        if observed.missing_target {
            return Err(MutationError::PreconditionFailed);
        }
        for ((entity, _), keys) in &membership.keys {
            for (boundary, field_keys) in claims.target_membership(entity).iter().zip(keys) {
                record_admission(
                    &membership.locks,
                    &mut membership.used,
                    &mut membership.audited,
                    profile,
                    boundary,
                    field_keys,
                )?;
            }
        }
        Ok(membership)
    }

    pub(super) fn verify_current(
        &self,
        claims: &ActionClaimContext,
        current: &LockedActionTargets,
    ) -> Result<(), MutationError> {
        for ((entity, id), expected) in &self.keys {
            let row = current
                .rows
                .get(&(entity.clone(), *id))
                .ok_or(MutationError::MembershipPreconditionFailed)?;
            if keys_for_row(claims.target_membership(entity), Some(*id), &row.data) != *expected {
                return Err(MutationError::RetryableConflict);
            }
        }
        Ok(())
    }

    /// Admit the proposed row, then hold every changed field of a `within`
    /// boundary to the caller's reach on both sides of the change. One listed
    /// field in reach admits the row, so without the second check a caller
    /// could redirect a field they do not hold.
    pub(super) fn authorize_effect(
        &mut self,
        profile: &str,
        boundaries: &[CompiledMembershipBoundary],
        base: Option<&Map<String, Value>>,
        proposed: &Map<String, Value>,
    ) -> Result<(), MutationError> {
        for (boundary, field_keys) in boundaries
            .iter()
            .zip(keys_for_row(boundaries, None, proposed))
        {
            record_admission(
                &self.locks,
                &mut self.used,
                &mut self.audited,
                profile,
                boundary,
                &field_keys,
            )?;
        }
        let Some(base) = base else {
            return Ok(());
        };
        for boundary in boundaries.iter().filter(|boundary| boundary.is_within()) {
            let before = boundary_keys(boundary, None, base);
            let after = boundary_keys(boundary, None, proposed);
            for (before, after) in before.into_iter().zip(after) {
                if before == after {
                    continue;
                }
                let after = after.ok_or(MutationError::MembershipWriteOutsideBoundary)?;
                for key in before.into_iter().chain([after]) {
                    record_admission(
                        &self.locks,
                        &mut self.used,
                        &mut self.audited,
                        profile,
                        boundary,
                        &[Some(key)],
                    )
                    .map_err(|_| MutationError::MembershipWriteOutsideBoundary)?;
                }
            }
        }
        Ok(())
    }

    pub(super) fn audited_memberships(&self) -> Vec<crate::audit::AuditedMembershipRow> {
        self.audited.iter().cloned().collect()
    }

    pub(super) async fn recheck_used_authority(
        &self,
        transaction: &Transaction<'_>,
    ) -> Result<(), MutationError> {
        for (helper, key) in &self.used {
            let ok = if helper.starts_with("within_target_") {
                probe_within_keys(transaction, helper, &[*key]).await?
            } else {
                probe(transaction, helper, *key).await?
            };
            if !ok {
                return Err(MutationError::MembershipPreconditionFailed);
            }
        }
        Ok(())
    }
}

fn record_admission(
    locks: &MembershipLocks,
    used: &mut BTreeSet<LockKey>,
    audited: &mut BTreeSet<crate::audit::AuditedMembershipRow>,
    profile: &str,
    boundary: &CompiledMembershipBoundary,
    field_keys: &[Option<Uuid>],
) -> Result<(), MutationError> {
    let key = field_keys
        .iter()
        .copied()
        .flatten()
        .find(|candidate| {
            locks
                .locked_row(profile, boundary, Some(*candidate))
                .is_some()
        })
        .ok_or(MutationError::MembershipPreconditionFailed)?;
    let row = locks
        .locked_row(profile, boundary, Some(key))
        .ok_or(MutationError::MembershipPreconditionFailed)?;
    let helper = if boundary.is_within() {
        within_target_function_name(profile, &boundary.membership_entity)
    } else {
        target_function_name(profile, &boundary.membership_entity)
    };
    used.insert((helper, key));
    audited.insert(row);
    Ok(())
}

/// Check the rows of `planned` against the caller's memberships. Without them
/// the plan needs Evidence, and one write that its slots could make is enough.
#[allow(clippy::too_many_arguments)]
pub(super) async fn preflight_evidence(
    transaction: &Transaction<'_>,
    registry: &CompiledRegistry,
    action: &CompiledAction,
    planned: Option<&[CompiledPlanEffect]>,
    claims: &ActionClaimContext,
    target_authority: &BTreeMap<String, Vec<RowBoundaryContext>>,
    inputs: &ActionInputs,
    patch_bases: &BTreeMap<String, CurrentRow>,
    reserved: &BTreeMap<String, Uuid>,
) -> Result<(), MutationError> {
    let profile = claims.access_profile();
    if let (None, Some(handler)) = (planned, &action.handler) {
        for slot in &handler.writes {
            let entity_id = &slot.ceiling.target_entity_id;
            let entity = registry
                .entities()
                .get(entity_id)
                .ok_or(MutationError::InvalidRequest)?;
            let disclosure = crate::disclosure::plan(entity, profile);
            let base = patch_bases.get(&slot.id);
            if function_slot_can_write(
                &slot.ceiling,
                claims.target_membership(entity_id),
                base.map(|base| &base.data),
                inputs,
                |field| {
                    entity
                        .fields
                        .get(field)
                        .is_some_and(|field| field.encryption.is_some())
                },
                |field, value| {
                    let (Some(boundaries), Some(base)) = (target_authority.get(entity_id), base)
                    else {
                        return false;
                    };
                    permits_patch_value(entity, &disclosure, boundaries, base, field, value)
                },
                |boundary, key| probe_action_membership(transaction, profile, boundary, Some(key)),
            )
            .await?
            {
                return Ok(());
            }
        }
        return Err(MutationError::MembershipPreconditionFailed);
    }
    let ordered = ordered_action_effects(planned.unwrap_or(&action.effects))?;
    for group in ordered_action_effect_groups(&ordered, patch_bases, reserved)? {
        let effect = group[0];
        let entity = registry
            .entities()
            .get(&effect.target.entity_id)
            .ok_or(MutationError::InvalidRequest)?;
        let base = patch_bases.get(&effect.id).map(|base| &base.data);
        let mut preview = base.cloned().unwrap_or_default();
        preview.extend(action_effect_group_document(
            action, entity, &group, inputs, reserved,
        )?);
        probe_action_memberships(
            transaction,
            profile,
            claims.target_membership(&entity.id),
            None,
            &preview,
        )
        .await?;
        // The write refuses a changed area field the caller does not hold, so
        // no request may leave for it.
        if !action_write_stays_in_reach(
            transaction,
            profile,
            claims.target_membership(&entity.id),
            None,
            base,
            &preview,
        )
        .await?
        {
            return Err(MutationError::MembershipWriteOutsideBoundary);
        }
    }
    Ok(())
}

fn permits_patch_value(
    entity: &CompiledEntity,
    disclosure: &crate::disclosure::DisclosurePlan<'_>,
    boundaries: &[RowBoundaryContext],
    base: &CurrentRow,
    field: &str,
    value: &Value,
) -> bool {
    if link_key_refused(entity, field, value) {
        return false;
    }
    // The base row already passed its claim boundaries. Only predicates on
    // the emitted field need to be checked against the candidate value.
    let changed = Map::from_iter([(field.to_owned(), value.clone())]);
    boundaries
        .iter()
        .filter(|boundary| boundary.field() == field)
        .all(|boundary| {
            snapshot_matches_boundaries(
                entity,
                &changed,
                base.record_uuid,
                std::slice::from_ref(boundary),
            )
            .is_ok_and(|matches| matches)
        })
        && matches!(
            plan_write_disclosure(disclosure, Some(&base.data), &changed),
            PlanWriteDisclosure::RecordVisible { update: Ok(()) }
        )
}

async fn function_slot_can_write<'a, F>(
    ceiling: &CompiledPlanWrite,
    boundaries: &'a [CompiledMembershipBoundary],
    base: Option<&Map<String, Value>>,
    inputs: &ActionInputs,
    is_encrypted: impl Fn(&str) -> bool,
    permits_value: impl Fn(&str, &Value) -> bool,
    mut probe_membership: impl FnMut(&'a CompiledMembershipBoundary, Uuid) -> F,
) -> Result<bool, MutationError>
where
    F: std::future::Future<Output = Result<bool, MutationError>> + Send,
{
    let patch = ceiling.operation == Operation::Patch;
    let mut has_mutation = !patch;
    let mut by_field = BTreeMap::<&str, Vec<&CompiledMembershipBoundary>>::new();
    for boundary in boundaries {
        for field in boundary.target_fields() {
            by_field.entry(field).or_default().push(boundary);
        }
    }
    // A boundary over several fields admits the row through any one of them.
    // These are the ones a field has admitted so far, by position.
    let any_of = |boundary: &CompiledMembershipBoundary| boundary.target_fields().len() > 1;
    let mut admitted = Vec::<&CompiledMembershipBoundary>::new();
    for (&field, boundaries) in &by_field {
        let retained = base.and_then(|base| json_key(base.get(field)));
        // A Patch may change a field of an any-of boundary only when the
        // value it replaces is in reach too.
        let mut replaceable = true;
        if let Some(existing) = retained {
            for &boundary in boundaries.iter().filter(|boundary| any_of(boundary)) {
                if probe_membership(boundary, existing).await? {
                    admitted.push(boundary);
                } else {
                    replaceable = false;
                }
            }
        }
        // A covered field can be set from a declared input or retained by
        // omission. A fresh create ID cannot supply current membership.
        let mut candidates = reference_input_values(ceiling, field, inputs)
            .filter(|value| !patch || permits_value(field, value))
            .filter_map(|value| json_key(Some(value)).map(|key| (key, true)))
            .collect::<BTreeMap<_, _>>();
        if let Some(existing) = retained {
            candidates.entry(existing).or_insert(false);
        }
        let mut authorized = boundaries.iter().all(|boundary| any_of(boundary));
        for (key, emits_mutation) in candidates {
            let changes = emits_mutation && Some(key) != retained;
            if patch && changes && !replaceable {
                continue;
            }
            let mut permitted = true;
            let mut admits = Vec::new();
            for &boundary in boundaries {
                let holds = probe_membership(boundary, key).await?;
                if any_of(boundary) {
                    if holds {
                        admits.push(boundary);
                    }
                    permitted &= holds || !patch || !changes;
                } else {
                    permitted &= holds;
                }
                if !permitted {
                    break;
                }
            }
            if permitted {
                authorized = true;
                admitted.extend(admits);
                has_mutation |= emits_mutation;
                if has_mutation && !boundaries.iter().any(|boundary| any_of(boundary)) {
                    break;
                }
            }
        }
        if !authorized {
            return Ok(false);
        }
    }
    if !boundaries
        .iter()
        .filter(|boundary| any_of(boundary))
        .all(|boundary| admitted.contains(&boundary))
    {
        return Ok(false);
    }
    // Every membership constraint is satisfiable. A Patch still needs a
    // permitted set or clear somewhere in its authored ceiling.
    Ok(has_mutation
        || base.is_some_and(|base| {
            ceiling.fields.iter().any(|field| {
                !by_field.contains_key(field.as_str())
                    && independent_patch_mutation(
                        ceiling,
                        field,
                        base,
                        inputs,
                        is_encrypted(field),
                        &permits_value,
                    )
            })
        }))
}

fn reference_input_values<'a>(
    ceiling: &'a CompiledPlanWrite,
    field: &str,
    inputs: &'a ActionInputs,
) -> impl Iterator<Item = &'a Value> {
    ceiling
        .reference_sources
        .get(field)
        .filter(|_| ceiling.fields.contains(field))
        .into_iter()
        .flat_map(|sources| &sources.inputs)
        .filter_map(|input| inputs.get(input))
}

fn independent_patch_mutation(
    ceiling: &CompiledPlanWrite,
    field: &str,
    base: &Map<String, Value>,
    inputs: &ActionInputs,
    encrypted: bool,
    permits_value: &impl Fn(&str, &Value) -> bool,
) -> bool {
    if !ceiling.required_fields.contains(field) && permits_value(field, &Value::Null) {
        return true;
    }
    if matches!(
        ceiling.field_types.get(field),
        Some(FieldTypeSource::Reference { .. })
    ) {
        // FromEffect requires an emitted Create slot. A permitted Create can
        // satisfy preflight itself, independently of this dependent Patch.
        return reference_input_values(ceiling, field, inputs)
            .any(|value| json_key(Some(value)).is_some() && permits_value(field, value));
    }
    let permits_literal = |value: &Value| {
        let members = [(
            "set".to_owned(),
            ProposedValue::Object(vec![(field.to_owned(), json_document(value.clone()))]),
        )];
        decode_slot_mutations(ceiling, &members).is_ok() && permits_value(field, value)
    };
    // Encrypted members in a stored row are opaque envelopes. Use a fresh
    // typed witness when one is available without opening the stored value.
    if !encrypted && base.get(field).is_some_and(permits_literal) {
        return true;
    }
    // A previously stored string can exceed the Function ABI's byte bound
    // even when a shorter literal of the same field type is representable.
    let witness = match ceiling.field_types.get(field) {
        Some(FieldTypeSource::String { min_length, .. })
            if *min_length as usize <= crate::rhai_planner::MAXIMUM_STRING_BYTES =>
        {
            "a".repeat((*min_length as usize).max(1))
        }
        Some(FieldTypeSource::Text { .. }) => "a".to_owned(),
        Some(FieldTypeSource::Date) if encrypted => "2000-01-01".to_owned(),
        Some(FieldTypeSource::Decimal {
            scale,
            minimum,
            maximum,
            ..
        }) if encrypted => minimum
            .as_ref()
            .or(maximum.as_ref())
            .cloned()
            .unwrap_or_else(|| {
                if *scale == 0 {
                    "0".to_owned()
                } else {
                    format!("0.{}", "0".repeat(usize::from(*scale)))
                }
            }),
        _ => return false,
    };
    permits_literal(&Value::String(witness))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::CompiledPlanReferenceSources;

    const RETAINED: Uuid = Uuid::from_u128(1);
    const ALLOWED: Uuid = Uuid::from_u128(2);
    const REFUSED: Uuid = Uuid::from_u128(3);

    fn boundary(field: &str, source: &str) -> CompiledMembershipBoundary {
        CompiledMembershipBoundary {
            field: field.to_owned(),
            membership_entity: source.to_owned(),
            membership_table: String::new(),
            membership_key_column: String::new(),
            principal_column: String::new(),
            active_column: String::new(),
            valid_from_column: None,
            valid_until_column: None,
            within_hierarchy: None,
            hierarchy_parent: None,
            closure_table: None,
            fields: Vec::new(),
        }
    }

    fn ceiling(fields: &[&str]) -> CompiledPlanWrite {
        let reference = FieldTypeSource::Reference {
            target: "key".to_owned(),
            on_delete: Default::default(),
        };
        CompiledPlanWrite {
            target_entity_id: "target".to_owned(),
            target_from_input: None,
            operation: Operation::Patch,
            fields: fields.iter().map(|field| (*field).to_owned()).collect(),
            field_types: fields
                .iter()
                .map(|field| ((*field).to_owned(), reference.clone()))
                .collect(),
            required_fields: fields.iter().map(|field| (*field).to_owned()).collect(),
            reference_sources: fields
                .iter()
                .map(|field| {
                    (
                        (*field).to_owned(),
                        CompiledPlanReferenceSources {
                            inputs: BTreeSet::from([format!("{field}-input")]),
                            create_entities: BTreeSet::new(),
                        },
                    )
                })
                .collect(),
        }
    }

    fn references(fields: &[(&str, Uuid)]) -> Map<String, Value> {
        fields
            .iter()
            .map(|(field, key)| ((*field).to_owned(), Value::String(key.to_string())))
            .collect()
    }

    async fn admits(
        ceiling: &CompiledPlanWrite,
        boundaries: &[CompiledMembershipBoundary],
        base: &Map<String, Value>,
        inputs: &ActionInputs,
    ) -> bool {
        admits_from(ceiling, boundaries, Some(base), inputs).await
    }

    async fn admits_from(
        ceiling: &CompiledPlanWrite,
        boundaries: &[CompiledMembershipBoundary],
        base: Option<&Map<String, Value>>,
        inputs: &ActionInputs,
    ) -> bool {
        function_slot_can_write(
            ceiling,
            boundaries,
            base,
            inputs,
            |_| false,
            |_, _| true,
            |boundary, key| {
                std::future::ready(Ok(
                    key != REFUSED && !(boundary.membership_entity == "other" && key == ALLOWED)
                ))
            },
        )
        .await
        .unwrap()
    }

    #[tokio::test]
    async fn omitting_covered_fields_cannot_supply_the_only_mutation() {
        let ceiling = ceiling(&["first", "second"]);
        let boundaries = [boundary("first", "source"), boundary("second", "source")];
        let base = references(&[("first", RETAINED), ("second", RETAINED)]);
        let inputs = references(&[("first-input", REFUSED), ("second-input", REFUSED)]);

        assert!(!admits(&ceiling, &boundaries, &base, &inputs).await);
    }

    #[tokio::test]
    async fn one_covered_field_can_be_emitted_while_another_is_retained() {
        let ceiling = ceiling(&["first", "second"]);
        let boundaries = [boundary("first", "source"), boundary("second", "source")];
        let base = references(&[("first", RETAINED), ("second", RETAINED)]);
        let inputs = references(&[("first-input", REFUSED), ("second-input", ALLOWED)]);

        assert!(admits(&ceiling, &boundaries, &base, &inputs).await);
    }

    #[tokio::test]
    async fn a_covered_field_must_satisfy_all_its_boundaries() {
        let ceiling = ceiling(&["first", "second"]);
        let boundaries = [
            boundary("first", "source"),
            boundary("first", "other"),
            boundary("second", "source"),
        ];
        let base = references(&[("first", RETAINED), ("second", RETAINED)]);
        let inputs = references(&[("first-input", ALLOWED), ("second-input", REFUSED)]);

        assert!(!admits(&ceiling, &boundaries, &base, &inputs).await);
    }

    #[tokio::test]
    async fn a_boundary_over_several_fields_holds_each_field_a_patch_changes() {
        let ceiling = ceiling(&["first", "second"]);
        let mut within = boundary("first", "source");
        within.within_hierarchy = Some("key".to_owned());
        within.fields = vec!["first".to_owned(), "second".to_owned()];
        let boundaries = [within];
        let both = references(&[("first", RETAINED), ("second", RETAINED)]);
        let one = references(&[("first", RETAINED), ("second", REFUSED)]);
        let neither = references(&[("first", REFUSED), ("second", REFUSED)]);
        let second = |key| references(&[("second-input", key)]);

        assert!(admits(&ceiling, &boundaries, &both, &second(ALLOWED)).await);
        assert!(!admits(&ceiling, &boundaries, &both, &second(REFUSED)).await);
        // The value a Patch replaces must be in reach as well as the new one.
        assert!(!admits(&ceiling, &boundaries, &one, &second(ALLOWED)).await);
        assert!(!admits(&ceiling, &boundaries, &neither, &second(ALLOWED)).await);
        // A field left as it is needs no reach of its own.
        let first = references(&[("first-input", ALLOWED)]);
        assert!(admits(&ceiling, &boundaries, &one, &first).await);
    }

    #[tokio::test]
    async fn a_create_needs_one_field_of_a_boundary_in_reach() {
        let mut ceiling = ceiling(&["first", "second"]);
        ceiling.operation = Operation::Create;
        let mut within = boundary("first", "source");
        within.within_hierarchy = Some("key".to_owned());
        within.fields = vec!["first".to_owned(), "second".to_owned()];
        let boundaries = [within];
        for (first, second, expected) in [
            (ALLOWED, REFUSED, true),
            (REFUSED, ALLOWED, true),
            (REFUSED, REFUSED, false),
        ] {
            let inputs = references(&[("first-input", first), ("second-input", second)]);
            assert_eq!(
                admits_from(&ceiling, &boundaries, None, &inputs).await,
                expected
            );
        }
    }

    #[tokio::test]
    async fn an_independently_writable_literal_allows_membership_keys_to_be_retained() {
        let mut ceiling = ceiling(&["first", "second", "flag"]);
        ceiling
            .field_types
            .insert("flag".to_owned(), FieldTypeSource::Boolean);
        ceiling.reference_sources.remove("flag");
        let boundaries = [boundary("first", "source"), boundary("second", "source")];
        let mut base = references(&[("first", RETAINED), ("second", RETAINED)]);
        base.insert("flag".to_owned(), Value::Bool(true));
        let inputs = references(&[("first-input", REFUSED), ("second-input", REFUSED)]);

        assert!(admits(&ceiling, &boundaries, &base, &inputs).await);
        base.remove("second");
        assert!(!admits(&ceiling, &boundaries, &base, &inputs).await);
    }

    #[tokio::test]
    async fn an_independent_reference_requires_an_available_source_or_a_permitted_clear() {
        let mut ceiling = ceiling(&["first", "other"]);
        let boundaries = [boundary("first", "source")];
        let base = references(&[("first", RETAINED), ("other", RETAINED)]);
        let mut inputs = references(&[("first-input", REFUSED)]);
        assert!(!admits(&ceiling, &boundaries, &base, &inputs).await);

        inputs.extend(references(&[("other-input", ALLOWED)]));
        assert!(admits(&ceiling, &boundaries, &base, &inputs).await);

        inputs.remove("other-input");
        ceiling.required_fields.remove("other");
        assert!(!independent_patch_mutation(
            &ceiling,
            "other",
            &base,
            &inputs,
            false,
            &|_, _| false,
        ));
        assert!(admits(&ceiling, &boundaries, &base, &inputs).await);
    }

    #[tokio::test]
    async fn a_single_covered_field_can_set_an_authorized_reference_input() {
        let ceiling = ceiling(&["first"]);
        let boundaries = [boundary("first", "source")];
        let base = references(&[("first", RETAINED)]);

        for key in [ALLOWED, RETAINED] {
            let inputs = references(&[("first-input", key)]);
            assert!(admits(&ceiling, &boundaries, &base, &inputs).await);
        }
        let inputs = references(&[("first-input", REFUSED)]);
        assert!(!admits(&ceiling, &boundaries, &base, &inputs).await);
    }

    #[test]
    fn a_patch_candidate_obeys_the_selected_profiles_write_disclosure() {
        let source = json!({
            "apiVersion":"id.registrystack.org/formats/breg/project/v1",
            "kind":"BRegProject",
            "project":{"id":"write-disclosure","version":"1","defaultLanguage":"en",
                       "canonicalBaseIri":"https://unit.example.test"},
            "datasets":{"example":{}},
            "recordTypes":{"entry":{"primaryDataset":"example","route":"entries",
                "mutationMode":"mutable","fields":[
                    {"id":"mark","type":"string","maximumLength":20,"classification":"internal"},
                    {"id":"note","type":"string","maximumLength":20,"classification":"internal"},
                    {"id":"flag","type":"boolean","classification":"internal"}
                ],
                "disclosureConditions":{
                    "hide-row":{"when":{"field":"mark","equals":"closed"},
                                "withhold":"record","exemptProfiles":["officer"]},
                    "hide-note":{"when":{"field":"mark","equals":"marked"},
                                 "withhold":"fields","fields":["note"],"exemptProfiles":["officer"]}
                }
            }},
            "accessProfiles":{
                "clerk":{"default":true,"principalClaim":"sub","requiredScopes":["records:write"],
                    "permissions":{"records":[{"recordType":"entry","operations":["get"],
                        "rowBoundaries":"unrestricted","readableFields":["mark","note","flag"]}]}},
                "officer":{"principalClaim":"sub","requiredScopes":["records:write"],
                    "permissions":{"records":[{"recordType":"entry","operations":["get"],
                        "rowBoundaries":"unrestricted","readableFields":["mark","note","flag"]}]}}
            }
        });
        let project = crate::contract::parse_project_json(&serde_json::to_vec(&source).unwrap())
            .expect("write disclosure project parses");
        let registry = crate::compiler::compile_project(
            &project,
            &[],
            crate::compiler::CompileProfile::Authoring,
        )
        .expect("write disclosure project compiles");
        let entity = &registry.entities()["entry"];
        let mut base = CurrentRow {
            record_uuid: RETAINED,
            record_id: RETAINED.to_string(),
            record_revision: 1,
            predecessor_revision: None,
            record_lifecycle: "active".to_owned(),
            before_data: None,
            data: Map::from_iter([
                ("mark".to_owned(), json!("marked")),
                ("note".to_owned(), json!("retained")),
                ("flag".to_owned(), json!(false)),
            ]),
        };
        let permits = |profile, base: &CurrentRow, field, value: Value| {
            permits_patch_value(
                entity,
                &crate::disclosure::plan(entity, profile),
                &[],
                base,
                field,
                &value,
            )
        };
        assert!(permits("clerk", &base, "flag", json!(true)));
        for (field, value) in [
            ("note", json!("retained")),
            ("note", Value::Null),
            ("mark", json!("open")),
        ] {
            assert!(permits("officer", &base, field, value.clone()));
            assert!(!permits("clerk", &base, field, value));
        }
        base.data.insert("mark".to_owned(), json!("open"));
        assert!(permits("officer", &base, "mark", json!("closed")));
        assert!(!permits("clerk", &base, "mark", json!("closed")));
        base.data.insert("mark".to_owned(), json!(false));
        assert!(!permits("clerk", &base, "flag", json!(true)));
    }

    #[test]
    fn required_encrypted_scalars_have_typed_plaintext_witnesses() {
        let mut ceiling = ceiling(&["value"]);
        let stored = registry_platform_crypto::field_encryption::envelope_member_json(&[1; 40]);
        let base = Map::from_iter([("value".to_owned(), stored)]);
        for (field_type, expected) in [
            (FieldTypeSource::Date, "2000-01-01"),
            (
                FieldTypeSource::Decimal {
                    precision: 4,
                    scale: 2,
                    minimum: Some("1.25".to_owned()),
                    maximum: Some("3.00".to_owned()),
                },
                "1.25",
            ),
            (
                FieldTypeSource::Decimal {
                    precision: 3,
                    scale: 3,
                    minimum: None,
                    maximum: Some("-0.125".to_owned()),
                },
                "-0.125",
            ),
            (
                FieldTypeSource::Decimal {
                    precision: 2,
                    scale: 2,
                    minimum: None,
                    maximum: None,
                },
                "0.00",
            ),
        ] {
            ceiling.field_types.insert("value".to_owned(), field_type);
            assert!(independent_patch_mutation(
                &ceiling,
                "value",
                &base,
                &ActionInputs::new(),
                true,
                &|_, value| value.as_str() == Some(expected),
            ));
        }
    }

    #[test]
    fn a_stored_envelope_cannot_supply_a_structured_literal() {
        let mut ceiling = ceiling(&["value"]);
        ceiling.field_types.insert(
            "value".to_owned(),
            FieldTypeSource::Structured {
                max_bytes: 1024,
                schema: json!({"type":"object", "additionalProperties":true}),
            },
        );
        let stored = registry_platform_crypto::field_encryption::envelope_member_json(&[1; 40]);
        let base = Map::from_iter([("value".to_owned(), stored)]);
        let inputs = ActionInputs::new();

        assert!(!independent_patch_mutation(
            &ceiling,
            "value",
            &base,
            &inputs,
            true,
            &|_, _| true,
        ));
    }
}
