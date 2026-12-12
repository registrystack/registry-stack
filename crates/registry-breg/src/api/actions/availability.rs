// SPDX-License-Identifier: Apache-2.0

//! A target-local observation, never a reservation or an authorization grant.
//! Use the ordinary GET path so row, membership, disclosure and audit decisions
//! remain owned by the existing read service. No action program runs here.

use super::*;
use crate::contract::FieldTypeSource;
use crate::postgres::ActionTargetMembershipObservation;

pub(super) enum Availability {
    Satisfied {
        revision: u64,
    },
    NotSatisfied {
        revision: u64,
        guard_reason: Option<String>,
        guard_label: Option<String>,
    },
    InputRequired {
        revision: u64,
        inputs: BTreeSet<String>,
    },
    NotDisclosed,
}

impl Availability {
    pub(super) fn value(&self) -> Value {
        match self {
            Self::Satisfied { revision } => json!({
                "available": true, "observedRevision": revision,
            }),
            Self::NotSatisfied {
                revision,
                guard_reason,
                guard_label,
            } => {
                let mut value = json!({
                    "available": false, "observedRevision": revision,
                    "reason": "guard-not-satisfied", "recovery": "none",
                });
                if let Some(reason) = guard_reason {
                    value["guardReason"] = json!(reason);
                    if let Some(label) = guard_label {
                        value["guardLabel"] = json!(label);
                    }
                }
                value
            }
            Self::InputRequired { revision, inputs } => json!({
                "available": null, "observedRevision": revision,
                "reason": "input-required", "recovery": "correct-input", "missingInputs": inputs,
            }),
            Self::NotDisclosed => json!({
                "available": null, "observedRevision": null,
                "reason": "not-disclosed", "recovery": "none",
            }),
        }
    }
}

#[allow(clippy::too_many_arguments)] // One request's observation inputs plus the instant it reads at.
pub(super) async fn observe(
    service: &HttpService,
    action: &AuthorizedActionSurface<'_>,
    claims: &VerifiedRequestClaims,
    headers: &HeaderMap,
    input: &Map<String, Value>,
    target_input: &str,
    correlation: &RequestCorrelation,
    now: time::OffsetDateTime,
) -> Result<Availability, Response> {
    let reference = action
        .action
        .inputs
        .iter()
        .find(|value| value.id == target_input)
        .ok_or_else(unavailable)?;
    let FieldTypeSource::Reference { target, .. } = &reference.field_type else {
        return Err(unavailable());
    };
    let record_id = input
        .get(target_input)
        .and_then(Value::as_str)
        .filter(|id| valid_canonical_record_uuid(id))
        .ok_or_else(unavailable)?;
    let entity = service
        .registry
        .entities()
        .get(target)
        .ok_or_else(unavailable)?;
    let guards = action
        .action
        .requires
        .iter()
        .filter(|guard| guard.input == target_input && !guard.revision_unchanged)
        .collect::<Vec<_>>();
    let Some(boundaries) = action.context.target_authority().get(target) else {
        return Ok(Availability::NotDisclosed);
    };
    let boundaries = boundaries
        .iter()
        .map(crate::postgres::api_boundary)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| unavailable())?;
    let guard_fields = guards
        .iter()
        .map(|guard| guard.field.clone())
        .collect::<BTreeSet<_>>();
    if action.context.acting_for().is_some() {
        let mutations = service.mutations.as_ref().ok_or_else(unavailable)?;
        match mutations
            .verify_action_acting_for_held(&action.context)
            .await
        {
            Ok(()) => {}
            Err(crate::mutation::MutationError::ActingForNotHeld) => {
                return Err(super::super::acting_for::acting_for_not_held());
            }
            Err(_) => return Err(unavailable()),
        }
    }
    let Some(observed) = observe_target(
        service,
        action.context.selected_profile(),
        claims,
        headers,
        action.context.acting_for(),
        entity,
        record_id,
        &guard_fields,
        &boundaries,
        action
            .context
            .target_memberships()
            .get(target)
            .map(Vec::as_slice)
            .unwrap_or_default(),
        correlation,
    )
    .await?
    else {
        return Ok(Availability::NotDisclosed);
    };
    let ObservedTarget { revision, current } = observed;
    let mut missing = BTreeSet::new();
    for guard in guards {
        if let Some(input_id) = guard.compared_input() {
            if !input.contains_key(input_id) {
                let declared = action
                    .action
                    .inputs
                    .iter()
                    .find(|input| input.id == input_id)
                    .ok_or_else(unavailable)?;
                missing.insert(declared.api_name.clone());
                continue;
            }
        }
        let field = entity.fields.get(&guard.field).ok_or_else(unavailable)?;
        if !crate::commit_guard::guard_matches(
            guard,
            input,
            &current,
            &service.registry,
            now,
            matches!(field.field_type, FieldTypeSource::Timestamp),
        ) {
            return Ok(Availability::NotSatisfied {
                revision,
                guard_reason: guard.reason.clone(),
                guard_label: guard.label.clone(),
            });
        }
    }
    Ok(if missing.is_empty() {
        Availability::Satisfied { revision }
    } else {
        Availability::InputRequired {
            revision,
            inputs: missing,
        }
    })
}

/// The guard and boundary facts of one Record, read back through the ordinary
/// GET path under the selected profile.
pub(in crate::api) struct ObservedTarget {
    pub(in crate::api) revision: u64,
    pub(in crate::api) current: Map<String, Value>,
}

/// Re-read one target under the selected profile only, never the GET route's
/// default profile and never a combination of profiles. `Ok(None)` means the
/// profile cannot disclose every fact the guards and row boundaries need, or
/// has no ordinary GET route for the entity; the Record is then not probed.
/// A concealed error means the Record is outside the profile's boundaries now.
#[allow(clippy::too_many_arguments)]
pub(in crate::api) async fn observe_target(
    service: &HttpService,
    selected_profile: &str,
    claims: &VerifiedRequestClaims,
    headers: &HeaderMap,
    acting_for: Option<Uuid>,
    entity: &crate::model::CompiledEntity,
    record_id: &str,
    guard_fields: &BTreeSet<String>,
    boundaries: &[crate::postgres::RowBoundaryContext],
    memberships: &[crate::model::CompiledMembershipBoundary],
    correlation: &RequestCorrelation,
) -> Result<Option<ObservedTarget>, Response> {
    let target = &entity.id;
    let fields = guard_fields
        .iter()
        .cloned()
        .chain(
            boundaries
                .iter()
                .filter(|boundary| boundary.field() != entity.canonical_id.id)
                .map(|boundary| boundary.field().to_owned()),
        )
        // The canonical identifier is the row itself, not a readable field.
        .chain(
            memberships
                .iter()
                .filter(|boundary| boundary.field != entity.canonical_id.id)
                .map(|boundary| boundary.field.clone()),
        )
        .collect::<BTreeSet<_>>();
    let Some(route) = service
        .registry
        .routes()
        .routes
        .iter()
        .find(|route| route.entity_id == *target && route.operation == Operation::Get)
    else {
        return Ok(None);
    };
    let mut options = QueryOptions::default();
    options.parsed.access_profile = Some(selected_profile.to_owned());
    let Ok(mut surface) = authorize_direct_route_mode(service, route, claims, &options, false)
    else {
        return Ok(None);
    };
    if !fields.is_subset(&surface.readable_fields) {
        // Do not even probe the record when any required fact is undisclosed.
        return Ok(None);
    }
    if let Err(binding) = surface.context.bind_access_attribution(entity, headers) {
        return Err(access_binding_refusal(binding));
    }
    if let Some(refusal) = field_encryption_refusal(service, entity) {
        return Err(refusal);
    }
    // A named party binds this read too: a Get grant that cannot be narrowed
    // to it refuses the request instead of observing the Record unnarrowed.
    if let Some(party) = acting_for {
        if !crate::acting_for::grant_supports_acting_for(
            &service.registry,
            crate::acting_for::record_target(surface.entity, surface.context.selected_profile()),
        ) {
            return Err(super::super::acting_for::acting_for_not_applicable());
        }
        surface.context = surface.context.with_acting_for(Some(party));
        super::super::acting_for::mark_acting_for_bound(party);
    }
    let membership_context =
        (!memberships.is_empty()).then(|| surface.context.clone().with_acting_for(acting_for));
    let read = service
        .records
        .get(RecordReadRequest {
            entity_id: target.clone(),
            operation_id: route.id.clone(),
            method: route.method,
            context: surface.context,
            selected_fields: fields.clone(),
            representation: CursorRepresentation::Json,
            adapter: CursorAdapter::Native,
            adapter_origin: None,
            geojson_next_link_prefix: None,
            kind: RecordReadKind::Get {
                id: record_id.to_owned(),
            },
            maximum_records: 1,
            correlation: correlation.clone(),
        })
        .await
        .map_err(|error| match error {
            ReadServiceError::FieldEncryptionUnavailable => field_encryption_unavailable(),
            ReadServiceError::ActingForNotHeld => super::super::acting_for::acting_for_not_held(),
            _ => unavailable(),
        })?
        .ok_or_else(|| concealed(FailedCheck::Visibility))?;
    // Held bytes have already passed the ordinary GET terminal audit gate.
    let value: Value = serde_json::from_slice(read.body()).map_err(|_| unavailable())?;
    let data = value
        .get("data")
        .and_then(Value::as_object)
        .ok_or_else(unavailable)?;
    if data.get("recordId").and_then(Value::as_str) != Some(record_id) {
        return Err(unavailable());
    }
    let revision = data
        .get("revisionId")
        .and_then(Value::as_str)
        .and_then(|value| value.parse::<u64>().ok())
        .filter(|revision| *revision > 0)
        .ok_or_else(unavailable)?;
    let wire = data
        .get("domainData")
        .and_then(Value::as_object)
        .ok_or_else(unavailable)?;
    let mut current = Map::new();
    for field_id in &fields {
        let field = entity.fields.get(field_id).ok_or_else(unavailable)?;
        let api_name =
            crate::postgres::compiled_api_name(entity, field_id).ok_or_else(unavailable)?;
        if let Some(value) = wire.get(api_name) {
            current.insert(field_id.clone(), value.clone());
        } else if field.required {
            return Err(unavailable());
        }
    }
    if !crate::postgres::snapshot_matches_boundaries(
        entity,
        &current,
        Uuid::parse_str(record_id).map_err(|_| unavailable())?,
        boundaries,
    )
    .map_err(|_| unavailable())?
    {
        return Err(concealed(FailedCheck::RowBoundary));
    }
    if let Some(context) = &membership_context {
        let mutations = service.mutations.as_ref().ok_or_else(unavailable)?;
        let observation = mutations
            .observe_action_target_membership(
                context,
                entity,
                Uuid::parse_str(record_id).map_err(|_| unavailable())?,
                i64::try_from(revision).map_err(|_| unavailable())?,
                memberships,
                &fields,
            )
            .await
            .map_err(|_| unavailable())?;
        match observation {
            ActionTargetMembershipObservation::Authorized => {}
            ActionTargetMembershipObservation::OutsideBoundary => {
                return Err(concealed(FailedCheck::Membership));
            }
            ActionTargetMembershipObservation::ActingForNotHeld => {
                return Err(super::super::acting_for::acting_for_not_held());
            }
            ActionTargetMembershipObservation::Withheld => return Ok(None),
            ActionTargetMembershipObservation::Missing => {
                return Err(concealed(FailedCheck::Visibility));
            }
        }
    }
    Ok(Some(ObservedTarget { revision, current }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_satisfied_guard_label_rides_only_beside_its_reason() {
        let labelled = Availability::NotSatisfied {
            revision: 3,
            guard_reason: Some("not-submitted".into()),
            guard_label: Some("Only a submitted application can be approved.".into()),
        };
        assert_eq!(
            labelled.value(),
            json!({
                "available": false, "observedRevision": 3,
                "reason": "guard-not-satisfied", "recovery": "none",
                "guardReason": "not-submitted",
                "guardLabel": "Only a submitted application can be approved."
            })
        );
        let unlabelled = Availability::NotSatisfied {
            revision: 3,
            guard_reason: Some("not-submitted".into()),
            guard_label: None,
        };
        assert!(unlabelled.value().get("guardLabel").is_none());
        let orphan = Availability::NotSatisfied {
            revision: 3,
            guard_reason: None,
            guard_label: Some("A label without its reason.".into()),
        };
        assert!(orphan.value().get("guardLabel").is_none());
        assert!(Availability::NotDisclosed
            .value()
            .as_object()
            .unwrap()
            .keys()
            .all(|key| !key.starts_with("guard")));
    }
}
