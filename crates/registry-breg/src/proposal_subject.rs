// SPDX-License-Identifier: Apache-2.0
//! A Record field a Proposal subject is read from decides who may follow
//! that Proposal, so writing it is authority, as writing a membership
//! principal is.

use std::collections::{BTreeMap, BTreeSet};

use crate::contract::{
    ActionExecutionSource, ActionPlanSource, ActionSource, BoundaryOperator, EntitySource,
    FieldTypeSource, MembershipRowBoundarySource, Operation, RegistryProject, RowBoundarySource,
};
use crate::diagnostics::Diagnostic;

fn refuse(location: &str, record_type: &str, field: &str, errors: &mut Vec<Diagnostic>) {
    errors.push(Diagnostic::error(
        "breg.proposal.subject-field-write",
        location,
        &format!(
            "`{record_type}.{field}` names the subject of a Proposal, so whoever writes it chooses who may follow that Proposal. Grant this write without row boundaries to staff who may decide who a Record is about, bound it on `{field}` by the profile's own principal claim, or make the change through a Proposal Action"
        ),
    ));
}

/// The Record type and field each Action's `subject.field` reads.
fn subject_fields(
    actions: &BTreeMap<String, crate::immediate_actions::CollectedActionSource>,
) -> BTreeSet<(String, String)> {
    actions
        .values()
        .filter_map(|collected| {
            let action = &collected.source;
            let ActionExecutionSource::Proposal { proposal } = &action.execution else {
                return None;
            };
            let subject = proposal.subject.as_ref()?;
            let field = subject.field.as_ref()?;
            action
                .inputs
                .iter()
                .find(|input| input.id == subject.input)
                .and_then(|input| match &input.field_type {
                    FieldTypeSource::Reference { target, .. } => {
                        Some((target.clone(), field.clone()))
                    }
                    _ => None,
                })
        })
        .collect()
}

/// Whether a grant's rows let its writer name anyone in `field`: it is
/// bounded, yet not on `field` by the profile's own principal claim. A grant
/// with no boundary at all is unrestricted by the author's choice.
fn bounded_off_field(
    rows: &[RowBoundarySource],
    memberships: &[MembershipRowBoundarySource],
    field: &str,
    principal_claim: Option<&str>,
) -> bool {
    (!rows.is_empty() || !memberships.is_empty())
        && !rows.iter().any(|row| {
            row.field == field
                && row.operator == BoundaryOperator::Equals
                && Some(row.claim.as_str()) == principal_claim
        })
}

/// Whether a plan can set `field` of `record_type` with no person deciding:
/// an immediate Action, or a Proposal Action with no required review that the
/// built-in executor applies. A reviewed or manually applied Proposal puts a
/// person between the writer and the write.
fn plan_sets_field(action: &ActionSource, record_type: &str, field: &str) -> bool {
    if let ActionExecutionSource::Proposal { proposal } = &action.execution {
        if matches!(
            proposal.review,
            crate::contract::ProposalReviewSource::Required { .. }
        ) || matches!(
            proposal.application,
            crate::contract::ProposalApplicationSource::Manual {}
        ) {
            return false;
        }
    }
    match &action.plan {
        ActionPlanSource::Fixed { effects } => effects.iter().any(|effect| {
            crate::membership::writes_target(action, &effect.target, record_type)
                && matches!(effect.operation, Operation::Create | Operation::Patch)
                && effect.set.contains_key(field)
        }),
        ActionPlanSource::Function { writes, .. } => writes.iter().any(|ceiling| {
            crate::membership::writes_target(action, &ceiling.target, record_type)
                && matches!(ceiling.operation, Operation::Create | Operation::Patch)
                && ceiling.fields.iter().any(|candidate| candidate == field)
        }),
    }
}

/// Refuse a bounded grant that can set a field a Proposal subject is read
/// from: a direct Create, Batch, Import or Patch of it, or an Action whose
/// plan sets it with no person deciding. Unrestricted grants, grants bounded
/// on the field by their own principal, and reviewed or manually applied
/// Proposal Actions stay admitted.
pub(crate) fn validate_field_writes(
    project: &RegistryProject,
    actions: &BTreeMap<String, crate::immediate_actions::CollectedActionSource>,
    entities: &BTreeMap<String, EntitySource>,
    errors: &mut Vec<Diagnostic>,
) {
    let principal_claim = |profile: &str| {
        project
            .access_profiles
            .iter()
            .find(|candidate| candidate.id == profile)
            .map(|candidate| candidate.principal_claim.as_str())
    };
    for (record_type, field) in subject_fields(actions) {
        let Some(entity) = entities.get(&record_type) else {
            continue;
        };
        for grant in &entity.access_profiles {
            let memberships = grant
                .membership_boundaries
                .iter()
                .map(|boundary| boundary.entry())
                .collect::<Vec<_>>();
            let writes = grant.operations.iter().any(|operation| {
                matches!(
                    operation,
                    Operation::Create | Operation::Batch | Operation::Import | Operation::Patch
                )
            }) && grant.writable_fields.contains(&field);
            if writes
                && bounded_off_field(
                    &grant.row_boundaries,
                    &memberships,
                    &field,
                    principal_claim(&grant.id),
                )
            {
                refuse(
                    &format!(
                        "recordTypes[id={record_type}].accessProfiles[id={}].writableFields",
                        grant.id
                    ),
                    &record_type,
                    &field,
                    errors,
                );
            }
        }
        for profile in &project.access_profiles {
            for grant in &profile.permissions.actions {
                let Some(target) = grant
                    .targets
                    .iter()
                    .find(|target| target.entity == record_type)
                else {
                    continue;
                };
                if bounded_off_field(
                    &target.row_boundaries,
                    &target.membership_row_boundaries,
                    &field,
                    Some(profile.principal_claim.as_str()),
                ) && actions.get(&grant.action).is_some_and(|collected| {
                    plan_sets_field(&collected.source, &record_type, &field)
                }) {
                    refuse(
                        &format!(
                            "accessProfiles[id={}].permissions.actions[action={}].targets[recordType={record_type}]",
                            profile.id, grant.action
                        ),
                        &record_type,
                        &field,
                        errors,
                    );
                }
            }
        }
    }
}
