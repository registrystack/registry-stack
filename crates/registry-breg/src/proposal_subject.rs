// SPDX-License-Identifier: Apache-2.0
//! A Record field a Proposal subject is read from decides who may follow
//! that Proposal, so writing it is authority, as writing a membership
//! principal is.

use std::collections::{BTreeMap, BTreeSet};

use crate::contract::{
    ActionExecutionSource, ActionPlanSource, ActionSource, BoundaryOperator, EntitySource,
    FieldTypeSource, Operation, ProjectAccessProfileSource, ProposalOperation, RegistryProject,
    RowBoundarySource,
};
use crate::diagnostics::Diagnostic;

fn refuse(location: &str, record_type: &str, field: &str, errors: &mut Vec<Diagnostic>) {
    errors.push(Diagnostic::error(
        "breg.proposal.subject-field-write",
        location,
        &format!(
            "`{record_type}.{field}` names the subject of a Proposal, so whoever writes it chooses who may follow that Proposal. Grant this write without row boundaries to staff who may decide who a Record is about, bound it on `{field}` by the profile's own principal claim, or use a Proposal Action with required review or manual application"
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
    has_memberships: bool,
    field: &str,
    principal_claim: &str,
) -> bool {
    (!rows.is_empty() || has_memberships)
        && !rows.iter().any(|row| {
            row.field == field
                && row.operator == BoundaryOperator::Equals
                && row.claim() == Some(principal_claim)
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

fn plan_target_grants<'a>(
    profile: &'a ProjectAccessProfileSource,
    record_type: &'a str,
) -> impl Iterator<Item = (&'static str, &'a str, &'a [RowBoundarySource], bool)> {
    let actions = profile.permissions.actions.iter().filter_map(move |grant| {
        let target = grant
            .targets
            .iter()
            .find(|target| target.entity == record_type)?;
        Some((
            "actions",
            grant.action.as_str(),
            target.row_boundaries.as_slice(),
            !target.membership_row_boundaries.is_empty(),
        ))
    });
    // Submit freezes the plan under its own target grant and can enqueue
    // automatic application. Draft edits cannot freeze a plan, and recovery
    // uses the plan already frozen by Submit.
    let proposals = profile
        .permissions
        .proposals
        .iter()
        .filter(|grant| grant.operations.contains(&ProposalOperation::Submit))
        .filter_map(move |grant| {
            let target = grant
                .targets
                .iter()
                .find(|target| target.record_type == record_type)?;
            Some((
                "proposals",
                grant.action.as_str(),
                target.row_boundaries.as_slice(),
                !target.membership_row_boundaries.is_empty(),
            ))
        });
    actions.chain(proposals)
}

/// Refuse a bounded grant that can set a field a Proposal subject is read
/// from: a direct Create, Batch, Import or Patch of it, or an Action or
/// Proposal Submit grant whose plan sets it with no person deciding.
/// Unrestricted grants, grants bounded on the field by their own principal,
/// and reviewed or manually applied Proposal Actions stay admitted.
pub(crate) fn validate_field_writes(
    project: &RegistryProject,
    actions: &BTreeMap<String, crate::immediate_actions::CollectedActionSource>,
    entities: &BTreeMap<String, EntitySource>,
    errors: &mut Vec<Diagnostic>,
) {
    for (record_type, field) in subject_fields(actions) {
        let Some(entity) = entities.get(&record_type) else {
            continue;
        };
        for grant in &entity.access_profiles {
            let writes = grant.operations.iter().any(|operation| {
                matches!(
                    operation,
                    Operation::Create | Operation::Batch | Operation::Import | Operation::Patch
                )
            }) && grant.writable_fields.contains(&field);
            if writes
                && bounded_off_field(
                    &grant.row_boundaries,
                    !grant.membership_boundaries.is_empty(),
                    &field,
                    &grant.principal_claim,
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
            for (surface, action, rows, has_memberships) in
                plan_target_grants(profile, &record_type)
            {
                if bounded_off_field(rows, has_memberships, &field, &profile.principal_claim)
                    && actions.get(action).is_some_and(|collected| {
                        plan_sets_field(&collected.source, &record_type, &field)
                    })
                {
                    refuse(
                        &format!(
                            "accessProfiles[id={}].permissions.{surface}[action={action}].targets[recordType={record_type}]",
                            profile.id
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plan_targets_include_action_and_proposal_write_permissions() {
        let target = serde_json::json!({"recordType":"entry","rowBoundaries":"unrestricted"});
        let profile = serde_json::from_value(serde_json::json!({
            "id":"editor", "principalClaim":"sub", "requiredScopes":["entry:edit"],
            "permissions": {
                "actions":[
                    {"action":"update-entry", "operations":["invoke"], "targets":[target.clone()]},
                    {"action":"propose-change", "operations":["start"], "targets":[target.clone()]}
                ],
                "proposals":[
                    {"action":"propose-change", "operations":["submit"], "targets":[target.clone()]},
                    {"action":"previous-change", "operations":["get","list"], "targets":[target.clone()]},
                    {"action":"review-draft", "operations":["get","edit"], "targets":[target]}
                ]
            }
        }))
        .expect("profile parses");

        assert_eq!(
            plan_target_grants(&profile, "entry")
                .map(|(surface, action, ..)| (surface, action))
                .collect::<Vec<_>>(),
            [
                ("actions", "update-entry"),
                ("actions", "propose-change"),
                ("proposals", "propose-change"),
            ]
        );
    }
}
