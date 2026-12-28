// SPDX-License-Identifier: Apache-2.0
//! Host-owned patch values and external decisions over a single locked subject.

use super::*;
use crate::contract::{ActorKindSource, ApprovalGuardSource, Classification, SystemValueSource};
use crate::model::CompiledField;

fn conditional_patch(action: &ActionSource) -> bool {
    !action.is_proposal()
        && action.concurrency().is_condition_required()
        && action.evidence.is_empty()
        && action.commit_guards.evidence.is_empty()
        && !action.effects().is_empty()
        && action
            .effects()
            .iter()
            .all(|effect| effect.attachments.is_empty())
}

pub(super) fn compile_patch_value(
    action: &ActionSource,
    effect: &ActionEffectSource,
    field: &CompiledField,
    value: &ActionValueSource,
    inputs: &BTreeMap<&str, &CompiledActionInput>,
    errors: &mut Vec<Diagnostic>,
) -> Option<CompiledPlanValue> {
    if conditional_patch(action)
        && effect.operation == Operation::Patch
        && value.from_effect.is_none()
        && value.value.is_none()
        && field.encryption.is_none()
    {
        match (value.from_system, &value.from_field, value.on_missing) {
            (Some(source), None, None) => {
                let allowed = match source {
                    SystemValueSource::RequestTime => {
                        matches!(field.field_type, FieldTypeSource::Timestamp)
                    }
                    SystemValueSource::PreviousRevision => {
                        matches!(field.field_type, FieldTypeSource::Int64)
                    }
                    _ => {
                        field.classification == Classification::Restricted
                            && matches!(field.field_type, FieldTypeSource::String { .. })
                    }
                };
                if allowed {
                    return Some(CompiledPlanValue::FromSystem { source });
                }
            }
            (None, Some(input), Some(_))
                if !field.required
                    && !matches!(field.field_type, FieldTypeSource::Reference { .. })
                    && inputs.get(input.as_str()).is_some_and(|input| {
                        !input.required
                            && compatible_field_types(&input.field_type, &field.field_type)
                    }) =>
            {
                return Some(CompiledPlanValue::FromInputOrClear {
                    input: input.clone(),
                });
            }
            _ => {}
        }
    }
    errors.push(Diagnostic::error("breg.action.system-value-invalid", format!("actions[].plan.effects[].set.{}", field.id),
        "Use one compatible system value or clear an optional scalar from an optional input on a conditional immediate patch"));
    None
}

pub(super) fn validate_sources(action: &CompiledAction, errors: &mut Vec<Diagnostic>) {
    let uses_human = action
        .effects
        .iter()
        .flat_map(|effect| &effect.mutations)
        .any(|mutation| {
            matches!(
                mutation,
                CompiledPlanMutation::Set {
                    value: CompiledPlanValue::FromSystem {
                        source: SystemValueSource::HumanIssuer
                            | SystemValueSource::HumanPrincipalClaim
                            | SystemValueSource::HumanSubject
                    },
                    ..
                }
            )
        });
    if uses_human
        && (action.permissions.is_empty()
            || action
                .permissions
                .iter()
                .any(|permission| permission.actor_kind != Some(ActorKindSource::Human)))
    {
        errors.push(Diagnostic::error(
            "breg.action.system-value-invalid",
            "actions[].plan.effects[].set",
            "An Action that records a human identity must require a human caller on every grant",
        ));
    }
}

fn trusted_fields(guard: &ApprovalGuardSource) -> [(&String, SystemValueSource); 4] {
    [
        (&guard.initiator.issuer, SystemValueSource::HumanIssuer),
        (
            &guard.initiator.principal_claim,
            SystemValueSource::HumanPrincipalClaim,
        ),
        (&guard.initiator.subject, SystemValueSource::HumanSubject),
        (&guard.first_submitted_at, SystemValueSource::RequestTime),
    ]
}

fn subject<'a>(
    action: &ActionSource,
    guard: &ApprovalGuardSource,
    inputs: &BTreeMap<&str, &CompiledActionInput>,
    entities: &'a BTreeMap<String, CompiledEntity>,
    authorities: &[crate::contract::ReviewAuthoritySource],
) -> Option<&'a CompiledEntity> {
    let policy = registry_review_protocol::PolicySelection {
        id: guard.policy.id.clone(),
        version: Some(guard.policy.version.clone()?),
        digest: Some(
            registry_review_protocol::ContentDigest::parse(guard.policy.digest.as_ref()?.as_str())
                .ok()?,
        ),
    };
    policy.check().ok()?;
    if !conditional_patch(action)
        || !authorities.iter().any(|item| {
            item.id == guard.authority
                && item.protocol == "id.registrystack.org/protocols/review/v1"
        })
        || !action.effects().iter().any(|effect| {
            effect.operation == Operation::Patch
                && effect.target.from_field.as_ref() == Some(&guard.target)
        })
        || guard.request == guard.result
        || guard.subject_fields.is_empty()
    {
        return None;
    }
    let required = |id: &String| {
        inputs
            .get(id.as_str())
            .copied()
            .filter(|input| input.required)
    };
    let FieldTypeSource::Reference { target, .. } = &required(&guard.target)?.field_type else {
        return None;
    };
    let entity = entities.get(target)?;
    for id in [&guard.request, &guard.result] {
        if !matches!(required(id)?.field_type, FieldTypeSource::Uuid) {
            return None;
        }
    }
    let submission = required(&guard.submission)?;
    if submission.classification != Classification::Restricted
        || !matches!(
            submission.field_type,
            FieldTypeSource::String {
                max_length: 1..=65536,
                ..
            }
        )
    {
        return None;
    }
    let trusted = trusted_fields(guard);
    let mut names = BTreeSet::new();
    for field in &guard.subject_fields {
        let name = entity.api_field_name(field)?;
        if entity.fields.get(field)?.encryption.is_some()
            || matches!(name, "recordId" | "revision")
            || trusted.iter().any(|(id, _)| *id == field)
        {
            return None;
        }
    }
    for field in &guard.context_fields {
        if !guard.subject_fields.contains(field) || !names.insert(entity.api_field_name(field)?) {
            return None;
        }
    }
    for id in &guard.context_inputs {
        let input = required(id)?;
        if [&guard.submission, &guard.request, &guard.result].contains(&id)
            || matches!(
                input.field_type,
                FieldTypeSource::Reference { .. }
                    | FieldTypeSource::Structured { .. }
                    | FieldTypeSource::Crs84Point { .. }
                    | FieldTypeSource::Crs84Polygon { .. }
            )
            || !names.insert(&input.api_name)
        {
            return None;
        }
    }
    for id in &guard.context_files {
        let input = required(id)?;
        // Files received with an answer belong to the authenticated display.
        // They are neither new approval results nor Record patch values.
        if guard.required_answers.is_empty()
            || id == &guard.submission
            || guard.result_fields.contains(id)
            || guard.result_files.contains(id)
            || input.classification != Classification::Restricted
            || !matches!(
                input.field_type,
                FieldTypeSource::String {
                    max_length: 1..=65536,
                    ..
                }
            )
            || !names.insert(&input.api_name)
            || action.title_field.as_ref() == Some(id)
            || action
                .effects()
                .iter()
                .flat_map(|effect| effect.set.values())
                .any(|value| value.from_field.as_ref() == Some(id))
        {
            return None;
        }
    }
    for id in guard.result_fields.iter().chain(&guard.result_files) {
        let input = required(id)?;
        if [
            &guard.submission,
            &guard.request,
            &guard.result,
            &guard.target,
        ]
        .contains(&id)
            || matches!(input.field_type, FieldTypeSource::Reference { .. })
        {
            return None;
        }
        if guard.result_files.contains(id)
            && (guard.context_inputs.contains(id)
                || guard.result_fields.contains(id)
                || input.classification != Classification::Restricted
                || !matches!(
                    input.field_type,
                    FieldTypeSource::String {
                        max_length: 1..=65536,
                        ..
                    }
                ))
        {
            return None;
        }
    }
    // Every caller-controlled term must be covered by the submitted
    // display or by the exact signed result. A required input alone says
    // nothing about whether the reviewer authorized its value.
    if inputs.values().any(|input| {
        let term = &input.id;
        ![
            &guard.target,
            &guard.request,
            &guard.result,
            &guard.submission,
        ]
        .contains(&term)
            && !guard.context_inputs.contains(term)
            && !guard.context_files.contains(term)
            && !guard.result_fields.contains(term)
            && !guard.result_files.contains(term)
    }) {
        return None;
    }
    for (field, source) in trusted {
        let field = entity.fields.get(field)?;
        if field.encryption.is_some()
            || match source {
                SystemValueSource::RequestTime => {
                    !matches!(field.field_type, FieldTypeSource::Timestamp)
                }
                _ => {
                    field.classification != Classification::Restricted
                        || !matches!(field.field_type, FieldTypeSource::String { .. })
                }
            }
        {
            return None;
        }
    }
    Some(entity)
}

pub(super) fn validate(
    action: &ActionSource,
    guard: &ApprovalGuardSource,
    inputs: &BTreeMap<&str, &CompiledActionInput>,
    entities: &BTreeMap<String, CompiledEntity>,
    authorities: &[crate::contract::ReviewAuthoritySource],
    uses: &mut Vec<CompiledActionTargetUse>,
    errors: &mut Vec<Diagnostic>,
) {
    let Some(entity) = subject(action, guard, inputs, entities, authorities) else {
        errors.push(Diagnostic::error("breg.action.approval-invalid", "actions[].commitGuards.approval",
            "Name a declared authority, an exact policy, a conditional patch target, required receipt inputs and unambiguous stored subject and snapshot fields"));
        return;
    };
    let fields = guard.subject_fields.iter().cloned().chain(
        trusted_fields(guard)
            .into_iter()
            .map(|(field, _)| field.clone()),
    );
    let source = CompiledActionTargetUseSource::Input {
        input: guard.target.clone(),
    };
    if let Some(item) = uses
        .iter_mut()
        .find(|item| item.operation == Operation::Get && item.source == source)
    {
        item.fields.extend(fields);
    } else {
        uses.push(CompiledActionTargetUse {
            entity_id: entity.id.clone(),
            operation: Operation::Get,
            source,
            fields: fields.collect(),
            condition_required: false,
        });
    }
}

// Inspect the complete Action inventory, including module and scripted write
// ceilings. An ordinary writable string is never identity evidence.
pub(super) fn validate_writers(
    actions: &[CompiledAction],
    entities: &BTreeMap<String, CompiledEntity>,
    errors: &mut Vec<Diagnostic>,
) {
    for action in actions {
        let Some(guard) = &action.approval else {
            continue;
        };
        let Some(entity) = action.target_uses.iter().find(|item| {
            matches!(&item.source, CompiledActionTargetUseSource::Input { input } if input == &guard.target)
        }).and_then(|item| entities.get(&item.entity_id)) else {
            continue;
        };
        if !guard.answer_groups.is_empty() {
            validate_answer_groups(action, guard, entity, entities, errors);
        }
        if !trusted_writers(actions, entity, trusted_fields(guard), None) {
            errors.push(Diagnostic::error(
                "breg.action.approval-invalid",
                format!("actions[{}].commitGuards.approval", action.id),
                "Record the complete initiator together and use only the corresponding system values for the initiator and first filing time",
            ));
        }
    }
}

fn validate_answer_groups(
    action: &CompiledAction,
    guard: &ApprovalGuardSource,
    root: &CompiledEntity,
    entities: &BTreeMap<String, CompiledEntity>,
    errors: &mut Vec<Diagnostic>,
) {
    let path = format!("actions[{}].commitGuards.approval", action.id);
    if guard
        .required_answers
        .iter()
        .any(|role| registry_review_protocol::ReviewProgressCode::parse(role).is_err())
    {
        errors.push(Diagnostic::error(
            "breg.action.approval-invalid",
            format!("{path}.requiredAnswers"),
            "Use review role ids with at most 64 lowercase letters, digits, hyphens or underscores, starting with a letter",
        ));
    }
    for (role, group) in &guard.answer_groups {
        let location = format!("{path}.answerGroups[{role}]");
        if !guard.required_answers.contains(role) {
            errors.push(Diagnostic::error(
                "breg.action.approval-invalid",
                location.clone(),
                "Name the group role in requiredAnswers alongside the single answers",
            ));
        }
        let Some(read) = root
            .read_paths
            .get(&group.relationship)
            .filter(|read| registry_review_protocol::ReviewProgressCode::parse(&read.id).is_ok())
        else {
            errors.push(Diagnostic::error(
                "breg.action.approval-invalid",
                format!("{location}.relationship"),
                "Name a read path on the approval target with a valid review identifier",
            ));
            continue;
        };
        if action.effects.iter().any(|effect| {
            effect.target.entity_id == read.through || effect.target.entity_id == read.to
        }) {
            errors.push(Diagnostic::error(
                "breg.action.approval-invalid",
                location.clone(),
                "Keep writes to the approved relationship and its members outside this Action",
            ));
        }
        // A complete set cannot be checked through a projection which
        // could silently hide a member. Never elevate the invoking profile.
        for grant in action
            .permissions
            .iter()
            .filter(|p| p.operations.contains(&Operation::Invoke))
        {
            let id = &grant.profile_id;
            let complete = root.access_profiles.get(id).is_some_and(|profile| {
                profile.row_boundaries.is_empty()
                    && profile.membership_boundaries.is_empty()
                    && profile.require_consent.is_empty()
                    && profile.read_paths.iter().any(|p| p.path == read.id)
            }) && [&root.id, &read.through, &read.to].iter().all(|entity| {
                entities.get(*entity).is_some_and(|entity| {
                    !crate::disclosure::plan(entity, id).may_withhold_record()
                })
            });
            if !complete {
                errors.push(Diagnostic::error(
                    "breg.action.approval-invalid",
                    location.clone(),
                    &format!("Use an invoking profile with an unrestricted read path and no concealed records. Check profile `{id}` and read path `{}`", read.id),
                ));
            }
        }
    }
}

fn trusted_writers(
    actions: &[CompiledAction],
    entity: &CompiledEntity,
    trusted: [(&String, SystemValueSource); 4],
    predecessor: Option<&String>,
) -> bool {
    let protected = || {
        trusted
            .into_iter()
            .chain(predecessor.map(|field| (field, SystemValueSource::PreviousRevision)))
    };
    let mut found = BTreeSet::new();
    for (field, _) in protected() {
        if entity
            .access_profiles
            .values()
            .any(|permission| permission.writable_fields.contains(field))
        {
            return false;
        }
    }
    for writer in actions {
        if writer.handler.is_some()
            && writer.target_uses.iter().any(|usage| {
                usage.entity_id == entity.id
                    && matches!(usage.operation, Operation::Create | Operation::Patch)
                    && protected().any(|(field, _)| usage.fields.contains(field))
            })
        {
            return false;
        }
        for effect in writer
            .effects
            .iter()
            .filter(|effect| effect.target.entity_id == entity.id)
        {
            let mut recorded = BTreeSet::new();
            for mutation in &effect.mutations {
                let field = match mutation {
                    CompiledPlanMutation::Set { field, .. }
                    | CompiledPlanMutation::Clear { field } => field,
                };
                let Some((_, expected)) = protected().find(|(name, _)| *name == field) else {
                    continue;
                };
                if !matches!(mutation, CompiledPlanMutation::Set { value: CompiledPlanValue::FromSystem {source}, .. } if *source == expected)
                {
                    return false;
                }
                recorded.insert(field);
                found.insert(field);
            }
            if recorded.is_empty() {
                continue;
            }
            // A resubmission may preserve first filing time, but may never
            // combine the issuer of one caller with another caller's subject.
            if trusted[..3]
                .iter()
                .any(|(field, _)| !recorded.contains(*field))
            {
                return false;
            }
            // A correction must replace the entire human tuple together with
            // the locked predecessor. A first filing sets only the time.
            if let Some(previous) = predecessor {
                if recorded.contains(previous) == recorded.contains(trusted[3].0) {
                    return false;
                }
            }
        }
    }
    found.len() == protected().count()
}

/// Describe only complete, caller-readable filing tuples recorded by one
/// human transition. Recheck all writers even for a register with no approval
/// guard. No policy names, hidden field names or values enter this descriptor.
#[cfg(feature = "runtime")]
pub(crate) fn trusted_filing_digests(
    actions: &[CompiledAction],
    entity: &CompiledEntity,
    readable: &BTreeSet<String>,
) -> BTreeSet<String> {
    use SystemValueSource::{
        HumanIssuer, HumanPrincipalClaim, HumanSubject, PreviousRevision, RequestTime,
    };
    let effects = actions
        .iter()
        .flat_map(|action| &action.effects)
        .filter(|effect| effect.target.entity_id == entity.id);
    let predecessors = effects
        .clone()
        .flat_map(|effect| &effect.mutations)
        .filter_map(|mutation| match mutation {
            CompiledPlanMutation::Set {
                field,
                value:
                    CompiledPlanValue::FromSystem {
                        source: PreviousRevision,
                    },
            } if readable.contains(field) => Some(field),
            _ => None,
        })
        .collect::<BTreeSet<_>>();
    let filings = effects.filter_map(|effect| {
        let field = |source| {
            let mut matching = effect
                .mutations
                .iter()
                .filter_map(|mutation| match mutation {
                    CompiledPlanMutation::Set {
                        field,
                        value: CompiledPlanValue::FromSystem { source: actual },
                    } if source == *actual && readable.contains(field) => Some(field),
                    _ => None,
                });
            let first = matching.next()?;
            matching.next().is_none().then_some((first, source))
        };
        Some([
            field(HumanIssuer)?,
            field(HumanPrincipalClaim)?,
            field(HumanSubject)?,
            field(RequestTime)?,
        ])
    });
    let mut digests = BTreeSet::new();
    for tuple in filings {
        if !trusted_writers(actions, entity, tuple, None) {
            continue;
        }
        let Some(names) = tuple
            .iter()
            .map(|(id, _)| entity.api_field_name(id))
            .collect::<Option<Vec<_>>>()
        else {
            continue;
        };
        digests.insert(crate::artifacts::binding_digest(
            &serde_json::json!({"version":1,"fields":names}),
        ));
        for &field in &predecessors {
            let Some(name) = entity.api_field_name(field) else {
                continue;
            };
            if trusted_writers(actions, entity, tuple, Some(field)) {
                digests.insert(crate::artifacts::binding_digest(
                    &serde_json::json!({"version":1,"fields":names,"previousRevision":name}),
                ));
            }
        }
    }
    digests
}
