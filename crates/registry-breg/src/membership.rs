// SPDX-License-Identifier: Apache-2.0
//! One-hop current membership checks over governed stored records.

use std::collections::{BTreeMap, BTreeSet};

use crate::contract::{
    ActionPlanSource, ActionSource, EntitySource, ExpandedMembershipBoundarySource,
    FieldTypeSource, MembershipBoundarySource, MembershipDeclarationSource,
    MembershipRowBoundarySource, Operation, ProposalOperation, RegistryProject, RowBoundarySource,
};
use crate::diagnostics::Diagnostic;
use crate::generated_ddl::{quote_identifier, quote_literal, DdlStatementKind};
use crate::model::{
    CompiledAction, CompiledActionExecution, CompiledActionInventory, CompiledEntity,
    CompiledMembershipBoundary,
};
use crate::physical_names::hex_prefix;
use sha2::{Digest, Sha256};

/// The canonical identifier every Record type carries. As a membership
/// boundary field it names the protected row's own `record_id`.
pub(crate) const CANONICAL_ID: &str = "id";

pub(crate) fn validate(
    project: &RegistryProject,
    actions: &BTreeMap<String, crate::immediate_actions::CollectedActionSource>,
    entities: &BTreeMap<String, EntitySource>,
    hook_profiles: &BTreeSet<&str>,
    errors: &mut Vec<Diagnostic>,
) {
    for entity in entities.values() {
        validate_declaration(project, entity, entities, errors);
        for profile in &entity.access_profiles {
            let location = format!(
                "recordTypes[id={}].accessProfiles[id={}].rowBoundaries",
                entity.id, profile.id
            );
            let has_membership = !profile.membership_boundaries.is_empty();
            let writes = profile.operations.iter().copied().any(is_record_write);
            let writes_membership = entity.membership.is_some()
                && (writes
                    || profile.operations.contains(&Operation::Import)
                    || profile.operations.contains(&Operation::Batch));
            validate_write_admission(
                profile.required_scopes.is_empty(),
                profile.requester_clients.is_empty(),
                !hook_profiles.contains(profile.id.as_str()),
                &profile.principal_claim,
                writes,
                writes_membership.then_some(MembershipWrite::Direct),
                &profile.row_boundaries,
                has_membership,
                &location,
                errors,
            );
            if !has_membership {
                continue;
            }
            if profile.operations.contains(&Operation::Import) {
                errors.push(Diagnostic::error(
                    "breg.access.membership-import-unsupported",
                    &location,
                    "Import grants cannot use a membership entry in rowBoundaries.",
                ));
            }
            if profile.operations.iter().any(|operation| {
                !matches!(
                    operation,
                    Operation::Get
                        | Operation::Lookup
                        | Operation::List
                        | Operation::Revisions
                        | Operation::Snapshot
                        | Operation::Create
                        | Operation::Patch
                        | Operation::Tombstone
                        | Operation::Batch
                        | Operation::Import
                        | Operation::Reference
                )
            }) || (!profile.writable_fields.is_empty()
                && !writes
                && !profile.operations.contains(&Operation::Import))
            {
                refuse_membership_write(&location, errors);
            }
            if profile.spatial_queries.is_some() {
                errors.push(Diagnostic::error("breg.access.membership-spatial-unsupported", &location,
                    "spatial bbox uses a separate database authority role; use a directly authorized bbox profile or ordinary membership-filtered reads"));
            }
            let entries = profile
                .membership_boundaries
                .iter()
                .map(MembershipBoundarySource::entry)
                .collect::<Vec<_>>();
            let writes_rows = writes
                || profile.operations.contains(&Operation::Batch)
                || profile.operations.contains(&Operation::Import);
            for source in validate_entries(
                entity,
                &profile.id,
                &entries,
                writes_rows,
                entities,
                &location,
                errors,
            ) {
                if let Some(requirements) = &source.access_requirements {
                    crate::access::check_profile_authority(
                        requirements,
                        &profile.required_scopes,
                        &profile.required_purposes,
                        &location,
                        errors,
                    );
                }
            }
        }
        for profile in &entity.access_profiles {
            for grant in &profile.read_paths {
                let Some(path) = entity.read_paths.iter().find(|path| path.id == grant.path) else {
                    continue;
                };
                if [&path.through, &path.to].iter().any(|id| {
                    entities.get(*id).is_some_and(|target| {
                        target
                            .access_profiles
                            .iter()
                            .any(|candidate| !candidate.membership_boundaries.is_empty())
                    })
                }) {
                    errors.push(Diagnostic::error("breg.access.membership-read-path-target", format!("recordTypes[id={}].accessProfiles[id={}].readPaths", entity.id, profile.id),
                        "relationship target membership boundaries are not inherited from the root profile; use the protected entity's direct read route"));
                }
            }
        }
    }
    validate_target_entries(project, actions, entities, hook_profiles, errors);
    validate_source_writes(project, actions, entities, errors);
    validate_source_key_writes(project, actions, entities, errors);
    validate_within_action_moves(project, actions, entities, errors);
    validate_within_source_profiles(project, entities, errors);
}

/// A membership source that anchors `within` assigns people to places in a
/// hierarchy, and one assignment opens every profile the source lists. Each of
/// those profiles must also require a scope, so an assignment alone never
/// grants a role.
fn validate_within_source_profiles(
    project: &RegistryProject,
    entities: &BTreeMap<String, EntitySource>,
    errors: &mut Vec<Diagnostic>,
) {
    let records = entities
        .values()
        .flat_map(|entity| &entity.access_profiles)
        .flat_map(|grant| &grant.membership_boundaries)
        .map(MembershipBoundarySource::entry);
    let targets = project
        .access_profiles
        .iter()
        .flat_map(|profile| {
            let permissions = &profile.permissions;
            permissions
                .actions
                .iter()
                .flat_map(|grant| &grant.targets)
                .flat_map(|target| &target.membership_row_boundaries)
                .chain(
                    permissions
                        .proposals
                        .iter()
                        .flat_map(|grant| &grant.targets)
                        .flat_map(|target| &target.membership_row_boundaries),
                )
        })
        .cloned();
    let anchors = records
        .chain(targets)
        .filter(|entry| entry.within.is_some())
        .map(|entry| entry.membership)
        .collect::<BTreeSet<_>>();
    // A module can declare a profile on its Record types alone.
    let scopeless = project
        .access_profiles
        .iter()
        .filter(|profile| profile.required_scopes.is_empty())
        .map(|profile| profile.id.as_str())
        .chain(
            entities
                .values()
                .flat_map(|entity| &entity.access_profiles)
                .filter(|grant| grant.required_scopes.is_empty())
                .map(|grant| grant.id.as_str()),
        )
        .collect::<BTreeSet<_>>();
    for source in &anchors {
        let Some(declaration) = entities
            .get(source)
            .and_then(|source| source.membership.as_ref())
        else {
            continue;
        };
        for profile in declaration
            .profiles
            .iter()
            .filter(|profile| scopeless.contains(profile.as_str()))
        {
            errors.push(Diagnostic::error(
                "breg.access.within-source-profile-scopeless",
                format!("recordTypes[id={source}].membership.profiles[profile={profile}]"),
                &format!(
                    "access profile {profile} is listed on a membership source that anchors within, so an assignment alone would grant it; give the profile at least one entry in requiredScopes, or remove it from membership.profiles"
                ),
            ));
        }
    }
}

fn validate_within_action_moves(
    project: &RegistryProject,
    actions: &BTreeMap<String, crate::immediate_actions::CollectedActionSource>,
    entities: &BTreeMap<String, EntitySource>,
    errors: &mut Vec<Diagnostic>,
) {
    let mut within_fields: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for entity in entities.values() {
        for profile in &entity.access_profiles {
            for boundary in &profile.membership_boundaries {
                if boundary.entry().within.is_none() {
                    continue;
                }
                for field in boundary.target_fields() {
                    if field != CANONICAL_ID {
                        within_fields
                            .entry(entity.id.as_str())
                            .or_default()
                            .insert(field);
                    }
                }
            }
        }
    }
    for profile in &project.access_profiles {
        let targets = profile
            .permissions
            .actions
            .iter()
            .flat_map(|grant| &grant.targets)
            .map(|target| {
                (
                    target.entity.as_str(),
                    target.membership_row_boundaries.as_slice(),
                )
            })
            .chain(
                profile
                    .permissions
                    .proposals
                    .iter()
                    .flat_map(|grant| &grant.targets)
                    .map(|target| {
                        (
                            target.record_type.as_str(),
                            target.membership_row_boundaries.as_slice(),
                        )
                    }),
            );
        for (entity_id, boundaries) in targets {
            for entry in boundaries {
                if entry.within.is_none() {
                    continue;
                }
                for field in entry.target_fields() {
                    if field != CANONICAL_ID {
                        within_fields.entry(entity_id).or_default().insert(field);
                    }
                }
            }
        }
    }
    if within_fields.is_empty() {
        return;
    }
    for (action_id, collected) in actions {
        let crate::contract::ActionExecutionSource::Proposal { proposal } =
            &collected.source.execution
        else {
            continue;
        };
        if matches!(
            proposal.application,
            crate::contract::ProposalApplicationSource::Manual {}
        ) {
            continue;
        }
        let mutates_within_field = match &collected.source.plan {
            ActionPlanSource::Fixed { effects } => effects.iter().any(|effect| {
                effect.operation == Operation::Patch
                    && within_fields.iter().any(|(entity_id, fields)| {
                        writes_target(&collected.source, &effect.target, entity_id)
                            && (effect
                                .set
                                .keys()
                                .any(|field| fields.contains(field.as_str()))
                                || effect
                                    .clear
                                    .iter()
                                    .any(|field| fields.contains(field.as_str())))
                    })
            }),
            ActionPlanSource::Function { writes, .. } => writes.iter().any(|ceiling| {
                ceiling.operation == Operation::Patch
                    && within_fields.iter().any(|(entity_id, fields)| {
                        writes_target(&collected.source, &ceiling.target, entity_id)
                            && ceiling
                                .fields
                                .iter()
                                .any(|field| fields.contains(field.as_str()))
                    })
            }),
        };
        if mutates_within_field {
            errors.push(Diagnostic::error(
                "breg.action.within-field-requires-manual-apply",
                format!("actions[id={action_id}].execution.proposal.application"),
                "A Proposal Action that may change a field in a within row boundary must use manual application.",
            ));
        }
    }
}

/// Check whole grants after boundary sets and Action target uses have been
/// resolved. A profile that accepts statements needs a usable party bound
/// on every grant, including grants contributed by modules.
pub(crate) fn validate_acting_for_bounds(
    profiles: &BTreeSet<&str>,
    entities: &BTreeMap<String, CompiledEntity>,
    actions: &CompiledActionInventory,
    errors: &mut Vec<Diagnostic>,
) {
    if profiles.is_empty() {
        return;
    }
    let mut check = |path: String, explanation: Option<crate::access::ActingForExplanation>| {
        if !explanation.is_some_and(|grant| grant.usable) {
            errors.push(Diagnostic::error(
                "breg.access-profile.acting-for-unbounded",
                path,
                "on a profile with actingFor, bound every target of each grant by membership entries keyed to one Record type",
            ));
        }
    };
    for entity in entities.values() {
        for id in entity
            .access_profiles
            .keys()
            .filter(|id| profiles.contains(id.as_str()))
        {
            check(
                format!(
                    "recordTypes[id={}].accessProfiles[id={id}].rowBoundaries",
                    entity.id
                ),
                crate::acting_for::explain_grant(
                    entities,
                    crate::acting_for::record_target(entity, id),
                ),
            );
        }
    }
    for action in &actions.actions {
        for grant in &action.permissions {
            if profiles.contains(grant.profile_id.as_str()) {
                check(
                    format!(
                        "project.accessProfiles[id={}].permissions.actions[action={}].targets",
                        grant.profile_id, action.id
                    ),
                    crate::acting_for::explain_grant(entities, grant.acting_for_targets()),
                );
            }
        }
        if let CompiledActionExecution::Proposal { proposal } = &action.execution {
            for grant in &proposal.permissions {
                if profiles.contains(grant.profile_id.as_str()) {
                    check(
                        format!("project.accessProfiles[id={}].permissions.proposals[action={}].targets", grant.profile_id, action.id),
                        crate::acting_for::explain_grant(entities, grant.acting_for_targets()),
                    );
                }
            }
        }
    }
}

fn refuse_source_key_write(location: &str, errors: &mut Vec<Diagnostic>) {
    errors.push(Diagnostic::error(
        "breg.access.membership-source-key-write",
        location,
        "Use an Action with a bounded reference target to set the membership key. To change the principal or validity window of an existing row or reactivate it, use a grant bounded on the key by another membership source or an unrestricted grant.",
    ));
}

/// Whether a plan can change who holds authority, for which key or when,
/// without checking a reference. A fixed create can set the other fields
/// with a checked key. Clearing a probe field can extend authority.
fn plan_sets_key_unchecked(
    action: &ActionSource,
    source: &str,
    declaration: &MembershipDeclarationSource,
) -> bool {
    let reference_input = |input: &str| {
        action.inputs.iter().any(|candidate| {
            candidate.id == input
                && matches!(candidate.field_type, FieldTypeSource::Reference { .. })
        })
    };
    let fields = probe_fields(declaration);
    match &action.plan {
        ActionPlanSource::Fixed { effects } => effects
            .iter()
            .filter(|effect| writes_target(action, &effect.target, source))
            .any(|effect| {
                if effect
                    .clear
                    .iter()
                    .any(|field| fields.contains(&field.as_str()))
                {
                    return true;
                }
                effect.set.iter().any(|(field, value)| {
                    if *field == declaration.key {
                        // Defence in depth: compiling the plan already requires
                        // a reference field to come from a reference input or
                        // an earlier create, so no test reaches this arm alone.
                        !(value.from_field.as_deref().is_some_and(reference_input)
                            || value.from_effect.is_some())
                    } else if effect.operation == Operation::Create
                        || !fields.contains(&field.as_str())
                    {
                        false
                    } else {
                        !fixed_deactivation(field, value, declaration)
                    }
                })
            }),
        ActionPlanSource::Function { writes, .. } => writes
            .iter()
            .filter(|ceiling| writes_target(action, &ceiling.target, source))
            .any(|ceiling| {
                ceiling
                    .fields
                    .iter()
                    .any(|field| fields.contains(&field.as_str()))
            }),
    }
}

/// Whether a grant is bounded, yet not on the source's key: by claims, or by
/// a membership entry on another field. Neither checks which key it writes.
/// A grant with no boundary at all is unrestricted by the author's choice.
/// `entries` holds the listed fields of each membership entry.
fn bounded_off_key(
    rows: &[RowBoundarySource],
    entries: &[Vec<&str>],
    declaration: &MembershipDeclarationSource,
) -> bool {
    (!rows.is_empty() || !entries.is_empty()) && !bounds_key(entries, declaration)
}

/// A grant bounded only by claims on a membership source's own row cannot
/// choose which key, or for whom, that row grants authority.
fn validate_source_key_writes(
    project: &RegistryProject,
    actions: &BTreeMap<String, crate::immediate_actions::CollectedActionSource>,
    entities: &BTreeMap<String, EntitySource>,
    errors: &mut Vec<Diagnostic>,
) {
    for source in entities.values() {
        let Some(declaration) = &source.membership else {
            continue;
        };
        let fields = probe_fields(declaration);
        for grant in &source.access_profiles {
            let entries = grant
                .membership_boundaries
                .iter()
                .map(MembershipBoundarySource::target_fields)
                .collect::<Vec<_>>();
            if !bounded_off_key(&grant.row_boundaries, &entries, declaration) {
                continue;
            }
            let location = format!(
                "recordTypes[id={}].accessProfiles[id={}]",
                source.id, grant.id
            );
            if grant.operations.iter().any(|operation| {
                matches!(
                    operation,
                    Operation::Create | Operation::Batch | Operation::Import
                )
            }) {
                refuse_source_key_write(&format!("{location}.operations"), errors);
            } else if grant.operations.contains(&Operation::Patch)
                && grant
                    .writable_fields
                    .iter()
                    .any(|field| fields.contains(&field.as_str()))
            {
                // A Patch of the active flag can set it back to true.
                refuse_source_key_write(&format!("{location}.writableFields"), errors);
            }
        }
        let target_bounded_off_key =
            |rows: &[RowBoundarySource], entries: &[MembershipRowBoundarySource]| {
                let entries = entries
                    .iter()
                    .map(MembershipRowBoundarySource::target_fields)
                    .collect::<Vec<_>>();
                bounded_off_key(rows, &entries, declaration)
            };
        for profile in &project.access_profiles {
            let action_grants = profile.permissions.actions.iter().map(|grant| {
                (
                    "actions",
                    grant.action.as_str(),
                    grant
                        .targets
                        .iter()
                        .find(|target| target.entity == source.id)
                        .map(|target| {
                            target_bounded_off_key(
                                &target.row_boundaries,
                                &target.membership_row_boundaries,
                            )
                        }),
                )
            });
            let proposal_grants = profile
                .permissions
                .proposals
                .iter()
                .filter(|grant| grant.operations.iter().copied().any(is_proposal_write))
                .map(|grant| {
                    (
                        "proposals",
                        grant.action.as_str(),
                        grant
                            .targets
                            .iter()
                            .find(|target| target.record_type == source.id)
                            .map(|target| {
                                target_bounded_off_key(
                                    &target.row_boundaries,
                                    &target.membership_row_boundaries,
                                )
                            }),
                    )
                });
            for (surface, action, bounded) in action_grants.chain(proposal_grants) {
                if bounded == Some(true)
                    && actions.get(action).is_some_and(|collected| {
                        plan_sets_key_unchecked(&collected.source, &source.id, declaration)
                    })
                {
                    refuse_source_key_write(
                        &format!(
                            "accessProfiles[id={}].permissions.{surface}[action={action}].targets[recordType={}]",
                            profile.id, source.id
                        ),
                        errors,
                    );
                }
            }
        }
    }
}

/// The fields a membership probe reads on its source row besides its
/// lifecycle, which only a tombstone changes and so only removes authority.
fn probe_fields(declaration: &MembershipDeclarationSource) -> Vec<&str> {
    let mut fields = vec![
        declaration.key.as_str(),
        declaration.principal.as_str(),
        declaration.active.as_str(),
    ];
    if let Some(validity) = &declaration.validity {
        if let Some(from) = &validity.from {
            fields.push(from.as_str());
        }
        if let Some(until) = &validity.until {
            fields.push(until.as_str());
        }
    }
    fields
}

/// The membership sources any entry of `profile` bounds it through.
fn bounding_sources<'a>(
    project: &'a RegistryProject,
    entities: &'a BTreeMap<String, EntitySource>,
    profile: &str,
) -> BTreeSet<String> {
    let records = entities
        .values()
        .flat_map(|entity| &entity.access_profiles)
        .filter(|grant| grant.id == profile)
        .flat_map(|grant| &grant.membership_boundaries)
        .map(|boundary| boundary.entry().membership);
    let targets = project
        .access_profiles
        .iter()
        .filter(|candidate| candidate.id == profile)
        .flat_map(|candidate| {
            candidate
                .permissions
                .actions
                .iter()
                .flat_map(|grant| &grant.targets)
                .flat_map(|target| &target.membership_row_boundaries)
                .chain(
                    candidate
                        .permissions
                        .proposals
                        .iter()
                        .flat_map(|grant| &grant.targets)
                        .flat_map(|target| &target.membership_row_boundaries),
                )
                .map(|entry| entry.membership.clone())
        });
    records.chain(targets).collect()
}

fn fixed_deactivation(
    field: &str,
    value: &crate::contract::ActionValueSource,
    declaration: &MembershipDeclarationSource,
) -> bool {
    field == declaration.active
        && value.from_field.is_none()
        && value.from_effect.is_none()
        && value.value == Some(serde_json::Value::Bool(false))
}

/// A plan can give authority on `source` by creating a row or clearing or
/// setting a probe field, except for a fixed `false` on the active flag.
fn plan_grants_authority(
    action: &ActionSource,
    source: &str,
    declaration: &MembershipDeclarationSource,
) -> bool {
    let fields = probe_fields(declaration);
    let targets =
        |target: &crate::contract::ActionTargetSource| writes_target(action, target, source);
    match &action.plan {
        ActionPlanSource::Fixed { effects } => effects
            .iter()
            .filter(|effect| targets(&effect.target))
            .any(|effect| {
                // Defence in depth: a create must set the key, which the
                // field check below already refuses.
                effect.operation == Operation::Create
                    || effect
                        .clear
                        .iter()
                        .any(|field| fields.contains(&field.as_str()))
                    || effect.set.iter().any(|(field, value)| {
                        fields.contains(&field.as_str())
                            && !fixed_deactivation(field, value, declaration)
                    })
            }),
        ActionPlanSource::Function { writes, .. } => writes
            .iter()
            .filter(|ceiling| targets(&ceiling.target))
            .any(|ceiling| {
                ceiling.operation == Operation::Create
                    || ceiling
                        .fields
                        .iter()
                        .any(|field| fields.contains(&field.as_str()))
            }),
    }
}

fn refuse_source_write(location: &str, errors: &mut Vec<Diagnostic>) {
    errors.push(Diagnostic::error(
        "breg.access.membership-source-write",
        location,
        "A profile bounded through a membership source cannot create its rows or change its key, principal, active flag or validity window unless another membership source bounds the write on the key. A fixed active: false, a tombstone or a change to other fields cannot grant authority.",
    ));
}

/// A profile that a membership source bounds must not be able to give
/// itself, or anyone, authority through that source.
fn validate_source_writes(
    project: &RegistryProject,
    actions: &BTreeMap<String, crate::immediate_actions::CollectedActionSource>,
    entities: &BTreeMap<String, EntitySource>,
    errors: &mut Vec<Diagnostic>,
) {
    // A module can declare a profile on its Record types alone, so walk every
    // profile id a grant can carry, not only the project's.
    let profile_ids = project
        .access_profiles
        .iter()
        .map(|profile| profile.id.as_str())
        .chain(
            entities
                .values()
                .flat_map(|entity| &entity.access_profiles)
                .map(|grant| grant.id.as_str()),
        )
        .collect::<BTreeSet<_>>();
    for profile_id in profile_ids {
        let profile = project
            .access_profiles
            .iter()
            .find(|profile| profile.id == profile_id);
        for source_id in bounding_sources(project, entities, profile_id) {
            let Some((source, declaration)) = entities.get(&source_id).and_then(|source| {
                source
                    .membership
                    .as_ref()
                    .map(|declaration| (source, declaration))
            }) else {
                continue;
            };
            let fields = probe_fields(declaration);
            if let Some(grant) = source.access_profiles.iter().find(|grant| {
                grant.id == profile_id
                    && !bounds_key(
                        &grant
                            .membership_boundaries
                            .iter()
                            .filter(|boundary| boundary.record_type() != source.id)
                            .map(MembershipBoundarySource::target_fields)
                            .collect::<Vec<_>>(),
                        declaration,
                    )
            }) {
                let location = format!(
                    "recordTypes[id={}].accessProfiles[id={}]",
                    source.id, grant.id
                );
                if grant.operations.iter().any(|operation| {
                    matches!(
                        operation,
                        Operation::Create | Operation::Batch | Operation::Import
                    )
                }) {
                    refuse_source_write(&format!("{location}.operations"), errors);
                } else if grant.operations.contains(&Operation::Patch)
                    && grant
                        .writable_fields
                        .iter()
                        .any(|field| fields.contains(&field.as_str()))
                {
                    refuse_source_write(&format!("{location}.writableFields"), errors);
                }
            }
            // Action and Proposal grants exist on project profiles only.
            let Some(profile) = profile else {
                continue;
            };
            let key_bounded = |entries: &[MembershipRowBoundarySource]| {
                bounds_key(
                    &entries
                        .iter()
                        .filter(|entry| entry.membership != source.id)
                        .map(MembershipRowBoundarySource::target_fields)
                        .collect::<Vec<_>>(),
                    declaration,
                )
            };
            let action_grants = profile.permissions.actions.iter().map(|grant| {
                (
                    "actions",
                    grant.action.as_str(),
                    grant
                        .targets
                        .iter()
                        .find(|target| target.entity == source.id)
                        .map(|target| !key_bounded(&target.membership_row_boundaries)),
                )
            });
            let proposal_grants = profile
                .permissions
                .proposals
                .iter()
                .filter(|grant| grant.operations.iter().copied().any(is_proposal_write))
                .map(|grant| {
                    (
                        "proposals",
                        grant.action.as_str(),
                        grant
                            .targets
                            .iter()
                            .find(|target| target.record_type == source.id)
                            .map(|target| !key_bounded(&target.membership_row_boundaries)),
                    )
                });
            for (surface, action, unbounded) in action_grants.chain(proposal_grants) {
                // A target whose key is bounded over another source is
                // governed by the one-level rule; a missing target is
                // refused elsewhere.
                if unbounded == Some(true)
                    && actions.get(action).is_some_and(|collected| {
                        plan_grants_authority(&collected.source, &source.id, declaration)
                    })
                {
                    refuse_source_write(
                        &format!(
                            "accessProfiles[id={}].permissions.{surface}[action={action}].targets[recordType={}]",
                            profile.id, source.id
                        ),
                        errors,
                    );
                }
            }
        }
    }
}

/// Whether one of the membership entries, each given by its listed fields,
/// sits on the source's key alone. Only such an entry checks which key a write
/// sets. An entry on another field bounds that field alone, and an entry over
/// several fields admits a row through any one of them.
fn bounds_key(entries: &[Vec<&str>], declaration: &MembershipDeclarationSource) -> bool {
    entries
        .iter()
        .any(|fields| *fields == [declaration.key.as_str()])
}

fn validate_declaration(
    project: &RegistryProject,
    entity: &EntitySource,
    entities: &BTreeMap<String, EntitySource>,
    errors: &mut Vec<Diagnostic>,
) {
    let Some(declaration) = &entity.membership else {
        return;
    };
    let location = format!("recordTypes[id={}].membership", entity.id);
    let field = |id: &str| entity.fields.iter().find(|field| field.id == id);
    if !field(&declaration.key)
        .is_some_and(|field| matches!(field.field_type, FieldTypeSource::Reference { .. }))
    {
        errors.push(Diagnostic::error(
            "breg.access.membership-key-type",
            &location,
            &format!(
                "membership.key must name a stored reference field, found {}",
                declaration.key
            ),
        ));
    }
    let principal = field(&declaration.principal);
    if !principal.is_some_and(|field| {
        matches!(
            field.field_type,
            FieldTypeSource::String { .. } | FieldTypeSource::Text { .. }
        )
    }) {
        errors.push(Diagnostic::error(
            "breg.access.membership-principal-type",
            &location,
            &format!(
                "membership.principal must name a stored string or text field, found {}",
                declaration.principal
            ),
        ));
    }
    // The membership predicate compares the principal column to the
    // plaintext principal or stated actor, so ciphertext can never match.
    if principal.is_some_and(|field| field.encrypted) {
        errors.push(Diagnostic::error(
            "breg.access.membership-principal-encrypted",
            &location,
            &format!(
                "membership.principal must name a plaintext stored field, found encrypted field {}",
                declaration.principal
            ),
        ));
    }
    if !field(&declaration.active)
        .is_some_and(|field| matches!(field.field_type, FieldTypeSource::Boolean))
    {
        errors.push(Diagnostic::error(
            "breg.access.membership-active-type",
            &location,
            &format!(
                "membership.active must name a stored Boolean field, found {}",
                declaration.active
            ),
        ));
    }
    if declaration.profiles.is_empty() {
        errors.push(Diagnostic::error(
            "breg.access.membership-profiles-required",
            format!("{location}.profiles"),
            "membership.profiles must list at least one access profile this source admits; add profiles: [<profile-id>]",
        ));
    } else {
        let known_profiles = project
            .access_profiles
            .iter()
            .map(|profile| profile.id.as_str())
            .chain(
                entities
                    .values()
                    .flat_map(|candidate| &candidate.access_profiles)
                    .map(|profile| profile.id.as_str()),
            )
            .collect::<BTreeSet<_>>();
        for profile_id in declaration.profiles.iter() {
            if !known_profiles.contains(profile_id.as_str()) {
                errors.push(Diagnostic::error(
                    "breg.access-profile.unknown",
                    format!("{location}.profiles[profile={profile_id}]"),
                    &format!(
                        "membership.profiles names unknown access profile {profile_id}; declare the profile or remove it from membership.profiles"
                    ),
                ));
            }
        }
    }
    if let Some(validity) = &declaration.validity {
        if validity.from.is_none() && validity.until.is_none() {
            errors.push(Diagnostic::error(
                "breg.access.membership-validity-fields",
                &location,
                "membership.validity must declare at least one of from or until",
            ));
        }
        if let (Some(from), Some(until)) = (&validity.from, &validity.until) {
            if from == until {
                errors.push(Diagnostic::error(
                    "breg.access.membership-validity-fields",
                    &location,
                    "membership.validity.from and membership.validity.until must name distinct fields",
                ));
            }
        }
        for (member, field_id) in [("from", &validity.from), ("until", &validity.until)] {
            let Some(field_id) = field_id else {
                continue;
            };
            let candidate = field(field_id);
            if !candidate
                .is_some_and(|field| matches!(field.field_type, FieldTypeSource::Timestamp))
            {
                errors.push(Diagnostic::error(
                    "breg.access.membership-validity-type",
                    &location,
                    &format!(
                        "membership.validity.{member} must name a stored timestamp field, found {field_id}"
                    ),
                ));
            }
            if candidate.is_some_and(|field| field.encrypted) {
                errors.push(Diagnostic::error(
                    "breg.access.membership-validity-encrypted",
                    &location,
                    &format!(
                        "membership.validity.{member} must name a plaintext stored field, found encrypted field {field_id}"
                    ),
                ));
            }
        }
    }
    // A membership source's own RLS must never traverse back into the
    // protected root, even through an OR arm. It may be bounded one level
    // over a different source that is itself a leaf, and no further.
    // Consent is a probe too: a source whose grant requires consent from a
    // consent record that membership bounds could need its own probe to
    // evaluate the consent probe.
    let requires_bounded_consent = entity.access_profiles.iter().any(|profile| {
        profile
            .require_consent
            .iter()
            .any(|requirement| has_membership_entries(project, entities, &requirement.record))
    });
    if has_incoming_read_path(entities, &entity.id)
        || requires_bounded_consent
        || entity.access_profiles.iter().any(|profile| {
            profile.membership_boundaries.iter().any(|boundary| {
                !is_leaf_over(project, entities, &entity.id, &boundary.entry().membership)
            })
        })
    {
        refuse_recursive(&location, errors);
    }
    if entity
        .access_requirements
        .as_ref()
        .is_some_and(|requirements| !requirements.row_boundaries.is_empty())
    {
        errors.push(Diagnostic::error("breg.access.membership-source-row-requirement", &location,
            "Use mandatory scopes and purposes on the membership Record type. The membership predicate provides its row restriction."));
    }
}

/// Whether `source` is a membership leaf that `root`, itself a membership
/// source, may be bounded over: a different Record type that declares
/// membership, has no incoming read paths, and is bounded by no membership
/// entry anywhere, as a Record grant or as an Action or Proposal target.
/// The `source != root` and read-path checks are defence in depth: a
/// self-reference already puts an entry on the source, and the leaf's own
/// declaration refuses an incoming read path. Tests reach them only through
/// those other checks.
fn is_leaf_over(
    project: &RegistryProject,
    entities: &BTreeMap<String, EntitySource>,
    root: &str,
    source: &str,
) -> bool {
    source != root
        && entities
            .get(source)
            .is_some_and(|candidate| candidate.membership.is_some())
        && !has_incoming_read_path(entities, source)
        && !has_membership_entries(project, entities, source)
}

fn has_incoming_read_path(entities: &BTreeMap<String, EntitySource>, id: &str) -> bool {
    entities.values().any(|candidate| {
        candidate
            .read_paths
            .iter()
            .any(|path| path.through == id || path.to == id)
    })
}

fn has_membership_entries(
    project: &RegistryProject,
    entities: &BTreeMap<String, EntitySource>,
    id: &str,
) -> bool {
    entities.get(id).is_some_and(|entity| {
        entity
            .access_profiles
            .iter()
            .any(|profile| !profile.membership_boundaries.is_empty())
    }) || project.access_profiles.iter().any(|profile| {
        profile
            .permissions
            .actions
            .iter()
            .flat_map(|grant| &grant.targets)
            .any(|target| target.entity == id && !target.membership_row_boundaries.is_empty())
            || profile
                .permissions
                .proposals
                .iter()
                .flat_map(|grant| &grant.targets)
                .any(|target| {
                    target.record_type == id && !target.membership_row_boundaries.is_empty()
                })
    })
}

fn refuse_recursive(location: &str, errors: &mut Vec<Diagnostic>) {
    errors.push(Diagnostic::error(
        "breg.access.membership-source-recursive",
        location,
        "A Record type declaring membership must have no incoming read paths, cannot require consent from a consent record that membership bounds, and its membership row boundaries may only name a different membership source that has no membership row boundaries or incoming read paths.",
    ));
}

fn validate_entries<'a>(
    entity: &EntitySource,
    profile_id: &str,
    entries: &[MembershipRowBoundarySource],
    writes_rows: bool,
    entities: &'a BTreeMap<String, EntitySource>,
    location: &str,
    errors: &mut Vec<Diagnostic>,
) -> Vec<&'a EntitySource> {
    if entries.len() > 8 {
        errors.push(Diagnostic::error(
            "breg.access.membership-limit",
            location,
            "declare at most eight one-hop membership boundaries",
        ));
    }
    let mut sources = Vec::new();
    for (index, entry) in entries.iter().enumerate() {
        if let Some(within_hierarchy) = &entry.within {
            let site = format!(
                "{location}[within={within_hierarchy}:membership={}]",
                entry.membership
            );
            if entries[..index].contains(entry) {
                errors.push(Diagnostic::error(
                    "breg.access.membership-duplicate",
                    &site,
                    "each within boundary must be unique",
                ));
            }
            if entry.invalid_anchor || entry.membership.is_empty() {
                errors.push(Diagnostic::error(
                    "breg.access.within-anchor-invalid",
                    &site,
                    "within must anchor on a membership source only (no claim, operator, or value)",
                ));
                continue;
            }
            let Some(hierarchy_entity) = entities.get(within_hierarchy) else {
                errors.push(Diagnostic::error(
                    "breg.access.within-anchor-invalid",
                    &site,
                    &format!(
                        "within must name a Record type with a hierarchy declaration, found {within_hierarchy}"
                    ),
                ));
                continue;
            };
            if hierarchy_entity.hierarchy.is_none() {
                errors.push(Diagnostic::error(
                    "breg.access.within-anchor-invalid",
                    &site,
                    &format!(
                        "within target Record type {within_hierarchy} does not declare hierarchy"
                    ),
                ));
                continue;
            }
            let Some((source, declaration)) = entities.get(&entry.membership).and_then(|source| {
                source
                    .membership
                    .as_ref()
                    .map(|declaration| (source, declaration))
            }) else {
                errors.push(Diagnostic::error(
                    "breg.access.within-anchor-invalid",
                    &site,
                    &format!(
                        "within membership must name a Record type with a membership declaration, found {}",
                        entry.membership
                    ),
                ));
                continue;
            };
            let key = source
                .fields
                .iter()
                .find(|field| field.id == declaration.key);
            let key_matches_hierarchy = matches!(
                key.map(|field| &field.field_type),
                Some(FieldTypeSource::Reference { target, .. }) if target == within_hierarchy
            );
            if !key_matches_hierarchy {
                errors.push(Diagnostic::error(
                    "breg.access.within-anchor-invalid",
                    &site,
                    &format!(
                        "membership source {}.{} must reference hierarchy Record type {}",
                        source.id, declaration.key, within_hierarchy
                    ),
                ));
            }
            if entry.fields.is_empty() {
                errors.push(Diagnostic::error(
                    "breg.access.within-field-invalid",
                    &site,
                    "within fields must list at least one field",
                ));
            }
            let mut seen_fields = BTreeSet::new();
            for field_id in &entry.fields {
                if !seen_fields.insert(field_id.as_str()) {
                    errors.push(Diagnostic::error(
                        "breg.access.within-field-invalid",
                        &site,
                        &format!("within fields repeats field {field_id}"),
                    ));
                    continue;
                }
                if field_id == CANONICAL_ID {
                    if entity.id != *within_hierarchy {
                        errors.push(Diagnostic::error(
                            "breg.access.within-field-invalid",
                            &site,
                            &format!(
                                "field id may only be used with within on hierarchy Record type {within_hierarchy}"
                            ),
                        ));
                    } else if writes_rows {
                        errors.push(Diagnostic::error(
                            "breg.access.within-field-invalid",
                            &site,
                            "field id can bound only reads and Action or Proposal targets the plan does not write",
                        ));
                    }
                    continue;
                }
                let root = entity.fields.iter().find(|field| field.id == *field_id);
                let field_matches = root.is_some_and(|root| {
                    matches!(
                        &root.field_type,
                        FieldTypeSource::Reference { target, .. } if target == within_hierarchy
                    )
                });
                if !field_matches {
                    errors.push(Diagnostic::error(
                        "breg.access.within-field-invalid",
                        &site,
                        &format!(
                            "within field {field_id} must be a stored reference to hierarchy Record type {within_hierarchy}"
                        ),
                    ));
                }
            }
            if !declaration.profiles.is_empty() && !declaration.profiles.contains(profile_id) {
                errors.push(Diagnostic::error(
                    "breg.access.membership-profile-not-listed",
                    &site,
                    &format!(
                        "membership source {} does not list access profile {} in membership.profiles",
                        source.id, profile_id
                    ),
                ));
            }
            sources.push(source);
            continue;
        }
        let site = format!(
            "{location}[membership={}:field={}]",
            entry.membership, entry.field
        );
        if entries[..index].contains(entry) {
            errors.push(Diagnostic::error(
                "breg.access.membership-duplicate",
                &site,
                "each membership boundary must be unique",
            ));
        }
        let Some((source, declaration)) = entities.get(&entry.membership).and_then(|source| {
            source
                .membership
                .as_ref()
                .map(|declaration| (source, declaration))
        }) else {
            errors.push(Diagnostic::error(
                "breg.access.membership-record-type-unknown",
                &site,
                &format!(
                    "membership must name a Record type with a membership declaration, found {}",
                    entry.membership
                ),
            ));
            continue;
        };
        let root = entity.fields.iter().find(|field| field.id == entry.field);
        let key = source
            .fields
            .iter()
            .find(|field| field.id == declaration.key);
        if entry.field == CANONICAL_ID && writes_rows {
            // A create has no identifier to probe, and a write's key checks
            // read stored fields. The identifier bounds reads and targets an
            // Action or Proposal only references.
            errors.push(Diagnostic::error(
                "breg.access.membership-key-type",
                &site,
                "field id can bound only reads and Action or Proposal targets the plan does not write; bound writes by a stored reference field",
            ));
        }
        if let Some(FieldTypeSource::Reference { target, .. }) = key.map(|key| &key.field_type) {
            // The canonical identifier names the protected row itself, so it
            // matches a key that references the protected Record type.
            let matches = if entry.field == CANONICAL_ID {
                *target == entity.id
            } else {
                root.is_some_and(|root| matches!(
                    &root.field_type,
                    FieldTypeSource::Reference { target: field_target, .. } if field_target == target
                ))
            };
            if !matches {
                errors.push(Diagnostic::error(
                    "breg.access.membership-key-type",
                    &site,
                    &format!("field {} and membership.key {} must be stored references to the same Record type, or field must be id when membership.key references this Record type", entry.field, declaration.key),
                ));
            }
        }
        if !declaration.profiles.is_empty() && !declaration.profiles.contains(profile_id) {
            errors.push(Diagnostic::error(
                "breg.access.membership-profile-not-listed",
                &site,
                &format!(
                    "membership source {} does not list access profile {} in membership.profiles",
                    source.id, profile_id
                ),
            ));
        }
        sources.push(source);
    }
    sources
}

fn validate_target_entries(
    project: &RegistryProject,
    actions: &BTreeMap<String, crate::immediate_actions::CollectedActionSource>,
    entities: &BTreeMap<String, EntitySource>,
    hook_profiles: &BTreeSet<&str>,
    errors: &mut Vec<Diagnostic>,
) {
    let timer_actions = entities
        .values()
        .flat_map(|entity| entity.timers.iter().map(|timer| timer.invoke.as_str()))
        .collect::<std::collections::BTreeSet<_>>();
    for profile in &project.access_profiles {
        let hook_profile = hook_profiles.contains(profile.id.as_str());
        let targets = profile
            .permissions
            .actions
            .iter()
            .flat_map(|grant| {
                grant.targets.iter().map(move |target| {
                    (
                        "actions",
                        grant.action.as_str(),
                        target.entity.as_str(),
                        &target.membership_row_boundaries,
                        &target.row_boundaries,
                        true,
                    )
                })
            })
            .chain(profile.permissions.proposals.iter().flat_map(|grant| {
                grant.targets.iter().map(move |target| {
                    (
                        "proposals",
                        grant.action.as_str(),
                        target.record_type.as_str(),
                        &target.membership_row_boundaries,
                        &target.row_boundaries,
                        grant.operations.iter().copied().any(is_proposal_write),
                    )
                })
            }));
        for (surface, action, id, entries, rows, write_grant) in targets {
            // Invalid references receive the ordinary target diagnostics without
            // embedding authored scalar values in admission paths.
            if registry_platform_yaml::LocalId::new(action).is_err()
                || registry_platform_yaml::LocalId::new(id).is_err()
            {
                continue;
            }
            let location = format!("accessProfiles[id={}].permissions.{surface}[action={action}].targets[recordType={id}].rowBoundaries", profile.id);
            let declaration = entities
                .get(id)
                .and_then(|entity| entity.membership.as_ref());
            let source = actions.get(action).map(|action| &action.source);
            let plan_writes_target = source.is_some_and(|action| plan_writes(action, id));
            let membership_write = source
                .zip(declaration)
                .filter(|_| write_grant && plan_writes_target)
                .map(|(action, declaration)| MembershipWrite::Plan(action, id, declaration));
            validate_write_admission(
                profile.required_scopes.is_empty(),
                profile.requester_clients.is_empty(),
                !hook_profile,
                &profile.principal_claim,
                write_grant,
                membership_write,
                rows,
                !entries.is_empty(),
                &location,
                errors,
            );
            if entries.is_empty() {
                continue;
            }
            if declaration.is_some()
                && entries
                    .iter()
                    .any(|entry| !is_leaf_over(project, entities, id, &entry.membership))
            {
                refuse_recursive(&format!("recordTypes[id={id}].membership"), errors);
            }
            if surface == "actions" && hook_profile {
                errors.push(Diagnostic::error(
                    "breg.access.membership-hook-unsupported",
                    &location,
                    "A grant used by a hook cannot use a membership entry in rowBoundaries.",
                ));
            }
            if timer_actions.contains(action) {
                errors.push(Diagnostic::error(
                    "breg.access.membership-timer-unsupported",
                    &location,
                    "A grant used by a timer cannot use a membership entry in rowBoundaries.",
                ));
            }
            if let Some(entity) = entities.get(id) {
                for source in validate_entries(
                    entity,
                    &profile.id,
                    entries,
                    plan_writes_target,
                    entities,
                    &location,
                    errors,
                ) {
                    if let Some(requirements) = &source.access_requirements {
                        crate::access::check_profile_authority(
                            requirements,
                            &profile.required_scopes,
                            &profile.required_purposes,
                            &location,
                            errors,
                        );
                    }
                }
            }
        }
    }
}

pub(crate) fn is_proposal_write(operation: ProposalOperation) -> bool {
    match operation {
        ProposalOperation::Answer
        | ProposalOperation::Edit
        | ProposalOperation::Add
        | ProposalOperation::Submit
        | ProposalOperation::Revise
        | ProposalOperation::Cancel
        | ProposalOperation::Apply
        | ProposalOperation::Rebase
        | ProposalOperation::Retry
        | ProposalOperation::Message => true,
        ProposalOperation::Get
        | ProposalOperation::List
        | ProposalOperation::GetReviewStatus
        | ProposalOperation::GetReviewContext
        | ProposalOperation::GetTaskGrantContext
        | ProposalOperation::GetApplicationActor => false,
    }
}

/// Whether an effect or write ceiling target names `entity`, directly or
/// through a reference input.
pub(crate) fn writes_target(
    action: &ActionSource,
    target: &crate::contract::ActionTargetSource,
    entity: &str,
) -> bool {
    match (&target.entity, &target.from_field) {
        (Some(record_type), None) => record_type == entity,
        (None, Some(input)) => action.inputs.iter().any(|candidate| {
            candidate.id == *input
                && matches!(
                    &candidate.field_type, FieldTypeSource::Reference { target, .. } if target == entity
                )
        }),
        _ => false,
    }
}

fn plan_writes(action: &ActionSource, entity: &str) -> bool {
    let writes = |target: &crate::contract::ActionTargetSource, operation| {
        is_record_write(operation) && writes_target(action, target, entity)
    };
    match &action.plan {
        ActionPlanSource::Fixed { effects } => effects
            .iter()
            .any(|effect| writes(&effect.target, effect.operation)),
        ActionPlanSource::Function {
            writes: ceilings, ..
        } => ceilings
            .iter()
            .any(|ceiling| writes(&ceiling.target, ceiling.operation)),
    }
}

pub(crate) fn is_record_write(operation: Operation) -> bool {
    matches!(
        operation,
        Operation::Create | Operation::Patch | Operation::Tombstone
    )
}

fn refuse_open_membership_principal(location: &str, errors: &mut Vec<Diagnostic>) {
    errors.push(Diagnostic::error(
        "breg.access.open-membership-principal-not-sub",
        location,
        "An open profile with a membership entry must set principalClaim to sub.",
    ));
}

pub(crate) enum MembershipWrite<'a> {
    Direct,
    Plan(&'a ActionSource, &'a str, &'a MembershipDeclarationSource),
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn validate_write_admission(
    scopeless: bool,
    unrestricted_clients: bool,
    http_reachable: bool,
    principal_claim: &str,
    writes: bool,
    membership_write: Option<MembershipWrite<'_>>,
    row_boundaries: &[RowBoundarySource],
    has_membership: bool,
    location: &str,
    errors: &mut Vec<Diagnostic>,
) {
    let open = scopeless && unrestricted_clients;
    if open && has_membership && principal_claim != "sub" {
        refuse_open_membership_principal(location, errors);
    }
    let bounded = has_membership
        || row_boundaries
            .iter()
            .any(|row| row.claim() == Some(principal_claim));
    // Only the general open-write rule depends on HTTP admission.
    if open && http_reachable && writes && !bounded {
        errors.push(Diagnostic::error(
            "breg.access.open-write-without-principal-boundary",
            location,
            "An open profile must bound each write target with a membership entry or a row boundary on its principalClaim.",
        ));
    }
    // A client restriction alone never bounds a membership write.
    if scopeless
        && membership_write.is_some_and(|write| match write {
            MembershipWrite::Direct => true,
            MembershipWrite::Plan(action, source, declaration) => {
                !bounded || plan_grants_authority(action, source, declaration)
            }
        })
    {
        errors.push(Diagnostic::error(
            "breg.access.scopeless-membership-source-write",
            location,
            "Without scopes, write a membership source only through an Action or Proposal whose plan cannot grant authority. Bound the target with a membership entry or a row boundary on principalClaim.",
        ));
    }
}

pub(crate) fn refuse_membership_write(location: &str, errors: &mut Vec<Diagnostic>) {
    errors.push(Diagnostic::error(
        "breg.access.membership-read-only",
        location,
        "Membership entries cannot authorize this operation. Use a separately authorized profile.",
    ));
}

pub(crate) fn resolve_entry(
    entry: &MembershipRowBoundarySource,
    entities: &BTreeMap<String, CompiledEntity>,
    location: &str,
) -> Result<(CompiledMembershipBoundary, ExpandedMembershipBoundarySource), Diagnostic> {
    let source = entities
        .get(&entry.membership)
        .and_then(|source| {
            source
                .membership
                .as_ref()
                .map(|declaration| (source, declaration))
        })
        .ok_or_else(|| {
            Diagnostic::error(
                "breg.access.membership-record-type-unknown",
                location,
                &format!(
                    "membership must name a Record type with a membership declaration, found {}",
                    entry.membership
                ),
            )
        })?;
    let (source, declaration) = source;
    let column = |name: &str, field: &str, code| {
        source
            .fields
            .get(field)
            .map(|field| field.physical_name.clone())
            .ok_or_else(|| {
                Diagnostic::error(
                    code,
                    location,
                    &format!("membership.{name} names missing field {field}"),
                )
            })
    };
    let valid_from_field = declaration
        .validity
        .as_ref()
        .and_then(|validity| validity.from.clone());
    let valid_until_field = declaration
        .validity
        .as_ref()
        .and_then(|validity| validity.until.clone());
    let valid_from_column = valid_from_field
        .as_deref()
        .map(|field| {
            column(
                "validity.from",
                field,
                "breg.access.membership-validity-type",
            )
        })
        .transpose()?;
    let valid_until_column = valid_until_field
        .as_deref()
        .map(|field| {
            column(
                "validity.until",
                field,
                "breg.access.membership-validity-type",
            )
        })
        .transpose()?;
    let (within_hierarchy, hierarchy_parent, closure_table, fields) = if let Some(hierarchy_id) =
        &entry.within
    {
        let hierarchy_entity = entities.get(hierarchy_id).ok_or_else(|| {
            Diagnostic::error(
                "breg.access.within-anchor-invalid",
                location,
                &format!(
                    "within must name a Record type with a hierarchy declaration, found {hierarchy_id}"
                ),
            )
        })?;
        let Some(hierarchy) = &hierarchy_entity.hierarchy else {
            return Err(Diagnostic::error(
                "breg.access.within-anchor-invalid",
                location,
                &format!("within target Record type {hierarchy_id} does not declare hierarchy"),
            ));
        };
        (
            Some(hierarchy_id.clone()),
            Some(hierarchy.parent.clone()),
            Some(crate::hierarchy::closure_table_name(hierarchy_id)),
            entry.fields.clone(),
        )
    } else {
        (None, None, None, Vec::new())
    };
    Ok((
        CompiledMembershipBoundary {
            field: entry.field.clone(),
            membership_entity: source.id.clone(),
            membership_table: source.physical_table.clone(),
            membership_key_column: column(
                "key",
                &declaration.key,
                "breg.access.membership-key-type",
            )?,
            principal_column: column(
                "principal",
                &declaration.principal,
                "breg.access.membership-principal-type",
            )?,
            active_column: column(
                "active",
                &declaration.active,
                "breg.access.membership-active-type",
            )?,
            valid_from_column,
            valid_until_column,
            within_hierarchy: within_hierarchy.clone(),
            hierarchy_parent,
            closure_table,
            fields: fields.clone(),
        },
        ExpandedMembershipBoundarySource {
            field: entry.field.clone(),
            membership_entity: source.id.clone(),
            membership_key_field: declaration.key.clone(),
            principal_field: declaration.principal.clone(),
            active_field: declaration.active.clone(),
            valid_from_field,
            valid_until_field,
            within_hierarchy,
            fields,
        },
    ))
}

pub(crate) fn compile(
    entities: &mut BTreeMap<String, CompiledEntity>,
) -> Result<(), Vec<Diagnostic>> {
    let mut resolved = Vec::new();
    let mut errors = Vec::new();
    for (id, entity) in entities.iter() {
        for (profile_id, profile) in &entity.access_profiles {
            if profile.membership_boundaries.is_empty() {
                continue;
            }
            let location =
                format!("recordTypes[id={id}].accessProfiles[id={profile_id}].rowBoundaries");
            let mut physical = Vec::new();
            let mut logical = Vec::new();
            for boundary in &profile.membership_boundaries {
                match resolve_entry(&boundary.entry(), entities, &location) {
                    Ok((boundary, expanded)) => {
                        physical.push(boundary);
                        logical.push(MembershipBoundarySource::Expanded(expanded));
                    }
                    Err(error) => errors.push(error),
                }
            }
            resolved.push((id.clone(), profile_id.clone(), physical, logical));
        }
    }
    if !errors.is_empty() {
        return Err(errors);
    }
    for (id, profile_id, physical, logical) in resolved {
        if let Some(entity) = entities.get_mut(&id) {
            if let Some(profile) = entity.access_profiles.get_mut(&profile_id) {
                profile.membership_boundaries = logical;
                entity.membership_boundaries.insert(profile_id, physical);
            }
        }
    }
    Ok(())
}

pub(crate) fn boundaries<'a>(
    entity: &'a CompiledEntity,
    profile: &str,
) -> &'a [CompiledMembershipBoundary] {
    entity
        .membership_boundaries
        .get(profile)
        .map(Vec::as_slice)
        .unwrap_or_default()
}

/// Kind of row probe returned by [`row_probes`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum RowProbeKind {
    Membership,
    Consent,
    Within,
}

/// One per-row probe: a `registry_context` helper tested against one or more
/// fields taken from the protected row. Membership, `within`, and consent
/// probes share this shape, and every read path that filters rows takes its
/// probes from [`row_probes`] so no path can apply one gate and forget another.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct RowProbe {
    pub(crate) kind: RowProbeKind,
    pub(crate) function: String,
    /// The protected row's fields holding keys. For `within` probes, any listed
    /// field in reach admits the row on reads. The canonical id field names the
    /// row's own `record_id`.
    pub(crate) fields: Vec<String>,
    /// The source Record type id (membership or consent source), for digests
    /// and diagnostics. Never carries node ids.
    pub(crate) source: Option<String>,
    pub(crate) form: RowProbeForm,
}

/// How a probe's helper answers for a key.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum RowProbeForm {
    /// `helper(key) RETURNS boolean`, called once per row.
    PerKey,
    /// `helper() RETURNS SETOF uuid`: every key that passes. The call is
    /// uncorrelated, so PostgreSQL evaluates it once per query and tests each
    /// row against the result.
    KeySet,
    /// `helper() RETURNS SETOF uuid`: every descendant node currently in the
    /// caller's hierarchy reach. Matches when any listed field is in the set.
    WithinReach,
}

impl RowProbe {
    /// The boolean SQL expression testing `key` (single-field callers) against
    /// this probe.
    pub(crate) fn sql(&self, key: &str) -> String {
        let function = quote_identifier(&self.function);
        match self.form {
            RowProbeForm::PerKey => format!("registry_context.{function}({key})"),
            RowProbeForm::KeySet => format!(
                "{key} IN (SELECT consented.subject FROM registry_context.{function}() AS consented(subject))"
            ),
            RowProbeForm::WithinReach => format!(
                "{key} IN (SELECT r.node FROM registry_context.{function}() AS r(node))"
            ),
        }
    }

    /// The boolean SQL expression testing every field of this probe (OR-ed for
    /// multi-field `within` probes).
    pub(crate) fn sql_for(&self, mut field_sql: impl FnMut(&str) -> String) -> String {
        if self.fields.len() <= 1 {
            let field = self
                .fields
                .first()
                .map(String::as_str)
                .unwrap_or(CANONICAL_ID);
            return self.sql(&field_sql(field));
        }
        let parts = self
            .fields
            .iter()
            .map(|field| self.sql(&field_sql(field)))
            .collect::<Vec<_>>();
        format!("({})", parts.join(" OR "))
    }
}

/// Every per-row probe of one profile: membership and `within` boundaries
/// first, then consent requirements.
pub(crate) fn row_probes(entity: &CompiledEntity, profile: &str) -> Vec<RowProbe> {
    boundaries(entity, profile)
        .iter()
        .enumerate()
        .map(|(index, boundary)| {
            if boundary.is_within() {
                RowProbe {
                    kind: RowProbeKind::Within,
                    function: within_function_name(&entity.id, profile, index),
                    fields: boundary
                        .target_fields()
                        .into_iter()
                        .map(str::to_owned)
                        .collect(),
                    source: Some(boundary.membership_entity.clone()),
                    form: RowProbeForm::WithinReach,
                }
            } else {
                RowProbe {
                    kind: RowProbeKind::Membership,
                    function: function_name(&entity.id, profile, index),
                    fields: vec![boundary.field.clone()],
                    source: Some(boundary.membership_entity.clone()),
                    form: RowProbeForm::PerKey,
                }
            }
        })
        .chain(crate::consent::row_probes(entity, profile))
        .collect()
}

#[cfg(feature = "runtime")]
pub(crate) fn fields(entity: &CompiledEntity, profile: &str) -> BTreeSet<String> {
    row_probes(entity, profile)
        .into_iter()
        .flat_map(|probe| probe.fields)
        .collect()
}

pub(crate) fn function_name(entity: &str, profile: &str, index: usize) -> String {
    let mut hash = Sha256::new();
    hash.update(b"breg/current-membership/v1");
    for part in [entity, profile, &index.to_string()] {
        hash.update((part.len() as u64).to_be_bytes());
        hash.update(part.as_bytes());
    }
    format!("membership_{}", hex_prefix(&hash.finalize(), 12))
}

pub(crate) fn within_function_name(entity: &str, profile: &str, index: usize) -> String {
    let mut hash = Sha256::new();
    hash.update(b"breg/current-within/v1");
    for part in [entity, profile, &index.to_string()] {
        hash.update((part.len() as u64).to_be_bytes());
        hash.update(part.as_bytes());
    }
    format!("within_{}", hex_prefix(&hash.finalize(), 12))
}

pub(crate) fn within_target_function_name(profile: &str, source: &str) -> String {
    scoped_function_name("within_target", profile, source)
}

pub(crate) fn within_update_trigger_function_name(entity_id: &str) -> String {
    format!("breg_within_upd_{}", within_hash_16(entity_id))
}

pub(crate) fn within_update_trigger_name(entity_id: &str) -> String {
    format!("breg_within_upd_{}", within_hash_16(entity_id))
}

pub(crate) fn within_update_constraint_name(entity_id: &str) -> String {
    format!("breg_within_write_{}", within_hash_16(entity_id))
}

fn within_hash_16(entity_id: &str) -> String {
    let mut hash = Sha256::new();
    hash.update(b"breg/within-update-guard/v1");
    hash.update((entity_id.len() as u64).to_be_bytes());
    hash.update(entity_id.as_bytes());
    hex_prefix(&hash.finalize(), 8)
}

#[cfg(feature = "runtime")]
pub(crate) fn is_within_update_constraint(name: &str) -> bool {
    name.starts_with("breg_within_write_")
}

/// Check every changed field of a `within` boundary against one reach
/// function.
fn within_changed_field_checks(
    entity: &CompiledEntity,
    boundary: &CompiledMembershipBoundary,
    reach_function: &str,
) -> Vec<String> {
    if !boundary.is_within() {
        return Vec::new();
    }
    let reach = format!(
        "(SELECT r.node FROM registry_context.{}() AS r(node))",
        quote_identifier(reach_function)
    );
    let constraint = quote_literal(&within_update_constraint_name(&entity.id));
    boundary
        .target_fields()
        .into_iter()
        .filter_map(|field| entity.fields.get(field))
        .map(|field| {
            let column = quote_identifier(&field.physical_name);
            format!(
                "IF NEW.{column} IS DISTINCT FROM OLD.{column} THEN \
                   IF (OLD.{column} IS NOT NULL AND NOT (OLD.{column} IN {reach})) \
                      OR NEW.{column} IS NULL \
                      OR NOT (NEW.{column} IN {reach}) THEN \
                     RAISE EXCEPTION USING ERRCODE = '42501', CONSTRAINT = {constraint}, \
                       MESSAGE = 'changed within boundary field is outside caller reach'; \
                   END IF; \
                 END IF;"
            )
        })
        .collect()
}

/// One guarded block per grant of an Action that patches this record type
/// under a `within` boundary.
fn within_action_branches(entity: &CompiledEntity, action: &CompiledAction) -> Vec<String> {
    let block = |context: &str,
                 profile: &str,
                 boundaries: &[CompiledMembershipBoundary],
                 party: Option<&str>| {
        let checks = boundaries
            .iter()
            .flat_map(|boundary| {
                within_changed_field_checks(
                    entity,
                    boundary,
                    &within_target_function_name(profile, &boundary.membership_entity),
                )
            })
            .collect::<Vec<_>>();
        (!checks.is_empty()).then(|| {
            format!(
                "IF {context} ->> 'actionId' = {} AND {context} ->> 'selectedAccessProfile' = {}{} THEN {} END IF;",
                quote_literal(&action.id),
                quote_literal(profile),
                party.map_or_else(String::new, |party| format!(
                    " AND {context} ->> 'party' = {}",
                    quote_literal(party)
                )),
                checks.join(" ")
            )
        })
    };
    match &action.execution {
        CompiledActionExecution::Immediate => action
            .permissions
            .iter()
            .filter(|grant| grant.operations.contains(&Operation::Invoke))
            .flat_map(|grant| {
                grant
                    .entity_target_locks()
                    .filter(|target| target.entity_id == entity.id)
                    .filter_map(|target| {
                        block(
                            "action_context",
                            &grant.profile_id,
                            &target.membership_boundaries,
                            None,
                        )
                    })
                    .collect::<Vec<_>>()
            })
            .collect(),
        CompiledActionExecution::Proposal { proposal } => proposal
            .permissions
            .iter()
            .filter(|grant| grant.operations.contains(&ProposalOperation::Apply))
            .filter_map(|grant| {
                let target = grant
                    .targets
                    .iter()
                    .find(|target| target.entity_id == entity.id)?;
                block(
                    "proposal_context",
                    &grant.profile_id,
                    &target.membership_boundaries,
                    crate::generated_ddl::party_qualifier(grant, &proposal.permissions),
                )
            })
            .collect(),
    }
}

/// Build the `BEFORE UPDATE` row trigger body enforcing that under a `within`
/// write grant each changed listed field is inside the caller's reach before
/// (when non-null) and after (never cleared to null).
///
/// The row policies test a multi-field boundary as "at least one field is in
/// reach", so they cannot see which field a write changes. They are also
/// permissive: a wider direct grant of the same profile admits an Action's or a
/// Proposal's write. A direct write under one listed field is checked here too:
/// its row policies refuse the same rows, but without a constraint name, so a
/// move that overtakes the write could not be told from an unavailable
/// database. A write runs under exactly one authority, and the target context the
/// runtime installs names it: an immediate Action, an Apply of a Proposal, or a
/// direct Record grant.
pub(crate) fn within_update_trigger_function_sql(
    entity: &CompiledEntity,
    actions: &CompiledActionInventory,
) -> Option<String> {
    let mut action_branches = Vec::new();
    let mut proposal_branches = Vec::new();
    for action in &actions.actions {
        let branches = within_action_branches(entity, action);
        match &action.execution {
            CompiledActionExecution::Immediate => action_branches.extend(branches),
            CompiledActionExecution::Proposal { .. } => proposal_branches.extend(branches),
        }
    }
    let direct_branches = entity
        .access_profiles
        .iter()
        .filter(|(_, grant)| grant.operations.contains(&Operation::Patch))
        .filter_map(|(profile, _)| {
            let checks = boundaries(entity, profile)
                .iter()
                .enumerate()
                .flat_map(|(index, boundary)| {
                    within_changed_field_checks(
                        entity,
                        boundary,
                        &within_function_name(&entity.id, profile, index),
                    )
                })
                .collect::<Vec<_>>();
            (!checks.is_empty()).then(|| {
                format!(
                    "IF NULLIF(current_setting('registry.access_profile', true), '') = {} THEN {} END IF;",
                    quote_literal(profile),
                    checks.join(" ")
                )
            })
        })
        .collect::<Vec<_>>();
    if action_branches.is_empty() && proposal_branches.is_empty() && direct_branches.is_empty() {
        return None;
    }
    let block = |branches: Vec<String>| {
        if branches.is_empty() {
            "NULL;".to_owned()
        } else {
            branches.join(" ")
        }
    };
    let entity_id = quote_literal(&entity.id);
    let body = format!(
        "DECLARE \
           action_context jsonb := NULLIF(current_setting('registry.immediate_action_target_context', true), '')::jsonb; \
           proposal_context jsonb := NULLIF(current_setting('registry.proposal_target_context', true), '')::jsonb; \
         BEGIN \
           IF action_context ->> 'targetEntityId' = {entity_id} AND action_context ->> 'operation' = 'patch' THEN {} \
           ELSIF proposal_context ->> 'targetEntityId' = {entity_id} AND proposal_context ->> 'operation' = 'patch' \
             AND proposal_context ->> 'phase' = 'application' THEN {} \
           ELSE {} END IF; \
           RETURN NEW; \
         END",
        block(action_branches),
        block(proposal_branches),
        block(direct_branches),
    );
    let fn_name = quote_identifier(&within_update_trigger_function_name(&entity.id));
    Some(format!(
        "CREATE FUNCTION registry_internal.{fn_name}() RETURNS trigger \
         LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path = pg_catalog AS {}",
        quote_literal(&body)
    ))
}

/// The probes of one form, rendered against the protected row and joined
/// with `AND`; empty when the profile has none of that form.
pub(crate) fn predicate(
    entity: &CompiledEntity,
    profile: &str,
    form: RowProbeForm,
    mut root_value: impl FnMut(&str) -> String,
) -> String {
    row_probes(entity, profile)
        .iter()
        .filter(|probe| probe.form == form)
        .map(|probe| probe.sql_for(&mut root_value))
        .collect::<Vec<_>>()
        .join(" AND ")
}

pub(super) fn source_predicate(probe: &MembershipProbe<'_>, alias: &str) -> String {
    let boundary = probe.boundary;
    let setting = probe.principal_setting;
    let mut clauses = vec![
        format!("{alias}.record_lifecycle = 'active'"),
        format!(
            "{alias}.{} = NULLIF(current_setting('{setting}', true), '')",
            quote_identifier(&boundary.principal_column)
        ),
        format!(
            "{alias}.{} IS TRUE",
            quote_identifier(&boundary.active_column)
        ),
        format!(
            "(NULLIF(current_setting('registry.acting_for', true), '') IS NULL OR {alias}.{} = NULLIF(current_setting('registry.acting_for', true), '')::uuid)",
            quote_identifier(&boundary.membership_key_column)
        ),
    ];
    if let Some(valid_from) = &boundary.valid_from_column {
        let col = quote_identifier(valid_from);
        clauses.push(format!("({alias}.{col} IS NULL OR {alias}.{col} <= now())"));
    }
    if let Some(valid_until) = &boundary.valid_until_column {
        let col = quote_identifier(valid_until);
        clauses.push(format!("({alias}.{col} IS NULL OR now() < {alias}.{col})"));
    }
    clauses.join(" AND ")
}

/// The `registry_context` helper listing active, in-window parties for one
/// membership source (used by `GET /v1/acting-for/parties`).
pub(crate) fn parties_function_name(source: &str) -> String {
    source_function_name("membership_parties", source)
}

pub(crate) fn mandate_function_name(source: &str) -> String {
    source_function_name("membership_mandate", source)
}

fn source_function_name(namespace: &str, source: &str) -> String {
    let mut hash = Sha256::new();
    hash.update(format!("breg/{namespace}/v1"));
    hash.update((source.len() as u64).to_be_bytes());
    hash.update(source.as_bytes());
    format!("{namespace}_{}", hex_prefix(&hash.finalize(), 12))
}

/// Active, in-window predicate over a membership source entity for listing
/// parties the current `registry.principal` may act for.
pub(crate) fn parties_source_predicate(entity: &CompiledEntity, alias: &str) -> Option<String> {
    current_source_predicate(
        entity,
        alias,
        Some("NULLIF(current_setting('registry.principal', true), '')"),
    )
}

/// A mandate's actor is a function argument, so only the function can match
/// it. Its RLS policy independently enforces lifecycle, activity and validity.
pub(crate) fn current_source_predicate(
    entity: &CompiledEntity,
    alias: &str,
    principal_sql: Option<&str>,
) -> Option<String> {
    let declaration = entity.membership.as_ref()?;
    let active = quote_identifier(&entity.fields.get(&declaration.active)?.physical_name);
    let mut clauses = vec![format!("{alias}.record_lifecycle = 'active'")];
    if let Some(principal_sql) = principal_sql {
        let principal = quote_identifier(&entity.fields.get(&declaration.principal)?.physical_name);
        clauses.push(format!("{alias}.{principal} = {principal_sql}"));
    }
    clauses.push(format!("{alias}.{active} IS TRUE"));
    if let Some(validity) = &declaration.validity {
        if let Some(from) = &validity.from {
            let col = quote_identifier(&entity.fields.get(from)?.physical_name);
            clauses.push(format!("({alias}.{col} IS NULL OR {alias}.{col} <= now())"));
        }
        if let Some(until) = &validity.until {
            let col = quote_identifier(&entity.fields.get(until)?.physical_name);
            clauses.push(format!("({alias}.{col} IS NULL OR now() < {alias}.{col})"));
        }
    }
    Some(clauses.join(" AND "))
}

/// Only this probe running under one of its listed profiles may read the source.
pub(crate) fn source_profiles_guard(
    name: &str,
    profiles: &crate::contract::UniqueSet<String>,
) -> String {
    if profiles.is_empty() {
        return "false".to_owned();
    }
    let listed = profiles
        .iter()
        .map(|profile| quote_literal(profile))
        .collect::<Vec<_>>()
        .join(", ");
    format!(
        "NULLIF(current_setting('registry.membership_probe', true), '') = {} AND NULLIF(current_setting('registry.access_profile', true), '') IN ({listed})",
        quote_literal(name),
    )
}

pub(crate) fn source_guard(name: &str, profile: &str) -> String {
    format!(
        "NULLIF(current_setting('registry.membership_probe', true), '') = {} AND NULLIF(current_setting('registry.access_profile', true), '') = {}",
        quote_literal(name),
        quote_literal(profile)
    )
}

pub(crate) fn target_function_name(profile: &str, source: &str) -> String {
    scoped_function_name("membership_target", profile, source)
}

fn scoped_function_name(namespace: &str, profile: &str, source: &str) -> String {
    let mut hash = Sha256::new();
    hash.update(format!("breg/{namespace}/v1"));
    for part in [profile, source] {
        hash.update((part.len() as u64).to_be_bytes());
        hash.update(part.as_bytes());
    }
    format!("{namespace}_{}", hex_prefix(&hash.finalize(), 12))
}

pub(super) struct MembershipProbe<'a> {
    pub name: String,
    pub profile: &'a str,
    principal_setting: &'static str,
    pub boundary: &'a CompiledMembershipBoundary,
    pub locks: bool,
    pub roles: BTreeSet<crate::generated_ddl::PolicyRoleKey>,
}

/// Access validation requires all grants of a profile to agree on actingFor.
/// Use the compiled grants so migration baselines make the same choice.
fn stating_profiles<'a>(
    entities: &'a BTreeMap<String, CompiledEntity>,
    actions: &'a CompiledActionInventory,
) -> BTreeSet<&'a str> {
    let mut profiles = entities
        .values()
        .flat_map(|entity| entity.access_profiles.values())
        .filter(|grant| grant.acting_for.is_some())
        .map(|grant| grant.id.as_str())
        .collect::<BTreeSet<_>>();
    for action in &actions.actions {
        for grant in &action.permissions {
            if grant.acting_for.is_some() {
                profiles.insert(grant.profile_id.as_str());
            }
        }
        if let CompiledActionExecution::Proposal { proposal } = &action.execution {
            for grant in &proposal.permissions {
                if grant.acting_for.is_some() {
                    profiles.insert(grant.profile_id.as_str());
                }
            }
        }
    }
    profiles
}

/// v0.58 locked only Record writes, immediate Invoke and Proposal Apply.
/// Later compilers lock every Proposal write and return the audited revisions.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum MembershipLocks {
    V058,
    Current,
}

pub(super) fn probes<'a>(
    entities: &'a BTreeMap<String, CompiledEntity>,
    actions: &'a CompiledActionInventory,
    locks: MembershipLocks,
) -> Vec<MembershipProbe<'a>> {
    let stating = stating_profiles(entities, actions);
    let principal_setting = |profile: &str| {
        if stating.contains(profile) {
            "registry.stated_actor"
        } else {
            "registry.principal"
        }
    };
    let mut probes = Vec::new();
    for entity in entities.values() {
        for (profile, boundaries) in &entity.membership_boundaries {
            for (index, boundary) in boundaries.iter().enumerate() {
                probes.push(MembershipProbe {
                    name: if boundary.is_within() {
                        within_function_name(&entity.id, profile, index)
                    } else {
                        function_name(&entity.id, profile, index)
                    },
                    profile,
                    principal_setting: principal_setting(profile),
                    boundary,
                    locks: false,
                    roles: BTreeSet::from([crate::generated_ddl::PolicyRoleKey::record(profile)]),
                });
            }
        }
    }

    let mut targets: BTreeMap<
        (&str, &str, bool),
        (
            &CompiledMembershipBoundary,
            BTreeSet<crate::generated_ddl::PolicyRoleKey>,
        ),
    > = BTreeMap::new();
    let mut lock_roles: BTreeMap<
        (&str, &str, bool),
        BTreeSet<crate::generated_ddl::PolicyRoleKey>,
    > = BTreeMap::new();
    for entity in entities.values() {
        for (profile, boundaries) in &entity.membership_boundaries {
            if entity.access_profiles[profile]
                .operations
                .iter()
                .any(|operation| {
                    matches!(
                        operation,
                        Operation::Create
                            | Operation::Patch
                            | Operation::Tombstone
                            | Operation::Batch
                    )
                })
            {
                for boundary in boundaries {
                    lock_roles
                        .entry((
                            profile.as_str(),
                            boundary.membership_entity.as_str(),
                            boundary.is_within(),
                        ))
                        .or_default()
                        .insert(crate::generated_ddl::PolicyRoleKey::record(
                            profile.as_str(),
                        ));
                }
            }
        }
    }
    for (profile, boundary, locks, role_key) in target_boundaries(actions, locks) {
        let key = (
            profile,
            boundary.membership_entity.as_str(),
            boundary.is_within(),
        );
        targets
            .entry(key)
            .or_insert_with(|| (boundary, BTreeSet::new()))
            .1
            .insert(role_key.clone());
        if locks {
            lock_roles.entry(key).or_default().insert(role_key);
        }
    }
    for ((profile, source, is_within), (boundary, roles)) in targets {
        let mut roles = roles;
        if entities
            .values()
            .any(|entity| entity.access_profiles.contains_key(profile))
        {
            roles.insert(crate::generated_ddl::PolicyRoleKey::record(profile));
        }
            probes.push(MembershipProbe {
                name: if is_within {
                within_target_function_name(profile, source)
                } else {
                target_function_name(profile, source)
                },
                profile,
                principal_setting: principal_setting(profile),
                boundary,
                locks: false,
            roles,
            });
        }
    probes.extend(
        lockable_membership_tables(entities, actions, locks)
            .into_iter()
            .map(|((profile, source, is_within), boundary)| MembershipProbe {
                name: if is_within {
                    within_lock_function_name(profile, source)
                } else {
                    lock_function_name(profile, source)
                },
                profile,
                principal_setting: principal_setting(profile),
                boundary,
                locks: true,
                roles: lock_roles
                    .remove(&(profile, source, is_within))
                    .unwrap_or_default(),
            }),
    );
    probes
}

fn target_boundaries(
    actions: &CompiledActionInventory,
    version: MembershipLocks,
) -> impl Iterator<
    Item = (
        &str,
        &CompiledMembershipBoundary,
        bool,
        crate::generated_ddl::PolicyRoleKey,
    ),
> {
    actions.actions.iter().flat_map(move |action| {
        let is_proposal = action.execution.is_proposal();
        let action_operation = if is_proposal {
            Operation::Start
        } else {
            Operation::Invoke
        };
        let action_targets = action
            .permissions
            .iter()
            .filter(move |grant| grant.operations.contains(&action_operation))
            .flat_map(move |grant| {
                grant.entity_target_locks().flat_map(move |target| {
                    target.membership_boundaries.iter().map(move |boundary| {
                        let role_key = if is_proposal {
                            crate::generated_ddl::PolicyRoleKey::proposal(grant.profile_id.as_str())
                        } else {
                            crate::generated_ddl::PolicyRoleKey::action(grant.profile_id.as_str())
                        };
                        (
                            grant.profile_id.as_str(),
                            boundary,
                            action_operation == Operation::Invoke
                                || version == MembershipLocks::Current,
                            role_key,
                        )
                    })
                })
            });
        let proposal_targets = match &action.execution {
            CompiledActionExecution::Proposal { proposal } => proposal.permissions.as_slice(),
            CompiledActionExecution::Immediate => &[],
        };
        action_targets.chain(proposal_targets.iter().flat_map(move |grant| {
            let locks = if version == MembershipLocks::V058 {
                grant.operations.contains(&ProposalOperation::Apply)
            } else {
                // Every Proposal write locks and audits its admitting membership rows.
                grant.operations.iter().copied().any(is_proposal_write)
            };
            grant.targets.iter().flat_map(move |target| {
                target.membership_boundaries.iter().map(move |boundary| {
                    (
                        grant.profile_id.as_str(),
                        boundary,
                        locks,
                        crate::generated_ddl::PolicyRoleKey::proposal(grant.profile_id.as_str()),
                    )
                })
            })
        }))
    })
}

pub(crate) fn lock_function_name(profile: &str, source: &str) -> String {
    scoped_function_name("membership_lock", profile, source)
}

pub(crate) fn within_lock_function_name(profile: &str, source: &str) -> String {
    scoped_function_name("within_lock", profile, source)
}

/// The membership sources write authority can lock, by access profile, Record type,
/// and whether the boundary is a `within` hierarchy boundary.
pub(crate) fn lockable_membership_tables<'a>(
    entities: &'a BTreeMap<String, CompiledEntity>,
    actions: &'a CompiledActionInventory,
    version: MembershipLocks,
) -> BTreeMap<(&'a str, &'a str, bool), &'a CompiledMembershipBoundary> {
    let mut tables = BTreeMap::new();
    for entity in entities.values() {
        for (profile, boundaries) in &entity.membership_boundaries {
            if entity.access_profiles[profile]
                .operations
                .iter()
                .any(|operation| {
                    matches!(
                        operation,
                        Operation::Create
                            | Operation::Patch
                            | Operation::Tombstone
                            | Operation::Batch
                    )
                })
            {
                for boundary in boundaries {
                    tables.insert(
                        (
                            profile.as_str(),
                            boundary.membership_entity.as_str(),
                            boundary.is_within(),
                        ),
                        boundary,
                    );
                }
            }
        }
    }
    for (profile, boundary, locks, _) in target_boundaries(actions, version) {
        if locks {
            tables.insert(
                (
                    profile,
                    boundary.membership_entity.as_str(),
                    boundary.is_within(),
                ),
                boundary,
            );
        }
    }
    tables
}

pub(super) fn append_target_probes(
    entity: &CompiledEntity,
    profile: &str,
    boundaries: &[CompiledMembershipBoundary],
    policies: &mut [crate::generated_ddl::DdlPolicy],
) {
    if boundaries.is_empty() {
        return;
    }
    let predicate = boundaries
        .iter()
        .map(|boundary| {
            if boundary.is_within() {
                let fn_name = quote_identifier(&within_target_function_name(
                    profile,
                    &boundary.membership_entity,
                ));
                let terms = boundary
                    .target_fields()
                    .into_iter()
                    .map(|field_id| {
                        let col = if field_id == CANONICAL_ID {
                            "record_id".to_owned()
                        } else {
                            quote_identifier(&entity.fields[field_id].physical_name)
                        };
                        format!(
                            "{col} IN (SELECT r.node FROM registry_context.{fn_name}() AS r(node))"
                        )
                    })
                    .collect::<Vec<_>>();
                if terms.len() == 1 {
                    terms.into_iter().next().expect("single within term")
                } else {
                    format!("({})", terms.join(" OR "))
                }
            } else {
                format!(
                    "registry_context.{}({})",
                    quote_identifier(&target_function_name(profile, &boundary.membership_entity)),
                    if boundary.field == CANONICAL_ID {
                        "record_id".to_owned()
                    } else {
                        quote_identifier(&entity.fields[&boundary.field].physical_name)
                    }
                )
            }
        })
        .collect::<Vec<_>>()
        .join(" AND ");
    for policy in policies {
        for expression in policy.using_expression.iter_mut().chain(
            policy
                .check_expression
                .iter_mut()
                .filter(|check| *check != "false"),
        ) {
            *expression = format!("({expression}) AND {predicate}");
        }
    }
}

/// The live-row uniqueness statements of a membership source.
///
/// Without `validity`, one partial unique index keeps at most one active row
/// per key and principal. With `validity`, a GiST exclusion constraint over
/// `tstzrange(from, until, '[)')` prevents overlapping live windows while
/// allowing staged successors and expired history; when both bounds are
/// declared, a check constraint rejects inverted or empty windows.
pub(crate) fn uniqueness_statements(
    entity: &CompiledEntity,
) -> Vec<(String, DdlStatementKind, String, String)> {
    let Some(declaration) = entity.membership.as_ref() else {
        return Vec::new();
    };
    let column = |field: &str| quote_identifier(&entity.fields[field].physical_name);
    let table = quote_identifier(&entity.physical_table);
    let Some(validity) = &declaration.validity else {
        let digest =
            Sha256::digest(format!("breg/membership-index/v1/{}/key", entity.id).as_bytes());
        let name = format!("breg_membership_key_{}", hex_prefix(&digest, 5));
        // Unique: one live row per key and principal, so a removal that
        // deactivates one row always ends that person's access through the key.
        let sql = format!(
            "CREATE UNIQUE INDEX {} ON registry_data.{table} ({}, {}) WHERE {} IS TRUE AND record_lifecycle = 'active'",
            quote_identifier(&name),
            column(&declaration.key),
            column(&declaration.principal),
            column(&declaration.active)
        );
        return vec![(
            format!("entity.{}.membership.key-index", entity.id),
            DdlStatementKind::Index,
            name,
            sql,
        )];
    };

    let from_expr = validity
        .from
        .as_deref()
        .map(&column)
        .unwrap_or_else(|| "NULL::timestamptz".to_owned());
    let until_expr = validity
        .until
        .as_deref()
        .map(&column)
        .unwrap_or_else(|| "NULL::timestamptz".to_owned());
    let mut statements = Vec::new();
    if let (Some(from), Some(until)) = (&validity.from, &validity.until) {
        let digest = Sha256::digest(
            format!("breg/membership-index/v1/{}/validity-order", entity.id).as_bytes(),
        );
        let name = format!("breg_membership_order_{}", hex_prefix(&digest, 5));
        let from_col = column(from);
        let until_col = column(until);
        let sql = format!(
            "ALTER TABLE registry_data.{table} ADD CONSTRAINT {} CHECK (record_lifecycle <> 'active' OR {from_col} IS NULL OR {until_col} IS NULL OR {from_col} < {until_col})",
            quote_identifier(&name),
        );
        statements.push((
            format!("entity.{}.membership.validity-order", entity.id),
            DdlStatementKind::Constraint,
            name,
            sql,
        ));
    }
    let digest =
        Sha256::digest(format!("breg/membership-index/v1/{}/validity", entity.id).as_bytes());
    let name = format!("breg_membership_window_{}", hex_prefix(&digest, 5));
    let sql = format!(
        "ALTER TABLE registry_data.{table} ADD CONSTRAINT {} EXCLUDE USING gist ({} WITH =, {} WITH =, tstzrange({from_expr}, {until_expr}, '[)') WITH &&) WHERE ({} IS TRUE AND record_lifecycle = 'active')",
        quote_identifier(&name),
        column(&declaration.key),
        column(&declaration.principal),
        column(&declaration.active)
    );
    statements.push((
        format!("entity.{}.membership.validity-exclusion", entity.id),
        DdlStatementKind::Constraint,
        name,
        sql,
    ));
    statements
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use crate::contract::{parse_project_yaml, EntitySource, MembershipValiditySource};

    /// The authoring grammar already refuses `encrypted` on timestamp fields,
    /// so the validator check is verified directly when a source bypasses it.
    #[test]
    fn encrypted_timestamp_validity_field_is_refused() {
        let project = parse_project_yaml(include_bytes!(
            "../../../products/breg/fixtures/organization-membership-access/registry.yaml"
        ))
        .expect("membership fixture parses");
        let mut entities = project
            .entities
            .iter()
            .cloned()
            .map(|entity| (entity.id.clone(), entity))
            .collect::<BTreeMap<String, EntitySource>>();
        let membership = entities.get_mut("membership").expect("membership entity");
        let mut field = membership.fields[0].clone();
        field.id = "valid-until".to_owned();
        field.api_name = None;
        field.field_type = crate::contract::FieldTypeSource::Timestamp;
        field.required = false;
        field.encrypted = true;
        membership.fields.push(field);
        membership.membership.as_mut().expect("membership").validity =
            Some(MembershipValiditySource {
                from: None,
                until: Some("valid-until".to_owned()),
            });
        let mut errors = Vec::new();
        super::validate_declaration(&project, &entities["membership"], &entities, &mut errors);
        assert!(
            errors
                .iter()
                .any(|d| d.code == "breg.access.membership-validity-encrypted"),
            "expected membership-validity-encrypted, got {errors:?}"
        );
    }
}
