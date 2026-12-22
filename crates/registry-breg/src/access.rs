// SPDX-License-Identifier: Apache-2.0
//! Pure, value-free access inspection and compile-time requirements.

use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;

use crate::compiler::operation_id;
use crate::contract::{
    valid_source_label, AccessProfileSource, AccessRequirementsSource, ActingForSource,
    ActorKindSource, BoundaryOperator, Classification, ConsentIssuerSource, EntitySource,
    ExpandedMembershipBoundarySource, FieldTypeSource, MembershipBoundarySource, Operation,
    ProjectAccessProfileSource, ProposalParty, RegistryProject, RowBoundarySource, UniqueSet,
    MAXIMUM_SUBMIT_ATTESTATION_LABEL_BYTES,
};
use crate::diagnostics::Diagnostic;
use crate::model::{
    CompiledActionInventory, CompiledActionTargetUseSource, CompiledEntity, CompiledRegistry,
};

fn profile_path(entity: &str, profile: &str) -> String {
    format!("recordTypes[id={entity}].accessProfiles[id={profile}]")
}

pub(crate) fn validate_mandate_access<'a>(
    project: &'a RegistryProject,
    entities: &BTreeMap<String, EntitySource>,
    errors: &mut Vec<Diagnostic>,
) -> BTreeSet<&'a str> {
    // The forwarded actor is identified by sub. A membership source may
    // admit project profiles and profiles contributed only by a module.
    let non_sub_profiles = project
        .access_profiles
        .iter()
        .filter(|profile| profile.principal_claim != "sub")
        .map(|profile| profile.id.as_str())
        .chain(
            entities
                .values()
                .flat_map(|entity| &entity.access_profiles)
                .filter(|profile| profile.principal_claim != "sub")
                .map(|profile| profile.id.as_str()),
        )
        .collect::<BTreeSet<_>>();
    let mut stating_profiles = BTreeSet::new();
    for profile in &project.access_profiles {
        if accepts_statements(profile) {
            stating_profiles.insert(profile.id.as_str());
            validate_acting_for_profile(profile, entities, &non_sub_profiles, errors);
        }
        if profile.permissions.mandate_checks.is_empty() {
            continue;
        }
        let path = format!(
            "project.accessProfiles[id={}].permissions.mandateChecks",
            profile.id
        );
        if profile.actor_kind != Some(ActorKindSource::Service) {
            errors.push(Diagnostic::error(
                "breg.access-profile.mandate-check-actor-kind",
                &path,
                "grant mandateChecks only to a profile with actorKind: service",
            ));
        }
        for id in &profile.permissions.mandate_checks {
            let path = format!("{path}[value={id}]");
            let Some(entity) = entities.get(id.as_str()) else {
                errors.push(Diagnostic::error(
                    "breg.access-profile.permission-record-type-unknown",
                    &path,
                    "mandateChecks must name a declared Record type",
                ));
                continue;
            };
            let Some(membership) = &entity.membership else {
                errors.push(Diagnostic::error(
                    "breg.access-profile.mandate-check-not-membership",
                    &path,
                    "mandateChecks must name a Record type that declares membership",
                ));
                continue;
            };
            if uses_other_claim(membership, &non_sub_profiles) {
                errors.push(Diagnostic::error(
                    "breg.access-profile.mandate-check-principal-claim",
                    &path,
                    "every profile listed in the source's membership.profiles must use principalClaim: sub",
                ));
            }
        }
    }
    // Module Record grants share the project's membership probe for the same profile.
    if !stating_profiles.is_empty() {
        for entity in entities.values() {
            for grant in &entity.access_profiles {
                if stating_profiles.contains(grant.id.as_str()) && grant.acting_for.is_none() {
                    errors.push(missing_acting_for(&grant.id, "records", &entity.id));
                }
            }
        }
    }
    stating_profiles
}

fn uses_other_claim(
    membership: &crate::contract::MembershipDeclarationSource,
    non_sub_profiles: &BTreeSet<&str>,
) -> bool {
    membership
        .profiles
        .iter()
        .any(|id| non_sub_profiles.contains(id.as_str()))
}

fn accepts_statements(profile: &ProjectAccessProfileSource) -> bool {
    let permissions = &profile.permissions;
    permissions
        .entities
        .iter()
        .any(|grant| grant.acting_for.is_some())
        || permissions
            .actions
            .iter()
            .any(|grant| grant.acting_for.is_some())
        || permissions
            .proposals
            .iter()
            .any(|grant| grant.acting_for.is_some())
}

fn grant_path(profile: &str, kind: &str, id: &str) -> String {
    let path = format!("project.accessProfiles[id={profile}].permissions.{kind}");
    // Invalid references have their own diagnostics. Keep their values out of paths.
    if registry_platform_yaml::LocalId::new(id).is_err() {
        return format!("{path}[]");
    }
    let key = if kind == "records" {
        "recordType"
    } else {
        "action"
    };
    format!("{path}[{key}={id}]")
}

fn missing_acting_for(profile: &str, kind: &str, id: &str) -> Diagnostic {
    Diagnostic::error(
        "breg.access-profile.acting-for-unbounded",
        grant_path(profile, kind, id),
        "this grant has no actingFor. On a profile that accepts a stated actor every Record, Action and Proposal grant carries actingFor. Add it, or move the grant to a separate profile",
    )
}

fn validate_acting_for_grant(
    profile: &str,
    kind: &str,
    id: &str,
    acting_for: Option<&ActingForSource>,
    errors: &mut Vec<Diagnostic>,
) {
    match acting_for {
        None => errors.push(missing_acting_for(profile, kind, id)),
        Some(source) if !valid_source_label(&source.source_label) => {
            errors.push(Diagnostic::error(
                "breg.acting-for.source-label-invalid",
                format!("{}.actingFor.sourceLabel", grant_path(profile, kind, id)),
                &format!(
                    "a statement source label must be nonblank and at most {MAXIMUM_SUBMIT_ATTESTATION_LABEL_BYTES} UTF-8 bytes"
                ),
            ));
        }
        Some(_) => {}
    }
}

fn validate_acting_for_profile(
    profile: &ProjectAccessProfileSource,
    entities: &BTreeMap<String, EntitySource>,
    non_sub_profiles: &BTreeSet<&str>,
    errors: &mut Vec<Diagnostic>,
) {
    let permissions = &profile.permissions;
    let path = format!("project.accessProfiles[id={}]", profile.id);
    if profile.actor_kind != Some(ActorKindSource::Service) {
        errors.push(Diagnostic::error(
            "breg.access-profile.acting-for-not-service",
            format!("{path}.actorKind"),
            "grant actingFor only to a profile with actorKind: service",
        ));
    }
    if profile.requester_clients.is_empty() {
        errors.push(Diagnostic::error(
            "breg.access-profile.acting-for-clients-required",
            format!("{path}.requesterClients"),
            "list the requesterClients allowed to state an actor on this profile",
        ));
    }
    for grant in &permissions.entities {
        validate_acting_for_grant(
            &profile.id,
            "records",
            &grant.entity,
            grant.acting_for.as_ref(),
            errors,
        );
    }
    let mut without_targets = false;
    for grant in &permissions.actions {
        without_targets |= grant.targets.is_empty();
        validate_acting_for_grant(
            &profile.id,
            "actions",
            &grant.action,
            grant.acting_for.as_ref(),
            errors,
        );
    }
    for grant in &permissions.proposals {
        without_targets |= grant.targets.is_empty();
        validate_acting_for_grant(
            &profile.id,
            "proposals",
            &grant.action,
            grant.acting_for.as_ref(),
            errors,
        );
        if grant.party != Some(ProposalParty::Owner) {
            errors.push(Diagnostic::error(
                "breg.access-profile.acting-for-unbounded",
                format!("{}.party", grant_path(&profile.id, "proposals", &grant.action)),
                "bind this Proposal grant to party: owner. Under a stated actor a grant bound to no party, or to the subject, cannot keep one actor's Proposal from another",
            ));
        }
    }
    if without_targets {
        errors.push(Diagnostic::error(
            "breg.access-profile.acting-for-unbounded",
            format!("{path}.permissions"),
            "give each Action and Proposal grant on this profile membership-bounded targets",
        ));
    }
    for (name, granted) in [
        ("datasets", !permissions.datasets.is_empty()),
        ("externalViews", !permissions.external_views.is_empty()),
        (
            "refreshExternalProjections",
            !permissions.refresh_external_projections.is_empty(),
        ),
        ("mandateChecks", !permissions.mandate_checks.is_empty()),
    ] {
        if granted {
            errors.push(Diagnostic::error(
                "breg.access-profile.acting-for-unbounded",
                format!("{path}.permissions.{name}"),
                "this permission has no membership targets. Move it to a separate profile without actingFor",
            ));
        }
    }
    let records = permissions
        .entities
        .iter()
        .filter(|grant| grant.acting_for.is_some())
        .flat_map(|grant| &grant.membership_row_boundaries);
    let actions = permissions
        .actions
        .iter()
        .filter(|grant| grant.acting_for.is_some())
        .flat_map(|grant| &grant.targets)
        .flat_map(|target| &target.membership_row_boundaries);
    let proposals = permissions
        .proposals
        .iter()
        .filter(|grant| grant.acting_for.is_some())
        .flat_map(|grant| &grant.targets)
        .flat_map(|target| &target.membership_row_boundaries);
    for entry in records.chain(actions).chain(proposals) {
        if entities
            .get(&entry.membership)
            .and_then(|entity| entity.membership.as_ref())
            .is_some_and(|membership| uses_other_claim(membership, non_sub_profiles))
        {
            errors.push(Diagnostic::error(
                "breg.access-profile.acting-for-principal-claim",
                format!("recordTypes[id={}].membership.profiles", entry.membership),
                "every profile listed in an actingFor source's membership.profiles must use principalClaim: sub",
            ));
        }
    }
}

/// The Proposal grant a party Proposal's owner reads, edits or submits it
/// through. Start runs the same test at runtime across every profile the
/// caller reaches.
pub(crate) fn is_owner_entry(grant: &crate::model::CompiledProposalPermission) -> bool {
    grant.party == Some(ProposalParty::Owner)
        && grant.operations.iter().any(|operation| {
            matches!(
                operation,
                crate::contract::ProposalOperation::Get
                    | crate::contract::ProposalOperation::Edit
                    | crate::contract::ProposalOperation::Submit
            )
        })
}

/// Whether a grant can take `Registry-Acting-For` for a party of the one key
/// Record type `key`.
pub(crate) fn takes_party_of<'a>(
    entities: &BTreeMap<String, CompiledEntity>,
    targets: impl IntoIterator<Item = (&'a str, &'a [crate::model::CompiledMembershipBoundary])>,
    key: &[String],
) -> bool {
    crate::acting_for::explain_grant(entities, targets)
        .is_some_and(|grant| grant.usable && grant.key_record_types == key)
}

/// A profile whose Start grant takes `Registry-Acting-For` must give the
/// owner entry it holds on the same Action the same party: otherwise a
/// Proposal started for a party is out of its owner's reach. An owner entry
/// on another profile is checked by Start.
pub(crate) fn validate_proposal_owner_party(
    entities: &BTreeMap<String, CompiledEntity>,
    actions: &CompiledActionInventory,
    errors: &mut Vec<Diagnostic>,
) {
    for action in &actions.actions {
        let crate::model::CompiledActionExecution::Proposal { proposal } = &action.execution else {
            continue;
        };
        for start in &action.permissions {
            if !start.operations.contains(&Operation::Start) {
                continue;
            }
            let Some(key) = crate::acting_for::explain_grant(entities, start.acting_for_targets())
                .filter(|grant| grant.usable)
                .map(|grant| grant.key_record_types)
            else {
                continue;
            };
            for owner in proposal.permissions.iter().filter(|grant| {
                grant.profile_id == start.profile_id
                    && is_owner_entry(grant)
                    && !takes_party_of(entities, grant.acting_for_targets(), &key)
            }) {
                errors.push(Diagnostic::error(
                    "breg.access.proposal-owner-party-unusable",
                    format!(
                        "project.accessProfiles[id={}].permissions.proposals[action={}].targets",
                        owner.profile_id, action.id
                    ),
                    "this profile's Start grant takes Registry-Acting-For, but its owner Proposal grant on the same Action cannot use that party, so the owner could not reach a Proposal started for a party. Give the owner grant's targets the same membership boundary as the Start grant, keyed to the same Record type",
                ));
            }
        }
    }
}

pub(crate) fn validate_access_requirements(
    entities: &BTreeMap<String, EntitySource>,
    errors: &mut Vec<Diagnostic>,
) {
    for entity in entities.values() {
        if let Some(requirements) = &entity.access_requirements {
            let path = format!("recordTypes[id={}].accessRequirements", entity.id);
            if requirements.required_scopes.is_empty()
                && requirements.allowed_purposes.is_empty()
                && requirements.row_boundaries.is_empty()
            {
                errors.push(Diagnostic::error("breg.access.requirements-empty", &path,
                    "declare at least one scope, purpose, or row requirement; an empty block provides no protection"));
            }
            if requirements
                .required_scopes
                .iter()
                .chain(&requirements.allowed_purposes)
                .any(|s| s.is_empty())
            {
                errors.push(Diagnostic::error(
                    "breg.access.requirements-empty-value",
                    &path,
                    "scope and purpose requirements must be nonempty strings",
                ));
            }
            for (index, boundary) in requirements.row_boundaries.iter().enumerate() {
                let field_type = if boundary.field == "id" {
                    Some(&FieldTypeSource::Uuid)
                } else {
                    entity
                        .fields
                        .iter()
                        .find(|field| {
                            field.id == boundary.field
                                && !matches!(
                                    field.field_type,
                                    FieldTypeSource::Structured { .. }
                                        | FieldTypeSource::Crs84Point { .. }
                                        | FieldTypeSource::Crs84Polygon { .. }
                                )
                        })
                        .map(|field| &field.field_type)
                };
                if !field_type.is_some_and(|field_type| boundary.valid_operand_for(field_type))
                    || requirements.row_boundaries[..index].contains(boundary)
                {
                    errors.push(Diagnostic::error("breg.access.requirements-row-boundary-invalid",
                        format!("{path}.rowBoundaries[{index}]"),
                        "use a unique boundary on a scalar stored field or id, with a nonempty claim or a fixed value of the field's type"));
                }
            }
            for profile in &entity.access_profiles {
                check_profile(
                    requirements,
                    profile,
                    &profile_path(&entity.id, &profile.id),
                    errors,
                );
            }
        }
        // Relationship routes use the root profile, not the target's direct profile.
        // Check scopes/purposes against every visited entity. Target/join row requirements
        // cannot be claimed as enforced by a root-only row predicate.
        for profile in &entity.access_profiles {
            for grant in &profile.read_paths {
                let Some(path) = entity.read_paths.iter().find(|p| p.id == grant.path) else {
                    continue;
                };
                for visited in [&path.through, &path.to] {
                    let Some(requirements) = entities
                        .get(visited)
                        .and_then(|e| e.access_requirements.as_ref())
                    else {
                        continue;
                    };
                    let location = format!(
                        "{}.readPaths[path={}].requirements[recordType={visited}]",
                        profile_path(&entity.id, &profile.id),
                        path.id
                    );
                    let mut request_requirements = requirements.clone();
                    request_requirements.row_boundaries.clear();
                    check_profile(&request_requirements, profile, &location, errors);
                    if !requirements.row_boundaries.is_empty() {
                        errors.push(Diagnostic::error("breg.access.requirements-read-path-row-boundary-unsupported", location,
                            "this relationship route enforces root rows only; use a direct grant on the protected record type instead of this read-path grant"));
                    }
                }
            }
        }
    }
}

/// A direct write that sets a reference field must name a record the same
/// profile can read. Without a `get` or `reference` grant on the target
/// Record type every such write would be refused at run time, so the grant
/// is required here. A `reference` grant serves nothing else, so one that no
/// write of its profile uses is refused too. Predecessor rehearsal permits a
/// missing grant while reconstructing a schema under the archived authority.
pub(crate) fn validate_reference_targets(
    entities: &BTreeMap<String, EntitySource>,
    require_target_grants: bool,
    errors: &mut Vec<Diagnostic>,
) {
    let mut named = BTreeSet::new();
    for entity in entities.values() {
        for grant in &entity.access_profiles {
            if !grant.operations.iter().any(|operation| {
                matches!(
                    operation,
                    Operation::Create | Operation::Patch | Operation::Batch | Operation::Import
                )
            }) {
                continue;
            }
            for field_id in &grant.writable_fields {
                let Some(crate::contract::FieldTypeSource::Reference { target, .. }) = entity
                    .fields
                    .iter()
                    .find(|field| field.id == *field_id)
                    .map(|field| &field.field_type)
                else {
                    continue;
                };
                // An unknown target has its own diagnostic.
                let Some(target) = entities.get(target) else {
                    continue;
                };
                named.insert((target.id.as_str(), grant.id.as_str()));
                let readable = target.access_profiles.iter().any(|candidate| {
                    candidate.id == grant.id
                        && (candidate.operations.contains(&Operation::Get)
                            || candidate.operations.contains(&Operation::Reference))
                });
                if require_target_grants && !readable {
                    errors.push(Diagnostic::error(
                        "breg.access.reference-target-ungranted",
                        format!(
                            "recordTypes[id={}].accessProfiles[id={}].writableFields[field={field_id}]",
                            entity.id, grant.id
                        ),
                        "a direct write names a referenced record only if the same profile can read it; grant this profile get, or reference to name records without reading them, on the referenced Record type, bounded to the records it may name",
                    ));
                }
            }
        }
    }
    for entity in entities.values() {
        for grant in &entity.access_profiles {
            if grant.operations.contains(&Operation::Reference)
                && !named.contains(&(entity.id.as_str(), grant.id.as_str()))
            {
                errors.push(Diagnostic::error(
                    "breg.access.reference-grant-unused",
                    format!(
                        "recordTypes[id={}].accessProfiles[id={}].operations",
                        entity.id, grant.id
                    ),
                    "no direct write of this profile names a record of this Record type, so the reference grant admits nothing; remove it, or make the profile's reference field to this Record type writable",
                ));
            }
        }
    }
}

pub(crate) fn check_profile(
    requirements: &AccessRequirementsSource,
    profile: &AccessProfileSource,
    path: &str,
    errors: &mut Vec<Diagnostic>,
) {
    check_profile_authority(
        requirements,
        &profile.required_scopes,
        &profile.required_purposes,
        path,
        errors,
    );
    for boundary in &requirements.row_boundaries {
        if !profile.row_boundaries.contains(boundary) {
            errors.push(Diagnostic::error(
                "breg.access.requirements-row-boundary-missing",
                format!("{path}.rowBoundaries[field={}]", boundary.field),
                "Include the Record type's exact field, operand and operator binding.",
            ));
        }
    }
}

pub(crate) fn check_profile_authority(
    requirements: &AccessRequirementsSource,
    required_scopes: &crate::contract::UniqueSet<String>,
    required_purposes: &crate::contract::UniqueSet<String>,
    path: &str,
    errors: &mut Vec<Diagnostic>,
) {
    for scope in requirements.required_scopes.difference(required_scopes) {
        errors.push(Diagnostic::error("breg.access.requirements-scope-missing", format!("{path}.requiredScopes[value={scope}]"),
            "add the record type's mandatory scope to this profile; granting other scopes does not satisfy it"));
    }
    if !requirements.allowed_purposes.is_empty()
        && (required_purposes.is_empty()
            || !required_purposes.is_subset(&requirements.allowed_purposes))
    {
        errors.push(Diagnostic::error("breg.access.requirements-purpose-widened", format!("{path}.requiredPurposes"),
            "require a nonempty subset of the record type's allowedPurposes; an empty list allows every purpose"));
    }
}

const TASK_GRANT_ROWS_UNBOUND: &str = "breg.access-profile.task-grant-rows-unbound";
const TASK_GRANT_ROWS_UNBOUND_MESSAGE: &str = "this task-grant profile binds no rows to the grant's subject. Fixed values restrict rows independently of the signed identity. Author a claim boundary on a subject key or a membership boundary to bind the grant to its subject";

pub(crate) fn access_findings(entities: &BTreeMap<String, EntitySource>) -> Vec<Diagnostic> {
    let mut findings = Vec::new();
    for entity in entities.values() {
        for profile in &entity.access_profiles {
            let path = profile_path(&entity.id, &profile.id);
            let caller_is_bounded =
                !profile.required_scopes.is_empty() && !profile.required_purposes.is_empty();
            if entity.classification != Classification::Public
                && profile.operations.contains(&Operation::List)
                && profile.row_boundaries.is_empty()
                && profile.membership_boundaries.is_empty()
                && !caller_is_bounded
            {
                findings.push(Diagnostic::finding("breg.access.profile-unrestricted-collection", format!("{path}.rowBoundaries"),
                    "this profile lists rows without direct or membership row boundaries. Configured consent and other disclosure checks still apply. Caller filters are not authorization. Review this broad access and restrict the profile to intended callers. Statistical release publishers require unrestricted reads of their dataset dependencies"));
            }
            // A reference grant serves no read: an unrestricted one lets the
            // profile's writes name any active record, as every write could
            // before writes checked their references.
            if entity.classification != Classification::Public
                && profile.row_boundaries.is_empty()
                && profile.membership_boundaries.is_empty()
                && !profile.operations.contains(&Operation::List)
                && !profile.operations.contains(&Operation::Reference)
                && !caller_is_bounded
            {
                findings.push(Diagnostic::finding("breg.access.profile-unrestricted-rows", format!("{path}.rowBoundaries"),
                    "this profile has no direct or membership row restriction for its granted operations. Review this registry-wide access"));
            }
            // A task grant binds rows through its signed claims or current
            // membership. Fixed values restrict rows independently of the grant.
            if entity.classification != Classification::Public
                && profile.task_grant.is_some()
                && profile
                    .row_boundaries
                    .iter()
                    .all(|boundary| boundary.claim().is_none())
                && profile.membership_boundaries.is_empty()
            {
                findings.push(Diagnostic::finding(
                    TASK_GRANT_ROWS_UNBOUND,
                    format!("{path}.rowBoundaries"),
                    TASK_GRANT_ROWS_UNBOUND_MESSAGE,
                ));
            }
            let write_operations = [Operation::Create, Operation::Patch, Operation::Import]
                .into_iter()
                .filter(|operation| profile.operations.contains(operation))
                .map(|operation| format!("`{}`", operation_id(operation)))
                .collect::<Vec<_>>();
            if !write_operations.is_empty() && profile.writable_fields.is_empty() {
                findings.push(Diagnostic::finding("breg.access.profile-no-writable-fields", format!("{path}.writableFields"),
                    &format!("this profile grants {} and names no writable field, so every write naming a field is refused and a required field can never be supplied. List the fields this profile may write, or remove the write operations", write_operations.join(", "))));
            }
            // A row boundary compiles to an INSERT `WITH CHECK` pinning its field to
            // the boundary's value, so a permission that creates must keep the field
            // writable. The record id is never a writable field, so a boundary on it
            // is outside that advice.
            let creates = profile.operations.contains(&Operation::Create)
                || profile.operations.contains(&Operation::Import);
            let patches = profile.operations.contains(&Operation::Patch);
            let boundary_fields = profile
                .row_boundaries
                .iter()
                .map(|b| b.field.as_str())
                .filter(|field| *field != "id")
                .collect::<BTreeSet<_>>();
            // Equality binds both the old and new row to one value. Only
            // an `in` boundary allows a patch to move between authorized values.
            if patches
                && profile.row_boundaries.iter().any(|b| {
                    b.operator == BoundaryOperator::In && profile.writable_fields.contains(&b.field)
                })
            {
                let advice = if creates {
                    "keep it writable for create, and use a separate patch permission without it if moving records is not intended"
                } else {
                    "remove it from writableFields unless moving records is intended"
                };
                findings.push(Diagnostic::finding("breg.access.profile-writable-row-boundary", format!("{path}.writableFields"),
                    &format!("patch can change an authorization-bound field within the caller's allowed values; {advice}")));
            }
            if creates {
                for field in boundary_fields
                    .iter()
                    .filter(|field| !profile.writable_fields.contains(**field))
                {
                    findings.push(Diagnostic::finding("breg.access.profile-row-boundary-not-writable", format!("{path}.writableFields"),
                        &format!("create is permitted, but row boundary field `{field}` is not writable: a create cannot name it, the row policy pins it to the boundary value on insert, and every create is refused. Add `{field}` to writableFields, or remove create from this permission")));
                }
            }
            if profile.revision_access && profile.operations.contains(&Operation::Revisions) {
                findings.push(Diagnostic::finding("breg.access.profile-revision-history", format!("{path}.revisionAccess"),
                    "history can disclose previous values of readable fields, including values removed from the current record; review historical disclosure separately"));
            }
            if profile.operations.contains(&Operation::Snapshot) {
                findings.push(Diagnostic::finding("breg.access.profile-snapshot-history", format!("{path}.operations"),
                    "snapshot reads can reproduce retained historical rows under current authorization; review stored-field projection, filters, and row restrictions separately"));
            }
            if profile.allow_data_export {
                findings.push(Diagnostic::finding("breg.access.profile-data-export", format!("{path}.allowDataExport"),
                    "bulk export is enabled; disabling it later cannot recall downloaded data. Review the readable fields and row restrictions"));
            }
            for field in &profile.readable_fields {
                if entity
                    .fields
                    .iter()
                    .any(|f| &f.id == field && f.classification > entity.classification)
                    || entity
                        .derived
                        .iter()
                        .flat_map(|d| &d.fields)
                        .any(|f| &f.id == field && f.classification > entity.classification)
                {
                    findings.push(Diagnostic::finding("breg.access.profile-higher-classification", format!("{path}.readableFields[field={field}]"),
                        "this field is more sensitive than its record type's classification; verify the profile's scope and purpose before disclosing it"));
                }
            }
            for permission in &profile.read_paths {
                let Some(read_path) = entity
                    .read_paths
                    .iter()
                    .find(|read_path| read_path.id == permission.path)
                else {
                    continue;
                };
                let direct_grant_covers_fields = entities
                    .get(&read_path.to)
                    .and_then(|target| {
                        target
                            .access_profiles
                            .iter()
                            .find(|target_profile| target_profile.id == profile.id)
                    })
                    .is_some_and(|target_profile| {
                        let reads_directly = target_profile.operations.iter().any(|operation| {
                            matches!(
                                operation,
                                Operation::Get
                                    | Operation::Lookup
                                    | Operation::List
                                    | Operation::Snapshot
                            ) || (*operation == Operation::Revisions
                                && target_profile.revision_access)
                        });
                        // A path applies the root permission's caller and row
                        // gates, never the target permission's. Treat a direct
                        // target grant as covering it only when every root
                        // caller can directly read every target row.
                        reads_directly
                            && target_profile.row_boundaries.is_empty()
                            && target_profile.membership_boundaries.is_empty()
                            && target_profile.require_consent.is_empty()
                            && target_profile
                                .required_scopes
                                .is_subset(&profile.required_scopes)
                            && admits_every_token_of(target_profile.into(), profile.into())
                            && permission
                                .readable_fields
                                .iter()
                                .all(|field| target_profile.readable_fields.contains(field))
                    });
                if direct_grant_covers_fields {
                    continue;
                }
                let fields = permission
                    .readable_fields
                    .iter()
                    .map(String::as_str)
                    .collect::<Vec<_>>()
                    .join(", ");
                findings.push(Diagnostic::finding(
                    "breg.access.profile-related-disclosure",
                    format!("{path}.readPaths[path={}]", permission.path),
                    &format!(
                        "profile `{}` can read `{}` records linked to `{}` through `{}` on read path `{}`; it sees fields {fields} under its own `{}` row boundaries, and access profiles declared for `{}` do not apply",
                        profile.id,
                        read_path.to,
                        entity.id,
                        read_path.through,
                        read_path.id,
                        entity.id,
                        read_path.to,
                    ),
                ));
            }
        }
    }
    findings
}

/// Findings on target permissions after their types and referenced entities have compiled.
pub(crate) fn compiled_access_findings(
    entities: &BTreeMap<String, CompiledEntity>,
    actions: &CompiledActionInventory,
) -> Vec<Diagnostic> {
    let mut findings = Vec::new();
    let mut link_bound = BTreeSet::new();
    for action in &actions.actions {
        for entity in crate::consent::self_bound_targets(action, entities) {
            for grant in &action.permissions {
                link_bound.insert(format!(
                    "actions[id={}].permissions[profile={}].targets[recordType={entity}].rowBoundaries",
                    action.id, grant.profile_id
                ));
            }
        }
    }
    for reach in row_reach(entities, actions) {
        // Ordinary permissions and read-path grants retain their existing
        // finding codes above; a read path reaches related rows under the
        // root profile's own boundaries, which is not a target authority.
        if reach.surface == "record" || reach.surface == "read_path" {
            continue;
        }
        // A `self` consent issuer's subject and record targets are bound
        // through the caller's principal link, not by a row boundary.
        if reach.rows == "all"
            && !link_bound.contains(&reach.source_path)
            && entities
                .get(&reach.entity)
                .is_some_and(|entity| entity.classification != Classification::Public)
        {
            findings.push(Diagnostic::finding("breg.access.target-unrestricted-rows", &reach.source_path,
                "this target permission has no claim-bound row restriction, within its configured operation and field limits. Review this registry-wide target authority"));
        }
    }
    for action in &actions.actions {
        let proposal_permissions: &[crate::model::CompiledProposalPermission] = match &action
            .execution
        {
            crate::model::CompiledActionExecution::Proposal { proposal } => &proposal.permissions,
            _ => &[],
        };
        let action_targets = action
            .permissions
            .iter()
            .filter(|grant| grant.task_grant.is_some())
            .flat_map(|grant| {
                grant.entity_target_locks().map(move |target| {
                    (
                        &target.entity_id,
                        target.row_boundaries.iter().all(|boundary| boundary.claim().is_none())
                            && target.membership_boundaries.is_empty(),
                        format!(
                            "actions[id={}].permissions[profile={}].targets[recordType={}].rowBoundaries",
                            action.id, grant.profile_id, target.entity_id
                        ),
                    )
                })
            });
        let proposal_targets = proposal_permissions
            .iter()
            .filter(|grant| grant.task_grant.is_some())
            .flat_map(|grant| {
                grant.targets.iter().map(move |target| {
                    (
                        &target.entity_id,
                        target.row_boundaries.iter().all(|boundary| boundary.claim().is_none())
                            && target.membership_boundaries.is_empty(),
                        format!(
                            "actions[id={}].execution.proposal.permissions[profile={}].targets[recordType={}].rowBoundaries",
                            action.id, grant.profile_id, target.entity_id
                        ),
                    )
                })
            });
        for (entity_id, unbounded, path) in action_targets.chain(proposal_targets) {
            if unbounded
                && entities
                    .get(entity_id)
                    .is_some_and(|entity| entity.classification != Classification::Public)
            {
                findings.push(Diagnostic::finding(
                    TASK_GRANT_ROWS_UNBOUND,
                    path,
                    TASK_GRANT_ROWS_UNBOUND_MESSAGE,
                ));
            }
        }
    }
    for entity in entities.values() {
        ungated_client_findings(entity, &mut findings);
    }
    findings
}

/// Findings on the access decisions a project writes, read before they are
/// copied onto each entity.
pub(crate) fn project_access_findings(
    project: &RegistryProject,
    entities: &BTreeMap<String, EntitySource>,
) -> Vec<Diagnostic> {
    let mut findings = Vec::new();
    for profile in &project.access_profiles {
        let path = format!("project.accessProfiles[id={}]", profile.id);
        if profile.required_scopes.is_empty() {
            let narrower = project
                .access_profiles
                .iter()
                .filter(|other| {
                    other.id != profile.id && admits_every_token_of(profile.into(), (*other).into())
                })
                .map(|other| format!("`{}`", other.id))
                .collect::<Vec<_>>();
            if !narrower.is_empty() {
                findings.push(Diagnostic::finding("breg.access.profile-subsumes-narrower", format!("{path}.requiredScopes"), &format!(
                    "this profile requires no scope and admits every token admitted by {}, so a caller admitted there also reaches what this profile grants by selecting it. Review what this profile grants, or require a scope here",
                    narrower.join(", "))));
            }
        }
        for (member, items) in [
            ("requiredScopes", &profile.required_scopes),
            ("requiredPurposes", &profile.required_purposes),
            ("requesterClients", &profile.requester_clients),
        ] {
            wildcard_spelled_finding(items, format!("{path}.{member}"), &mut findings);
        }
    }
    for entity in entities.values() {
        if let Some(requirements) = &entity.access_requirements {
            let path = format!("recordTypes[id={}].accessRequirements", entity.id);
            for (member, items) in [
                ("requiredScopes", &requirements.required_scopes),
                ("allowedPurposes", &requirements.allowed_purposes),
            ] {
                wildcard_spelled_finding(items, format!("{path}.{member}"), &mut findings);
            }
        }
    }
    findings
}

/// The entity and identifier of every profile a module contributed, read
/// before the project's profiles are copied onto the entities.
pub(crate) fn module_profile_keys(
    entities: &BTreeMap<String, EntitySource>,
) -> BTreeSet<(String, String)> {
    entities
        .values()
        .flat_map(|entity| {
            entity
                .access_profiles
                .iter()
                .map(|profile| (entity.id.clone(), profile.id.clone()))
        })
        .collect()
}

/// The project-profile findings, for the profiles a module contributed.
/// A module profile is compared with every other profile on its entity,
/// whether the module or the project wrote it.
pub(crate) fn module_access_findings(
    entities: &BTreeMap<String, EntitySource>,
    module_profiles: &BTreeSet<(String, String)>,
) -> Vec<Diagnostic> {
    let mut findings = Vec::new();
    for entity in entities.values() {
        for profile in &entity.access_profiles {
            if !module_profiles.contains(&(entity.id.clone(), profile.id.clone())) {
                continue;
            }
            let path = profile_path(&entity.id, &profile.id);
            if profile.required_scopes.is_empty() {
                let narrower = entity
                    .access_profiles
                    .iter()
                    .filter(|other| {
                        other.id != profile.id
                            && admits_every_token_of(profile.into(), (*other).into())
                    })
                    .map(|other| format!("`{}`", other.id))
                    .collect::<Vec<_>>();
                if !narrower.is_empty() {
                    findings.push(Diagnostic::finding("breg.access.profile-subsumes-narrower", format!("{path}.requiredScopes"), &format!(
                        "this profile requires no scope and admits every token admitted by {}, so a caller admitted there also reaches what this profile grants by selecting it. Review what this profile grants, or require a scope here",
                        narrower.join(", "))));
                }
            }
            for (member, items) in [
                ("requiredScopes", &profile.required_scopes),
                ("requiredPurposes", &profile.required_purposes),
                ("requesterClients", &profile.requester_clients),
            ] {
                wildcard_spelled_finding(items, format!("{path}.{member}"), &mut findings);
            }
        }
    }
    findings
}

/// The members of a profile that decide which tokens may select it.
struct TokenGates<'a> {
    actor_kind: Option<ActorKindSource>,
    principal_claim: &'a str,
    required_purposes: &'a BTreeSet<String>,
    requester_clients: &'a BTreeSet<String>,
    task_grant: bool,
}

impl<'a> From<&'a ProjectAccessProfileSource> for TokenGates<'a> {
    fn from(profile: &'a ProjectAccessProfileSource) -> Self {
        Self {
            actor_kind: profile.actor_kind,
            principal_claim: &profile.principal_claim,
            required_purposes: &profile.required_purposes,
            requester_clients: &profile.requester_clients,
            task_grant: profile.task_grant.is_some(),
        }
    }
}

impl<'a> From<&'a AccessProfileSource> for TokenGates<'a> {
    fn from(profile: &'a AccessProfileSource) -> Self {
        Self {
            actor_kind: profile.actor_kind,
            principal_claim: &profile.principal_claim,
            required_purposes: &profile.required_purposes,
            requester_clients: &profile.requester_clients,
            task_grant: profile.task_grant.is_some(),
        }
    }
}

/// Whether `open`, a profile that requires no scope, admits every token
/// `narrower` admits, whatever scopes `narrower` requires. It mirrors the
/// request-time profile gates: a member `open` leaves out admits everything,
/// a member it writes must cover what `narrower` writes, and a profile bound
/// to a task grant admits no token another profile admits.
fn admits_every_token_of(open: TokenGates<'_>, narrower: TokenGates<'_>) -> bool {
    let covers = |open: &BTreeSet<String>, narrower: &BTreeSet<String>| {
        open.is_empty() || (!narrower.is_empty() && narrower.is_subset(open))
    };
    // A delegated token is admitted only by an agent profile, and an agent
    // profile admits no other kind.
    let same_actors = open.actor_kind == narrower.actor_kind
        || (open.actor_kind.is_none() && narrower.actor_kind != Some(ActorKindSource::Agent));
    open.principal_claim == narrower.principal_claim
        && covers(open.required_purposes, narrower.required_purposes)
        && covers(open.requester_clients, narrower.requester_clients)
        && same_actors
        && !open.task_grant
        && !narrower.task_grant
}

/// An allow-list item spelled like a wildcard is one name. Nothing here
/// matches by pattern, so it grants and restricts exactly as any other item.
fn wildcard_spelled_finding(
    items: &BTreeSet<String>,
    path: String,
    findings: &mut Vec<Diagnostic>,
) {
    if items
        .iter()
        .any(|item| matches!(item.as_str(), "*" | "unrestricted"))
    {
        findings.push(Diagnostic::finding(
            "breg.access.wildcard-spelled-item",
            path,
            "The item is spelled like a wildcard but names one entry: `*` and `unrestricted` match nothing else in this list.",
        ));
    }
}

/// A client that may read a gated entity through a profile without consent
/// makes the consent gate a choice of profile, not a guarantee. The compiler
/// refuses a client the gated profile also admits
/// (`breg.consent.require-shared-client`), so what remains here is an ungated
/// profile that admits any client.
fn ungated_client_findings(entity: &CompiledEntity, findings: &mut Vec<Diagnostic>) {
    let gated = entity
        .access_profiles
        .values()
        .filter(|profile| !crate::consent::requirements(entity, &profile.id).is_empty())
        .collect::<Vec<_>>();
    if gated.is_empty() {
        return;
    }
    let gated_ids = gated
        .iter()
        .map(|profile| format!("`{}`", profile.id))
        .collect::<Vec<_>>()
        .join(", ");
    for profile in entity.access_profiles.values() {
        if !crate::consent::reads_existing_rows(profile)
            || !crate::consent::requirements(entity, &profile.id).is_empty()
        {
            continue;
        }
        let path = format!("{}.requesterClients", profile_path(&entity.id, &profile.id));
        if profile.requester_clients.is_empty() {
            findings.push(Diagnostic::finding("breg.access.consent-ungated-client", path, &format!(
                "this profile admits any client and reads `{}` without consent, so a client of the consent-gated {gated_ids} can read the same rows through it. List requesterClients that no gated profile admits",
                entity.id)));
        }
    }
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AccessExplanation {
    /// Authored project profile presentation, including profiles granting nothing.
    #[serde(serialize_with = "crate::artifacts::serialize_inspected_presentations")]
    pub access_profiles: Vec<crate::model::CompiledAccessProfileDisplay>,
    pub scope_matching: &'static str,
    pub purpose_matching: &'static str,
    pub row_matching: &'static str,
    pub profile_selection: &'static str,
    pub relationship_matching: &'static str,
    pub missing_claims: &'static str,
    pub evaluation: &'static str,
    pub routes: crate::model::CompiledAccessInventory,
    #[serde(rename = "recordTypes")]
    pub entities: Vec<EntityAccessExplanation>,
    pub actions: serde_json::Value,
    /// Autonomous policy, the existing writers that can shape it, and the
    /// exact product-owned Action ceiling it may exercise in the future.
    pub timers: Vec<TimerAccessExplanation>,
    pub row_reach: Vec<RowReachExplanation>,
    pub claim_contract: Option<crate::authority::AuthorityInventory>,
    pub claim_contract_error: Option<crate::authority::AuthorityInventoryError>,
    /// Membership sources, the access profiles each admits, and the Actions
    /// that can appoint into it.
    pub membership_sources: Vec<MembershipSourceExplanation>,
    /// Consent-gated permissions and the recipients they admit; null when the
    /// project declares neither.
    pub consent: Option<ConsentExplanation>,
    /// Who may do what with each statistical dataset; empty when the project
    /// declares none.
    pub statistical_datasets: Vec<StatisticalDatasetAccessExplanation>,
    /// External Views reachable by each compiled profile.
    pub external_views: Vec<ExternalAccessExplanation>,
    /// Indexed external projections each compiled profile may refresh.
    pub refresh_external_projections: Vec<ExternalAccessExplanation>,
    /// Membership sources each service profile may check for mandates.
    pub mandate_checks: Vec<MandateCheckExplanation>,
    /// Record hierarchies, their parent fields, built-in limits, and profiles
    /// that can change `parent`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hierarchies: Vec<HierarchyAccessExplanation>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HierarchyAccessExplanation {
    #[serde(rename = "recordType")]
    pub entity: String,
    pub parent_field: String,
    pub maximum_depth: i16,
    pub maximum_closure_rewrite_rows: i64,
    pub parent_write_profiles: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MembershipSourceExplanation {
    #[serde(rename = "recordType")]
    pub entity: String,
    pub key_field: String,
    pub key_record_type: String,
    pub principal_field: String,
    pub active_field: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub valid_from_field: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub valid_until_field: Option<String>,
    pub profiles: Vec<String>,
    pub appointing_actions: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExternalAccessExplanation {
    pub profile_id: String,
    pub resources: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MandateCheckExplanation {
    pub profile_id: String,
    pub resources: Vec<String>,
    pub actor_kind: Option<ActorKindSource>,
    pub requester_clients: UniqueSet<String>,
    pub principal_claim: String,
    pub required_scopes: UniqueSet<String>,
    pub required_purposes: UniqueSet<String>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TimerAccessExplanation {
    #[serde(rename = "recordType")]
    pub entity: String,
    pub timer: String,
    pub source_module: Option<String>,
    pub invoke: String,
    pub control_fields: BTreeSet<String>,
    pub predicate_fields: BTreeSet<String>,
    pub effect_input_fields: BTreeSet<String>,
    pub control_writers: Vec<TimerWriterExplanation>,
    pub predicate_writers: Vec<TimerWriterExplanation>,
    pub effect_input_writers: Vec<TimerWriterExplanation>,
    pub future_effect: TimerFutureEffectExplanation,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TimerWriterExplanation {
    pub surface: &'static str,
    pub id: String,
    pub source_path: String,
    pub operations: BTreeSet<Operation>,
    pub fields: BTreeSet<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub access_profiles: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TimerFutureEffectExplanation {
    pub authority: &'static str,
    pub record_grant_relationship: &'static str,
    pub system_grant: crate::model::CompiledSystemApplyGrant,
}

/// The access profiles that hold each operation on one statistical dataset.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StatisticalDatasetAccessExplanation {
    pub dataset: String,
    #[serde(flatten)]
    pub display: crate::contract::PresentationSource,
    /// Authentication requirements for every dataset profile, including dataset-only readers.
    #[serde(serialize_with = "crate::artifacts::serialize_inspected_presentations")]
    pub access_profiles: Vec<AccessProfileSource>,
    /// Profiles that read live counts.
    pub read_live: Vec<String>,
    /// Profiles that read exact values of ended periods.
    pub read_exact: Vec<String>,
    /// The profile that publishes releases; empty when the dataset has none.
    pub publish: Vec<String>,
    /// Every profile that reads published releases.
    pub read_releases: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConsentExplanation {
    pub condition: &'static str,
    pub unmapped_clients: &'static str,
    pub trust_model: &'static str,
    pub ungating: &'static str,
    pub organizations: Vec<RecipientOrganizationExplanation>,
    pub groups: Vec<RecipientGroupExplanation>,
    pub clients: Vec<ConsentClientExplanation>,
    pub records: Vec<ConsentRecordExplanation>,
    pub permissions: Vec<GatedPermissionExplanation>,
    pub issuers: Vec<ConsentIssuerExplanation>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RecipientOrganizationExplanation {
    pub id: String,
    pub name: String,
    pub clients: Vec<String>,
    pub groups: Vec<String>,
    /// No client acts for a retired organization; its code stays so earlier
    /// consent rows keep their meaning.
    pub retired: bool,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RecipientGroupExplanation {
    pub id: String,
    pub name: String,
    pub members: Vec<String>,
    /// Every client of every member organization.
    pub clients: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConsentClientExplanation {
    pub client: String,
    pub organization: Option<String>,
    /// The organization plus every group containing it; empty fails closed.
    pub recipients: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConsentRecordExplanation {
    #[serde(rename = "recordType")]
    pub entity: String,
    pub maximum_duration_days: u32,
    pub gives: Vec<String>,
    pub revokes: Vec<String>,
    pub refusals: Vec<String>,
    pub scopes: Vec<String>,
    pub indexes: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GatedPermissionExplanation {
    #[serde(rename = "recordType")]
    pub entity: String,
    pub profile: String,
    pub source_path: String,
    pub record: String,
    pub on: String,
    pub condition: String,
    pub purposes: Vec<String>,
    pub scope: String,
    pub maximum_duration_days: u32,
    pub probe_function: String,
    pub indexes: Vec<String>,
    pub readable_fields: Vec<ReadableFieldExplanation>,
    pub clients: Vec<ConsentClientExplanation>,
    pub issuing_actions: Vec<ConsentIssuerExplanation>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReadableFieldExplanation {
    pub field: String,
    pub classification: Option<Classification>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConsentIssuerExplanation {
    pub action: String,
    pub issuer: ConsentIssuerSource,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EntityAccessExplanation {
    #[serde(rename = "recordType")]
    pub entity: String,
    pub classification: Classification,
    /// Direct grants remain constrained by the Record type mutation policy.
    pub mutation_policy: serde_json::Value,
    pub requirements: Option<AccessRequirementsSource>,
    /// Every condition in full, `when` literals included. Author inspection
    /// only: no runtime surface carries them.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub disclosure_conditions: Vec<crate::model::CompiledDisclosureCondition>,
    pub profiles: Vec<serde_json::Value>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct UnreadableLookupSelectorFieldNote<'a> {
    record_type: &'a str,
    profile: &'a str,
    selector: &'a str,
    lookup_index: usize,
    value_origin: crate::contract::LookupValueOrigin,
    unreadable_fields: Vec<&'a str>,
}

/// Make effective defaults explicit only in author inspection. The compiled
/// profile's serialization remains the package and runtime authority contract.
fn inspect_record_profile(
    entity: &CompiledEntity,
    profile: &AccessProfileSource,
) -> serde_json::Value {
    let mut value = crate::artifacts::inspected_presentation(profile);
    if profile.row_boundaries.is_empty() && profile.membership_boundaries.is_empty() {
        value["rowBoundaries"] = serde_json::json!("unrestricted");
    }
    value["allowCount"] = serde_json::json!(profile.allow_count);
    for (index, grant) in profile.read_paths.iter().enumerate() {
        let Some(path) = entity.read_paths.get(&grant.path) else {
            continue;
        };
        value["readPaths"][index]["targetRecordType"] = serde_json::json!(path.to);
        value["readPaths"][index]["throughRecordType"] = serde_json::json!(path.through);
        value["readPaths"][index]["route"] = serde_json::json!(path.route);
    }
    let unreadable_lookup_selector_fields = profile
        .lookups
        .iter()
        .enumerate()
        .filter_map(|(lookup_index, grant)| {
            let selector = entity.selector_profiles.get(&grant.selector)?;
            let unreadable_fields = selector
                .fields
                .iter()
                .filter(|field| !profile.readable_fields.contains(field.as_str()))
                .map(String::as_str)
                .collect::<Vec<_>>();
            (!unreadable_fields.is_empty()).then_some(UnreadableLookupSelectorFieldNote {
                record_type: &entity.id,
                profile: &profile.id,
                selector: &grant.selector,
                lookup_index,
                value_origin: grant.value_origin,
                unreadable_fields,
            })
        })
        .collect::<Vec<_>>();
    if !unreadable_lookup_selector_fields.is_empty() {
        value["unreadableLookupSelectorFields"] =
            serde_json::to_value(unreadable_lookup_selector_fields)
                .expect("unreadable lookup selector field notes serialize");
    }
    value
}

/// Configuration locations identify compiled permissions, not original file line numbers.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RowReachExplanation {
    #[serde(rename = "recordType")]
    pub entity: String,
    pub profile: String,
    pub source_path: String,
    pub surface: &'static str,
    pub rows: &'static str,
    pub row_boundaries: Vec<RowBoundarySource>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub membership_boundaries: Vec<ExpandedMembershipBoundarySource>,
    /// Whether `Registry-Acting-For` can be used on this grant and which party
    /// Record types its membership entries key on. Present when the grant has
    /// at least one membership boundary.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub acting_for: Option<ActingForExplanation>,
    pub owner_only: bool,
    /// The Proposal party the grant is bound to, for a Proposal target.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub party: Option<crate::contract::ProposalParty>,
    /// Action target authority is enforced only while the named Action runs.
    /// It is an additional grant and never becomes ordinary Record CRUD.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub action_target_authority: Option<ActionTargetAuthorityExplanation>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ActingForExplanation {
    pub key_record_types: Vec<String>,
    pub usable: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub unbounded_targets: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ActionTargetAuthorityExplanation {
    pub enforcement: &'static str,
    pub record_grant_relationship: &'static str,
    /// Reports only whether the same profile has any direct Record grant for
    /// this Record type. It does not compare that grant's operations or row
    /// boundaries, or imply that Action authority grants ordinary CRUD.
    pub has_direct_record_grant: bool,
    pub uses: Vec<ActionTargetUseExplanation>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ActionTargetUseExplanation {
    pub role: &'static str,
    pub operation: Operation,
    pub source: CompiledActionTargetUseSource,
}

fn row_reach(
    entities: &BTreeMap<String, CompiledEntity>,
    actions: &CompiledActionInventory,
) -> Vec<RowReachExplanation> {
    let record_memberships = |entries: &[MembershipBoundarySource]| {
        entries
            .iter()
            .filter_map(|entry| match entry {
                MembershipBoundarySource::Expanded(entry) => Some(entry.clone()),
                MembershipBoundarySource::Declared(_) => None,
            })
            .collect()
    };
    let target_memberships = |entries: &[crate::model::CompiledMembershipBoundary]| {
        entries
            .iter()
            .filter_map(|entry| {
                let declaration = entities
                    .get(&entry.membership_entity)?
                    .membership
                    .as_ref()?;
                Some(ExpandedMembershipBoundarySource {
                    field: entry.field.clone(),
                    membership_entity: entry.membership_entity.clone(),
                    membership_key_field: declaration.key.clone(),
                    principal_field: declaration.principal.clone(),
                    active_field: declaration.active.clone(),
                    valid_from_field: declaration
                        .validity
                        .as_ref()
                        .and_then(|validity| validity.from.clone()),
                    valid_until_field: declaration
                        .validity
                        .as_ref()
                        .and_then(|validity| validity.until.clone()),
                    within_hierarchy: entry.within_hierarchy.clone(),
                    fields: entry.fields.clone(),
                })
            })
            .collect()
    };
    let mut reach = Vec::new();
    let mut add = |entity: &str,
                   profile: &str,
                   source_path: String,
                   surface,
                   boundaries: &[RowBoundarySource],
                   memberships: Vec<ExpandedMembershipBoundarySource>,
                   acting_for: Option<ActingForExplanation>,
                   party: Option<crate::contract::ProposalParty>,
                   action_target_authority| {
        reach.push(RowReachExplanation {
            entity: entity.to_owned(),
            profile: profile.to_owned(),
            source_path,
            surface,
            rows: match (boundaries.is_empty(), memberships.is_empty()) {
                (true, true) => "all",
                (false, true) => "claim_bound",
                (true, false) => "membership_bound",
                (false, false) => "claim_and_membership_bound",
            },
            row_boundaries: boundaries.to_vec(),
            membership_boundaries: memberships,
            acting_for,
            owner_only: party == Some(crate::contract::ProposalParty::Owner),
            party,
            action_target_authority,
        });
    };
    for entity in entities.values() {
        for profile in entity.access_profiles.values() {
            let path = profile_path(&entity.id, &profile.id);
            let acting_for = crate::acting_for::explain_grant(
                entities,
                crate::acting_for::record_target(entity, &profile.id),
            );
            add(
                &entity.id,
                &profile.id,
                format!("{path}.rowBoundaries"),
                "record",
                &profile.row_boundaries,
                record_memberships(&profile.membership_boundaries),
                acting_for.clone(),
                None,
                None,
            );
            for grant in &profile.read_paths {
                let Some(read_path) = entity.read_paths.get(&grant.path) else {
                    continue;
                };
                add(
                    &read_path.to,
                    &profile.id,
                    format!("{path}.readPaths[path={}]", grant.path),
                    "read_path",
                    &profile.row_boundaries,
                    record_memberships(&profile.membership_boundaries),
                    acting_for.clone(),
                    None,
                    None,
                );
            }
        }
    }
    for action in &actions.actions {
        for grant in &action.permissions {
            let grant_acting_for =
                crate::acting_for::explain_grant(entities, grant.acting_for_targets());
            for target in grant.entity_target_locks() {
                add(
                    &target.entity_id,
                    &grant.profile_id,
                    format!(
                        "actions[id={}].permissions[profile={}].targets[recordType={}].rowBoundaries",
                        action.id, grant.profile_id, target.entity_id
                    ),
                    "action_target",
                    &target.row_boundaries,
                    target_memberships(&target.membership_boundaries),
                    grant_acting_for.clone(),
                    None,
                    Some(ActionTargetAuthorityExplanation {
                        enforcement: "runtime_enforced",
                        record_grant_relationship: "additional",
                        has_direct_record_grant: entities
                            .get(&target.entity_id)
                            .is_some_and(|entity| {
                                entity.access_profiles.contains_key(&grant.profile_id)
                            }),
                        uses: grant
                            .targets
                            .iter()
                            .filter(|use_| use_.entity_id == target.entity_id)
                            .map(|use_| ActionTargetUseExplanation {
                                role: match use_.operation {
                                    Operation::Create
                                    | Operation::Patch
                                    | Operation::Tombstone
                                    | Operation::Batch
                                    | Operation::Import => "write",
                                    Operation::Get
                                    | Operation::Lookup
                                    | Operation::List
                                    | Operation::Revisions
                                    | Operation::Snapshot
                                    | Operation::Invoke
                                    | Operation::Start
                                    | Operation::Reference => "existing_target",
                                },
                                operation: use_.operation,
                                source: use_.source.clone(),
                            })
                            .collect(),
                    }),
                );
            }
        }
        if let crate::model::CompiledActionExecution::Proposal { proposal } = &action.execution {
            for grant in &proposal.permissions {
                let grant_acting_for =
                    crate::acting_for::explain_grant(entities, grant.acting_for_targets());
                for target in &grant.targets {
                    add(
                        &target.entity_id,
                        &grant.profile_id,
                        format!(
                            "actions[id={}].execution.proposal.permissions[profile={}].targets[recordType={}].rowBoundaries",
                            action.id, grant.profile_id, target.entity_id
                        ),
                        "proposal_target",
                        &target.row_boundaries,
                        target_memberships(&target.membership_boundaries),
                        grant_acting_for.clone(),
                        grant.party,
                        None,
                    );
                }
            }
        }
    }
    reach
}

fn timer_writer_explanations(
    entity: &CompiledEntity,
    actions: &CompiledActionInventory,
    fields: &BTreeSet<String>,
    include_tombstone: bool,
) -> Vec<TimerWriterExplanation> {
    let write_operations = [
        Operation::Create,
        Operation::Patch,
        Operation::Tombstone,
        Operation::Batch,
        Operation::Import,
    ];
    let mut writers = entity
        .access_profiles
        .values()
        .filter_map(|profile| {
            let affected_fields = profile
                .writable_fields
                .intersection(fields)
                .cloned()
                .collect::<BTreeSet<_>>();
            let operations = write_operations
                .iter()
                .copied()
                .filter(|operation| {
                    profile.operations.contains(operation)
                        && match operation {
                            Operation::Tombstone => include_tombstone,
                            _ => !affected_fields.is_empty(),
                        }
                })
                .collect::<BTreeSet<_>>();
            if operations.is_empty() {
                return None;
            }
            Some(TimerWriterExplanation {
                surface: "record-permission",
                id: profile.id.clone(),
                source_path: profile_path(&entity.id, &profile.id),
                operations,
                fields: affected_fields,
                access_profiles: vec![profile.id.clone()],
            })
        })
        .collect::<Vec<_>>();

    for action in &actions.actions {
        let uses = action
            .target_uses
            .iter()
            .filter(|target| {
                if target.entity_id != entity.id {
                    return false;
                }
                match target.operation {
                    Operation::Create | Operation::Patch => !target.fields.is_disjoint(fields),
                    Operation::Tombstone => include_tombstone,
                    _ => false,
                }
            })
            .collect::<Vec<_>>();
        if uses.is_empty() {
            continue;
        }
        let operations = uses
            .iter()
            .map(|target| target.operation)
            .collect::<BTreeSet<_>>();
        let affected_fields = uses
            .iter()
            .flat_map(|target| target.fields.intersection(fields).cloned())
            .collect::<BTreeSet<_>>();
        let mut access_profiles = action
            .permissions
            .iter()
            .filter(|permission| {
                permission.targets.iter().any(|target| {
                    uses.iter().any(|use_| {
                        target.entity_id == use_.entity_id
                            && target.operation == use_.operation
                            && target.source == use_.source
                    })
                })
            })
            .map(|permission| permission.profile_id.clone())
            .collect::<BTreeSet<_>>();
        if let crate::model::CompiledActionExecution::Proposal { proposal } = &action.execution {
            access_profiles.extend(
                proposal
                    .permissions
                    .iter()
                    .filter(|permission| {
                        permission.operations.iter().any(|operation| {
                            matches!(
                                operation,
                                crate::contract::ProposalOperation::Edit
                                    | crate::contract::ProposalOperation::Add
                                    | crate::contract::ProposalOperation::Answer
                                    | crate::contract::ProposalOperation::Submit
                                    | crate::contract::ProposalOperation::Revise
                                    | crate::contract::ProposalOperation::Apply
                                    | crate::contract::ProposalOperation::Rebase
                                    | crate::contract::ProposalOperation::Retry
                            )
                        }) && permission
                            .targets
                            .iter()
                            .any(|target| target.entity_id == entity.id)
                    })
                    .map(|permission| permission.profile_id.clone()),
            );
        }
        writers.push(TimerWriterExplanation {
            surface: "action",
            id: action.id.clone(),
            source_path: format!("actions[id={}]", action.id),
            operations,
            fields: affected_fields,
            access_profiles: access_profiles.into_iter().collect(),
        });
    }
    writers
}

fn explain_timers(registry: &CompiledRegistry) -> Vec<TimerAccessExplanation> {
    registry
        .entities()
        .values()
        .flat_map(|entity| {
            entity.timers.values().map(|timer| TimerAccessExplanation {
                entity: entity.id.clone(),
                timer: timer.id.clone(),
                source_module: timer.source_module.clone(),
                invoke: timer.invoke.clone(),
                control_fields: timer.control_fields.clone(),
                predicate_fields: timer.predicate_fields.clone(),
                effect_input_fields: timer.effect_input_fields.clone(),
                control_writers: timer_writer_explanations(
                    entity,
                    registry.actions(),
                    &timer.control_fields,
                    true,
                ),
                predicate_writers: timer_writer_explanations(
                    entity,
                    registry.actions(),
                    &timer.predicate_fields,
                    false,
                ),
                effect_input_writers: timer_writer_explanations(
                    entity,
                    registry.actions(),
                    &timer.effect_input_fields,
                    false,
                ),
                future_effect: TimerFutureEffectExplanation {
                    authority: "product-owned",
                    record_grant_relationship: "none",
                    system_grant: timer.system_grant.clone(),
                },
            })
        })
        .collect()
}

/// Explain compiled authority without verifying credentials or evaluating records.
pub fn explain_access(registry: &CompiledRegistry) -> AccessExplanation {
    let (claim_contract, claim_contract_error) =
        match crate::authority::authority_inventory(registry) {
            Ok(inventory) => (Some(inventory), None),
            Err(error) => (None, Some(error)),
        };
    AccessExplanation {
        access_profiles: registry.access_profile_displays().to_vec(),
        scope_matching: "all required scopes must be present",
        purpose_matching: "one allowed purpose must match; a profile that names none accepts every purpose",
        row_matching: "All claim, fixed-value and current membership row predicates must hold. Unrestricted rowBoundaries impose no direct or membership predicate. Proposal caller ownership also limits Proposal operations.",
        profile_selection: "one profile per request; selecting its name never grants authority and profiles are not merged",
        relationship_matching: "relationship paths use the root profile row boundaries and the path's target field permissions; target direct profiles do not apply",
        missing_claims: "missing required direct claims cannot satisfy their row boundary or verified-claim lookup; types and scalar/set shape are listed in claimContract",
        evaluation: "configuration inspection only; credentials and record access are not evaluated",
        routes: crate::model::CompiledAccessInventory {
            entries: registry.access().entries.clone(),
            mandate_checks: Vec::new(),
        },
        entities: registry
            .entities()
            .values()
            .map(|entity| EntityAccessExplanation {
                entity: entity.id.clone(),
                classification: entity.classification,
                mutation_policy: crate::artifacts::render_mutation_policy(entity),
                requirements: entity.access_requirements.clone(),
                disclosure_conditions: entity.disclosure_conditions.clone(),
                profiles: entity
                    .access_profiles
                    .values()
                    .map(|profile| inspect_record_profile(entity, profile))
                    .collect(),
            })
            .collect(),
        actions: serde_json::json!({
            "actions": registry.actions().actions.iter().map(crate::artifacts::inspect_action).collect::<Vec<_>>(),
            "routes": registry.actions().routes,
            "access": registry.actions().access,
        }),
        timers: explain_timers(registry),
        row_reach: row_reach(registry.entities(), registry.actions()),
        claim_contract,
        claim_contract_error,
        membership_sources: explain_membership_sources(registry),
        consent: explain_consent(registry),
        statistical_datasets: registry
            .statistical_datasets()
            .values()
            .map(|dataset| {
                let releases = dataset.releases.as_ref();
                StatisticalDatasetAccessExplanation {
                    dataset: dataset.id.clone(),
                    display: dataset.display.clone(),
                    access_profiles: dataset.access_profiles.values().cloned().collect(),
                    read_live: dataset.live_profiles.iter().cloned().collect(),
                    read_exact: dataset
                        .exact_reads
                        .as_ref()
                        .map(|exact| exact.readers.iter().cloned().collect())
                        .unwrap_or_default(),
                    publish: releases
                        .map(|releases| releases.publisher.clone())
                        .into_iter()
                        .collect(),
                    // A live reader and the publisher read releases too, so
                    // the audience is all three sets together.
                    read_releases: releases
                        .map(|releases| {
                            dataset
                                .live_profiles
                                .iter()
                                .chain([&releases.publisher])
                                .chain(&releases.readers)
                                .cloned()
                                .collect::<BTreeSet<_>>()
                        })
                        .unwrap_or_default()
                        .into_iter()
                        .collect(),
                }
            })
            .collect(),
        external_views: registry
            .external_views()
            .grants
            .iter()
            .map(|(profile, views)| ExternalAccessExplanation {
                profile_id: profile.clone(),
                resources: views.keys().cloned().collect(),
            })
            .collect(),
        refresh_external_projections: registry
            .external_views()
            .refresh
            .iter()
            .map(|(profile, projections)| ExternalAccessExplanation {
                profile_id: profile.clone(),
                resources: projections.iter().map(ToString::to_string).collect(),
            })
            .collect(),
        mandate_checks: registry
            .access()
            .mandate_checks
            .iter()
            .map(|grant| MandateCheckExplanation {
                profile_id: grant.profile.id.clone(),
                resources: grant.sources.iter().cloned().collect(),
                actor_kind: grant.profile.actor_kind,
                requester_clients: grant.profile.requester_clients.clone(),
                principal_claim: grant.profile.principal_claim.clone(),
                required_scopes: grant.profile.required_scopes.clone(),
                required_purposes: grant.profile.required_purposes.clone(),
            })
            .collect(),
        hierarchies: explain_hierarchies(registry),
    }
}

fn explain_hierarchies(registry: &CompiledRegistry) -> Vec<HierarchyAccessExplanation> {
    registry
        .entities()
        .values()
        .filter_map(|entity| {
            let hierarchy = entity.hierarchy.as_ref()?;
            let mut writers = BTreeSet::new();
            for (profile_id, profile) in &entity.access_profiles {
                if profile.operations.contains(&Operation::Patch)
                    && (profile.writable_fields.contains(&hierarchy.parent)
                        || profile.writable_fields.contains("*"))
                {
                    writers.insert(profile_id.clone());
                }
            }
            for action in &registry.actions().actions {
                let writes_parent = if action.handler.is_some() {
                    action
                        .target_uses
                        .iter()
                        .any(|t| t.entity_id == entity.id && t.operation == Operation::Patch)
                } else {
                    action.effects.iter().any(|effect| {
                        effect.target.entity_id == entity.id
                            && effect.operation == Operation::Patch
                            && effect.mutations.iter().any(|m| match m {
                                crate::model::CompiledPlanMutation::Set { field, .. }
                                | crate::model::CompiledPlanMutation::Clear { field } => {
                                    field == &hierarchy.parent
                                }
                            })
                    })
                };
                if !writes_parent {
                    continue;
                }
                match &action.execution {
                    crate::model::CompiledActionExecution::Immediate => {
                        for perm in &action.permissions {
                            if perm.operations.contains(&Operation::Invoke) {
                                writers.insert(perm.profile_id.clone());
                            }
                        }
                    }
                    crate::model::CompiledActionExecution::Proposal { proposal } => {
                        for perm in &proposal.permissions {
                            if perm
                                .operations
                                .contains(&crate::contract::ProposalOperation::Submit)
                                || perm
                                    .operations
                                    .contains(&crate::contract::ProposalOperation::Apply)
                            {
                                writers.insert(perm.profile_id.clone());
                            }
                        }
                    }
                }
            }
            Some(HierarchyAccessExplanation {
                entity: entity.id.clone(),
                parent_field: hierarchy.parent.clone(),
                maximum_depth: crate::hierarchy::MAX_HIERARCHY_DEPTH,
                maximum_closure_rewrite_rows: crate::hierarchy::MAX_CLOSURE_REWRITE_ROWS,
                parent_write_profiles: writers.into_iter().collect(),
            })
        })
        .collect()
}

fn explain_membership_sources(registry: &CompiledRegistry) -> Vec<MembershipSourceExplanation> {
    registry
        .entities()
        .values()
        .filter_map(|entity| {
            let declaration = entity.membership.as_ref()?;
            let key_record_type = match entity
                .fields
                .get(&declaration.key)
                .map(|field| &field.field_type)
            {
                Some(FieldTypeSource::Reference { target, .. }) => target.clone(),
                _ => return None,
            };
            let mut probe_fields = BTreeSet::from([
                declaration.key.as_str(),
                declaration.principal.as_str(),
                declaration.active.as_str(),
            ]);
            if let Some(validity) = &declaration.validity {
                if let Some(from) = &validity.from {
                    probe_fields.insert(from.as_str());
                }
                if let Some(until) = &validity.until {
                    probe_fields.insert(until.as_str());
                }
            }
            let mut appointing_actions = Vec::new();
            for action in &registry.actions().actions {
                let grants_via_effects = action
                    .effects
                    .iter()
                    .filter(|effect| effect.target.entity_id == entity.id)
                    .any(|effect| {
                        effect.operation == Operation::Create
                            || effect.mutations.iter().any(|mutation| {
                                let crate::model::CompiledPlanMutation::Set { field, value } =
                                    mutation
                                else {
                                    return false;
                                };
                                probe_fields.contains(field.as_str())
                                    && !(field == &declaration.active
                                        && matches!(
                                            value,
                                            crate::model::CompiledPlanValue::Literal {
                                                value: serde_json::Value::Bool(false)
                                            }
                                        ))
                            })
                    });
                let grants_via_handler = action.handler.as_ref().is_some_and(|handler| {
                    handler
                        .writes
                        .iter()
                        .filter(|slot| slot.ceiling.target_entity_id == entity.id)
                        .any(|slot| {
                            slot.ceiling.operation == Operation::Create
                                || slot
                                    .ceiling
                                    .fields
                                    .iter()
                                    .any(|field| probe_fields.contains(field.as_str()))
                        })
                });
                if grants_via_effects || grants_via_handler {
                    appointing_actions.push(action.id.clone());
                }
            }
            Some(MembershipSourceExplanation {
                entity: entity.id.clone(),
                key_field: declaration.key.clone(),
                key_record_type,
                principal_field: declaration.principal.clone(),
                active_field: declaration.active.clone(),
                valid_from_field: declaration
                    .validity
                    .as_ref()
                    .and_then(|validity| validity.from.clone()),
                valid_until_field: declaration
                    .validity
                    .as_ref()
                    .and_then(|validity| validity.until.clone()),
                profiles: declaration.profiles.iter().cloned().collect(),
                appointing_actions,
            })
        })
        .collect()
}

fn consent_client(
    recipients: &crate::model::CompiledRecipients,
    client: &str,
) -> ConsentClientExplanation {
    ConsentClientExplanation {
        client: client.to_owned(),
        organization: recipients
            .organizations
            .iter()
            .find(|organization| organization.clients.iter().any(|id| id == client))
            .map(|organization| organization.id.clone()),
        recipients: recipients.recipient_set(client).into_iter().collect(),
    }
}

fn explain_consent(registry: &CompiledRegistry) -> Option<ConsentExplanation> {
    let recipients = registry.recipients();
    let entities = registry.entities();
    if recipients.is_empty()
        && entities
            .values()
            .all(|entity| entity.consent_record.is_none() && entity.consent_requirements.is_empty())
    {
        return None;
    }
    let issuers = registry
        .actions()
        .actions
        .iter()
        .filter_map(|action| {
            Some(ConsentIssuerExplanation {
                action: action.id.clone(),
                issuer: action.consent_issuer?,
            })
        })
        .collect::<Vec<_>>();
    let index_names = |entity: &CompiledEntity| {
        crate::consent::index_statements(entity)
            .into_iter()
            .map(|(_, name, _)| name)
            .collect::<Vec<_>>()
    };
    let records = entities
        .values()
        .filter_map(|entity| {
            let record = entity.consent_record.as_ref()?;
            Some(ConsentRecordExplanation {
                entity: entity.id.clone(),
                maximum_duration_days: record.maximum_duration_days,
                gives: record.gives.iter().cloned().collect(),
                revokes: record.revokes.iter().cloned().collect(),
                refusals: record.refusals.iter().cloned().collect(),
                scopes: entity
                    .fields
                    .values()
                    .find_map(|field| match &field.field_type {
                        FieldTypeSource::VocabularyCode { vocabulary, values }
                            if vocabulary == crate::consent::SCOPES_VOCABULARY =>
                        {
                            Some(values.clone())
                        }
                        _ => None,
                    })
                    .unwrap_or_default(),
                indexes: index_names(entity),
            })
        })
        .collect();
    let mut clients = recipients
        .clients()
        .map(str::to_owned)
        .collect::<BTreeSet<_>>();
    let mut permissions = Vec::new();
    for entity in entities.values() {
        for (profile_id, requirements) in &entity.consent_requirements {
            let Some(profile) = entity.access_profiles.get(profile_id) else {
                continue;
            };
            clients.extend(profile.requester_clients.iter().cloned());
            for (index, requirement) in requirements.iter().enumerate() {
                let Some(record_entity) = entities.get(&requirement.record) else {
                    continue;
                };
                let Some(record) = &record_entity.consent_record else {
                    continue;
                };
                let purposes = profile
                    .required_purposes
                    .iter()
                    .cloned()
                    .collect::<Vec<_>>();
                let maximum_duration_days = record.maximum_duration_days;
                let days = if maximum_duration_days == 1 {
                    "day"
                } else {
                    "days"
                };
                permissions.push(GatedPermissionExplanation {
                    entity: entity.id.clone(),
                    profile: profile.id.clone(),
                    source_path: format!(
                        "{}.requireConsent[{index}]",
                        profile_path(&entity.id, &profile.id)
                    ),
                    record: requirement.record.clone(),
                    on: requirement.on.clone(),
                    condition: format!(
                        "each `{}` row is disclosed only while `{}` holds a {} decision whose subject is the row's `{}`, whose recipient is in the caller's recipient set, whose purpose is the request purpose and whose scope is `{}`; the decision must have started, must not have passed its until or {maximum_duration_days} {days} after it was given, and no later revoke for the same subject, recipient, purpose and scope may supersede it",
                        entity.id,
                        requirement.record,
                        record
                            .gives
                            .iter()
                            .map(|code| format!("`{code}`"))
                            .collect::<Vec<_>>()
                            .join(" or "),
                        requirement.on,
                        profile.id
                    ),
                    purposes,
                    scope: profile.id.clone(),
                    maximum_duration_days,
                    probe_function: crate::consent::function_name(&entity.id, &profile.id, index),
                    indexes: index_names(record_entity),
                    readable_fields: profile
                        .readable_fields
                        .iter()
                        .map(|field| ReadableFieldExplanation {
                            field: field.clone(),
                            classification: entity.fields.get(field).map(|f| f.classification),
                        })
                        .collect(),
                    clients: profile
                        .requester_clients
                        .iter()
                        .map(|client| consent_client(recipients, client))
                        .collect(),
                    issuing_actions: registry
                        .actions()
                        .actions
                        .iter()
                        .filter(|action| {
                            action.effects.iter().any(|effect| {
                                effect.operation == Operation::Create
                                    && effect.target.entity_id == requirement.record
                            })
                        })
                        .filter_map(|action| {
                            Some(ConsentIssuerExplanation {
                                action: action.id.clone(),
                                issuer: action.consent_issuer?,
                            })
                        })
                        .collect(),
                });
            }
        }
    }
    Some(ConsentExplanation {
        condition: "a gated profile discloses a row only while every one of its requireConsent checks holds; a check holds while a current, unsuperseded give exists for the row's subject, one of the caller's recipients, the request purpose and the profile id as scope",
        unmapped_clients: "each gated profile's requesterClients map to recipient organizations; a client no organization lists has an empty recipient set, so every consent check it reaches fails closed",
        trust_model: "a consent probe reads the consent table only under its own marker (registry.consent_probe equal to the probe function and registry.access_profile equal to the gated profile), the same processing-only marker model as membership boundaries; registry.recipients is set from the verified requester client, never from a token claim or request header",
        ungating: "the gated profile id is the consent scope; to stop requiring consent, declare a new profile id and list the old one in retiredConsentScopes, never remove requireConsent in place",
        organizations: recipients
            .organizations
            .iter()
            .map(|organization| RecipientOrganizationExplanation {
                id: organization.id.clone(),
                name: organization.name.clone(),
                clients: organization.clients.clone(),
                groups: recipients
                    .groups
                    .iter()
                    .filter(|group| group.members.contains(&organization.id))
                    .map(|group| group.id.clone())
                    .collect(),
                retired: organization.clients.is_empty(),
            })
            .collect(),
        groups: recipients
            .groups
            .iter()
            .map(|group| RecipientGroupExplanation {
                id: group.id.clone(),
                name: group.name.clone(),
                members: group.members.clone(),
                clients: recipients
                    .organizations
                    .iter()
                    .filter(|organization| group.members.contains(&organization.id))
                    .flat_map(|organization| organization.clients.iter().cloned())
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .collect(),
            })
            .collect(),
        clients: clients
            .iter()
            .map(|client| consent_client(recipients, client))
            .collect(),
        records,
        permissions,
        issuers,
    })
}
