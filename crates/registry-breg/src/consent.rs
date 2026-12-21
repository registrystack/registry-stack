// SPDX-License-Identifier: Apache-2.0
//! Subject-issued consent records and the read permissions that require them.
//!
//! A consent-record entity is an append-only table of decisions keyed by
//! (subject, recipient, purpose, scope). A `requireConsent` permission returns
//! a row only while the caller's recipient set holds a current, unsuperseded
//! give for the row's subject under the request purpose and the profile id.
//! The engine knows the decision sets, the validity bounds and the key; the
//! meaning of any decision code stays in the project.

use std::collections::{BTreeMap, BTreeSet};

use crate::contract::{
    AccessProfileSource, ActionSource, BoundaryOperator, ConsentIssuerSource, EntitySource,
    FieldTypeSource, MutationMode, Operation, ProjectAccessProfileSource, RegistryProject,
    RowBoundarySource, MAX_CONSENT_DURATION_DAYS,
};
use crate::diagnostics::Diagnostic;
use crate::generated_ddl::{quote_identifier, quote_literal};
use crate::membership::{RowProbe, RowProbeForm};
use crate::model::{
    CompiledAction, CompiledActionInput, CompiledConsentRecord, CompiledConsentRequirement,
    CompiledEntity, CompiledPlanMutation, CompiledPlanValue, CompiledRecipients,
};
use crate::physical_names::hex_prefix;
use sha2::{Digest, Sha256};

/// The synthesized vocabulary of every organization and group id.
pub const RECIPIENTS_VOCABULARY: &str = "registry-recipients";
/// The synthesized vocabulary of every gated profile id plus retired scopes.
pub const SCOPES_VOCABULARY: &str = "registry-consent-scopes";
/// The reserved claim carrying the caller's recipient set. No token supplies it.
pub const RECIPIENTS_CLAIM: &str = "registry:recipients";
/// The reserved claim prefix carrying one consent entity's feed decisions.
pub const DECISIONS_CLAIM_PREFIX: &str = "registry:consent-decisions:";

/// The canonical row identity, bound to `record_id` by the consent probe.
pub(crate) const OWN_ID: &str = "id";

/// One organization plus its groups stays within the 64-value `in` bound.
const MAX_GROUPS_PER_ORGANIZATION: usize = 63;
const MAX_FEED_DECISIONS: usize = 64;

/// Whether a claim name is filled by the engine and never read from a token.
pub fn is_reserved_claim(claim: &str) -> bool {
    claim == RECIPIENTS_CLAIM || claim.starts_with(DECISIONS_CLAIM_PREFIX)
}

/// The reserved claim carrying one consent entity's feed decision set.
pub fn decisions_claim(entity: &str) -> String {
    format!("{DECISIONS_CLAIM_PREFIX}{entity}")
}

/// The feed decision set of every consent-record entity, keyed by entity id;
/// each fills its reserved decisions claim.
#[cfg(feature = "runtime")]
pub(crate) fn feed_decisions(
    entities: &BTreeMap<String, CompiledEntity>,
) -> BTreeMap<String, BTreeSet<String>> {
    entities
        .values()
        .filter_map(|entity| {
            entity
                .consent_record
                .as_ref()
                .map(|record| (entity.id.clone(), record.feed_decisions()))
        })
        .collect()
}

/// The compiler-synthesized vocabularies. Each is present only when it has a
/// value, so a project without consent resolves exactly as before.
pub(crate) fn synthesized_vocabularies(
    project: &RegistryProject,
    entities: &BTreeMap<String, EntitySource>,
) -> Vec<(&'static str, Vec<String>)> {
    let mut vocabularies = Vec::new();
    let recipients = project
        .recipients
        .iter()
        .flat_map(|recipients| {
            recipients
                .organizations
                .iter()
                .map(|organization| organization.id.clone())
                .chain(recipients.groups.iter().map(|group| group.id.clone()))
        })
        .collect::<BTreeSet<_>>();
    if !recipients.is_empty() {
        vocabularies.push((RECIPIENTS_VOCABULARY, recipients.into_iter().collect()));
    }
    let scopes = entities
        .values()
        .flat_map(|entity| &entity.access_profiles)
        .filter(|profile| !profile.require_consent.is_empty())
        .map(|profile| profile.id.clone())
        .chain(project.retired_consent_scopes.iter().cloned())
        .collect::<BTreeSet<_>>();
    if !scopes.is_empty() {
        vocabularies.push((SCOPES_VOCABULARY, scopes.into_iter().collect()));
    }
    vocabularies
}

/// The refusal for a scope bound to `registry-consent-scopes` while no
/// profile requires consent: it names the `requireConsent` step that gives
/// the vocabulary its codes.
pub(crate) fn unused_record_message(entities: &BTreeMap<String, EntitySource>) -> String {
    let record = entities.values().find_map(|entity| {
        let record = entity.consent_record.as_ref()?;
        let subject = entity
            .fields
            .iter()
            .find(|field| field.id == record.subject)
            .and_then(|field| match &field.field_type {
                FieldTypeSource::Reference { target, .. } => Some(target.as_str()),
                _ => None,
            });
        Some((entity.id.as_str(), subject))
    });
    let (record, subject) = match record {
        Some((record, Some(subject))) => (record, format!("{subject} rows")),
        Some((record, None)) => (record, "the consent subject's rows".to_owned()),
        None => (
            "<consent record entity>",
            "the consent subject's rows".to_owned(),
        ),
    };
    format!(
        "registry-consent-scopes lists the profiles that require consent, and no profile does yet: add 'requireConsent: [{{record: {record}, on: id}}]' to a permission that reads {subject}, or list a former gated profile id under retiredConsentScopes"
    )
}

pub(crate) fn is_reserved_vocabulary(id: &str) -> bool {
    id == RECIPIENTS_VOCABULARY || id == SCOPES_VOCABULARY
}

pub(crate) fn validate(
    project: &RegistryProject,
    entities: &BTreeMap<String, EntitySource>,
    errors: &mut Vec<Diagnostic>,
) {
    validate_recipients(project, errors);
    validate_retired_scopes(project, entities, errors);
    for entity in entities.values() {
        if let Some(record) = &entity.consent_record {
            validate_record(project, entity, record, entities, errors);
        }
        for profile in &entity.access_profiles {
            if !profile.require_consent.is_empty() {
                validate_requirements(project, entity, profile, entities, errors);
            }
        }
        validate_shared_clients(entity, errors);
    }
    validate_read_paths(entities, errors);
    validate_reserved_claims(project, entities, errors);
}

fn validate_recipients(project: &RegistryProject, errors: &mut Vec<Diagnostic>) {
    let Some(recipients) = &project.recipients else {
        return;
    };
    let mut ids = BTreeSet::new();
    let organizations = recipients
        .organizations
        .iter()
        .map(|organization| organization.id.as_str())
        .collect::<BTreeSet<_>>();
    for (id, name, contact, path) in recipients
        .organizations
        .iter()
        .map(|organization| {
            (
                &organization.id,
                &organization.name,
                Some(&organization.contact),
                "recipients.organizations[]",
            )
        })
        .chain(
            recipients
                .groups
                .iter()
                .map(|group| (&group.id, &group.name, None, "recipients.groups[]")),
        )
    {
        if !valid_identifier(id) || !ids.insert(id.as_str()) {
            errors.push(Diagnostic::error(
                "breg.recipients.id",
                format!("{path}.id"),
                "organization and group ids share one namespace; each must be unique and use the lowercase identifier grammar",
            ));
        }
        if name.trim().is_empty()
            || registry_platform_yaml::DisplayText::new(name.as_str()).is_err()
            || contact.is_some_and(|contact| {
                contact.trim().is_empty()
                    || registry_platform_yaml::DisplayText::new(contact.as_str()).is_err()
            })
        {
            errors.push(Diagnostic::error(
                "breg.recipients.id",
                path,
                "every recipient declares a name, and every organization a contact, shown in notices",
            ));
        }
    }
    let mut clients = BTreeSet::new();
    for organization in &recipients.organizations {
        for client in &organization.clients {
            if client.trim().is_empty() || !clients.insert(client.as_str()) {
                errors.push(Diagnostic::error(
                    "breg.recipients.client-unique",
                    format!("recipients.organizations[id={}].clients", organization.id),
                    "a client acts for at most one organization; list each non-empty client once",
                ));
            }
        }
    }
    let mut memberships = BTreeMap::<&str, usize>::new();
    for group in &recipients.groups {
        let members = group
            .members
            .iter()
            .map(String::as_str)
            .collect::<BTreeSet<_>>();
        if members.len() != group.members.len()
            || members.iter().any(|member| !organizations.contains(member))
        {
            errors.push(Diagnostic::error(
                "breg.recipients.group-members",
                format!("recipients.groups[id={}].members", group.id),
                "group members are distinct declared organizations; groups do not nest",
            ));
        }
        for member in members {
            *memberships.entry(member).or_default() += 1;
        }
    }
    for (organization, count) in memberships {
        if count > MAX_GROUPS_PER_ORGANIZATION {
            errors.push(Diagnostic::error(
                "breg.recipients.set-bound",
                format!("recipients.organizations[id={organization}]"),
                "an organization belongs to at most 63 groups, so its recipient set fits one row-boundary value set",
            ));
        }
    }
}

fn validate_retired_scopes(
    project: &RegistryProject,
    entities: &BTreeMap<String, EntitySource>,
    errors: &mut Vec<Diagnostic>,
) {
    let current = entities
        .values()
        .flat_map(|entity| &entity.access_profiles)
        .map(|profile| profile.id.as_str())
        .chain(
            project
                .access_profiles
                .iter()
                .map(|profile| profile.id.as_str()),
        )
        .collect::<BTreeSet<_>>();
    let mut seen = BTreeSet::new();
    for scope in &project.retired_consent_scopes {
        if !valid_identifier(scope) || current.contains(scope.as_str()) || !seen.insert(scope) {
            errors.push(Diagnostic::error(
                "breg.consent.vocabulary-reserved",
                "retiredConsentScopes",
                "a retired consent scope is a unique former profile id that no current profile uses",
            ));
        }
    }
}

fn validate_record(
    project: &RegistryProject,
    entity: &EntitySource,
    record: &crate::contract::ConsentRecordSource,
    entities: &BTreeMap<String, EntitySource>,
    errors: &mut Vec<Diagnostic>,
) {
    let location = format!("recordTypes[id={}].consentRecord", entity.id);
    if entity.mutation_mode != MutationMode::CreateOnly {
        errors.push(Diagnostic::error(
            "breg.consent.record-mutation-mode",
            format!("recordTypes[id={}].mutationMode", entity.id),
            "a consent-record entity is createOnly; a decision is changed only by a later decision",
        ));
    }
    let field = |id: &str| entity.fields.iter().find(|field| field.id == id);
    let reference_target = |id: &str| match field(id).map(|field| &field.field_type) {
        Some(FieldTypeSource::Reference { target, .. }) => Some(target.clone()),
        _ => None,
    };
    let vocabulary = |id: &str| match field(id).map(|field| &field.field_type) {
        Some(FieldTypeSource::VocabularyCode { vocabulary, values }) => {
            Some((vocabulary.clone(), values.clone()))
        }
        _ => None,
    };
    let timestamp = |id: &str| {
        field(id).is_some_and(|field| matches!(field.field_type, FieldTypeSource::Timestamp))
    };
    let subject_target = reference_target(&record.subject);
    let bound_to = |id: &str, expected: &str| {
        vocabulary(id).is_some_and(|(vocabulary, _)| vocabulary == expected)
    };
    let decision = vocabulary(&record.decision.field);
    let fields_valid = subject_target.is_some()
        && bound_to(&record.recipient, RECIPIENTS_VOCABULARY)
        && bound_to(&record.scope, SCOPES_VOCABULARY)
        && vocabulary(&record.purpose).is_some_and(|(id, _)| !is_reserved_vocabulary(&id))
        && decision
            .as_ref()
            .is_some_and(|(id, _)| !is_reserved_vocabulary(id))
        && timestamp(&record.validity.from)
        && field(&record.validity.from).is_some_and(|field| field.required)
        && record.validity.until.as_deref().is_none_or(timestamp)
        && project.recipients.is_some();
    if !fields_valid {
        errors.push(Diagnostic::error(
            "breg.consent.record-fields",
            &location,
            "subject is a reference; recipient uses registry-recipients (declare project recipients); scope uses registry-consent-scopes; purpose and decision are vocabulary codes; from is a required timestamp and until an optional timestamp",
        ));
    }
    let decisions = &record.decision;
    let codes = decision.map(|(_, values)| values).unwrap_or_default();
    let gives = decisions.gives.iter().collect::<BTreeSet<_>>();
    let revokes = decisions.revokes.iter().collect::<BTreeSet<_>>();
    let refusals = decisions.refusals.iter().collect::<BTreeSet<_>>();
    if gives.is_empty()
        || revokes.is_empty()
        || gives.len() != decisions.gives.len()
        || revokes.len() != decisions.revokes.len()
        || refusals.len() != decisions.refusals.len()
        || !gives.is_disjoint(&revokes)
        || !refusals.is_subset(&revokes)
        || gives.len() + revokes.len() > MAX_FEED_DECISIONS
        || gives
            .iter()
            .chain(&revokes)
            .any(|code| !codes.contains(code))
    {
        errors.push(Diagnostic::error(
            "breg.consent.record-values",
            format!("{location}.decision"),
            "gives and revokes are non-empty, distinct, disjoint codes of the decision vocabulary, at most 64 together, and refusals are a subset of revokes",
        ));
    }
    if !(1..=MAX_CONSENT_DURATION_DAYS).contains(&record.validity.maximum_duration_days) {
        errors.push(Diagnostic::error(
            "breg.consent.record-max-duration",
            format!("{location}.validity.maximumDurationDays"),
            "maximumDurationDays is a whole number of days from 1 to 3652, ten years",
        ));
    }
    let plaintext = [
        Some(&record.subject),
        Some(&record.recipient),
        Some(&record.purpose),
        Some(&record.scope),
        Some(&record.decision.field),
        Some(&record.validity.from),
        record.validity.until.as_ref(),
    ];
    if plaintext
        .into_iter()
        .flatten()
        .any(|id| field(id).is_some_and(|field| field.encrypted))
    {
        errors.push(Diagnostic::error(
            "breg.consent.record-plaintext",
            &location,
            "consent key and validity fields are plaintext; the consent check compares stored values, so ciphertext could never match",
        ));
    }
    let incoming_read_path = entities.values().any(|candidate| {
        candidate
            .read_paths
            .iter()
            .any(|path| path.through == entity.id || path.to == entity.id)
    });
    let subject_is_record = subject_target
        .as_ref()
        .and_then(|target| entities.get(target))
        .is_some_and(|target| target.consent_record.is_some());
    if entity
        .access_profiles
        .iter()
        .any(|profile| !profile.require_consent.is_empty())
        || incoming_read_path
        || subject_is_record
    {
        errors.push(Diagnostic::error(
            "breg.consent.record-leaf",
            &location,
            "a consent-record entity is a leaf: no requireConsent on its own profiles, no incoming read paths, and its subject is not another consent record",
        ));
    }
    for profile in &entity.access_profiles {
        if profile.operations.contains(&Operation::Create)
            || profile.operations.contains(&Operation::Batch)
            || profile.operations.contains(&Operation::Import)
        {
            errors.push(Diagnostic::error(
                "breg.consent.record-direct-write",
                format!(
                    "recordTypes[id={}].accessProfiles[id={}].operations",
                    entity.id, profile.id
                ),
                "consent rows are created only by actions that declare consentIssuer; no profile grants create, batch, or import",
            ));
        }
    }
}

/// Whether a profile reads existing rows of its Record type. A create answers
/// with the row the caller just wrote, an action target only lets the action
/// reference a row, and a reference grant only lets a direct write name one,
/// so none of them reads an existing row.
pub(crate) fn reads_existing_rows(profile: &AccessProfileSource) -> bool {
    !profile.readable_fields.is_empty()
        && profile.operations.iter().any(|operation| {
            !matches!(
                operation,
                Operation::Create | Operation::Invoke | Operation::Reference
            )
        })
}

/// A client that a consent-gated profile and an ungated reading profile of the
/// same Record type both admit chooses whether consent applies, so the gate
/// would be a choice of profile, not a guarantee.
fn validate_shared_clients(entity: &EntitySource, errors: &mut Vec<Diagnostic>) {
    let gated = entity
        .access_profiles
        .iter()
        .filter(|profile| !profile.require_consent.is_empty())
        .collect::<Vec<_>>();
    if gated.is_empty() {
        return;
    }
    let gated_ids = gated
        .iter()
        .map(|profile| format!("`{}`", profile.id))
        .collect::<Vec<_>>()
        .join(", ");
    for profile in &entity.access_profiles {
        if !profile.require_consent.is_empty() || !reads_existing_rows(profile) {
            continue;
        }
        let shared = gated
            .iter()
            .flat_map(|gated| {
                gated
                    .requester_clients
                    .intersection(&profile.requester_clients)
            })
            .map(|client| format!("`{client}`"))
            .collect::<BTreeSet<_>>();
        if shared.is_empty() {
            continue;
        }
        errors.push(Diagnostic::error(
            "breg.consent.require-shared-client",
            format!(
                "recordTypes[id={}].accessProfiles[id={}].requesterClients",
                entity.id, profile.id
            ),
            &format!(
                "{} also select the consent-gated {gated_ids} and would read `{}` without consent through this profile. Give the ungated profile its own client in requesterClients, one no consent-gated profile admits",
                shared.into_iter().collect::<Vec<_>>().join(", "),
                entity.id
            ),
        ));
    }
}

fn validate_requirements(
    project: &RegistryProject,
    entity: &EntitySource,
    profile: &AccessProfileSource,
    entities: &BTreeMap<String, EntitySource>,
    errors: &mut Vec<Diagnostic>,
) {
    let location = format!(
        "recordTypes[id={}].accessProfiles[id={}].requireConsent",
        entity.id, profile.id
    );
    if profile.operations.iter().any(|operation| {
        !matches!(
            operation,
            Operation::Get
                | Operation::Lookup
                | Operation::List
                | Operation::Revisions
                | Operation::Snapshot
        )
    }) || !profile.writable_fields.is_empty()
    {
        errors.push(Diagnostic::error(
            "breg.consent.require-read-only",
            &location,
            "requireConsent supports get, lookup, list, revisions and snapshot only; use a separate profile for writes",
        ));
    }
    if profile.spatial_queries.is_some() {
        errors.push(Diagnostic::error(
            "breg.consent.require-spatial-unsupported",
            &location,
            "spatial bbox uses a separate database authority role that cannot evaluate consent; use ordinary consent-checked reads",
        ));
    }
    if profile.allow_data_export {
        errors.push(Diagnostic::error(
            "breg.consent.require-export-unsupported",
            &location,
            "bulk data export is refused on consent-checked permissions",
        ));
    }
    let clients = project
        .recipients
        .iter()
        .flat_map(|recipients| &recipients.organizations)
        .flat_map(|organization| organization.clients.iter().map(String::as_str))
        .collect::<BTreeSet<_>>();
    if profile.requester_clients.is_empty()
        || profile
            .requester_clients
            .iter()
            .any(|client| !clients.contains(client.as_str()))
    {
        errors.push(Diagnostic::error(
            "breg.consent.require-clients",
            &location,
            "requireConsent needs requesterClients, each listed by a declared recipient organization",
        ));
    }
    for (index, requirement) in profile.require_consent.iter().enumerate() {
        let path = format!("{location}[{index}]");
        let Some((record_entity, record)) =
            entities.get(&requirement.record).and_then(|record_entity| {
                record_entity
                    .consent_record
                    .as_ref()
                    .map(|record| (record_entity, record))
            })
        else {
            errors.push(Diagnostic::error(
                "breg.consent.require-key",
                &path,
                "record must name a consent-record entity",
            ));
            continue;
        };
        let subject_target = record_entity
            .fields
            .iter()
            .find(|field| field.id == record.subject)
            .and_then(|field| match &field.field_type {
                FieldTypeSource::Reference { target, .. } => Some(target.as_str()),
                _ => None,
            });
        let key_valid = if requirement.on == OWN_ID {
            subject_target == Some(entity.id.as_str())
        } else {
            entity
                .fields
                .iter()
                .find(|field| field.id == requirement.on)
                .is_some_and(|field| {
                    !field.encrypted
                        && matches!(&field.field_type,
                            FieldTypeSource::Reference { target, .. } if Some(target.as_str()) == subject_target)
                })
        };
        if !key_valid {
            errors.push(Diagnostic::error(
                "breg.consent.require-key",
                &path,
                "on: id needs a consent subject referencing this entity; any other field is a plaintext stored reference to the consent subject's entity",
            ));
        }
        let purposes = record_entity
            .fields
            .iter()
            .find(|field| field.id == record.purpose)
            .and_then(|field| match &field.field_type {
                FieldTypeSource::VocabularyCode { values, .. } => Some(values),
                _ => None,
            });
        if profile.required_purposes.is_empty()
            || purposes.is_some_and(|purposes| {
                profile
                    .required_purposes
                    .iter()
                    .any(|purpose| !purposes.contains(purpose))
            })
        {
            errors.push(Diagnostic::error(
                "breg.consent.require-purpose",
                &path,
                "requireConsent needs requiredPurposes, each a code of the consent record's purpose vocabulary",
            ));
        }
    }
}

/// A read path never inherits a gated target's consent from its root.
fn validate_read_paths(entities: &BTreeMap<String, EntitySource>, errors: &mut Vec<Diagnostic>) {
    let gated = |id: &String| {
        entities.get(id).is_some_and(|target| {
            target
                .access_profiles
                .iter()
                .any(|profile| !profile.require_consent.is_empty())
        })
    };
    for entity in entities.values() {
        for profile in &entity.access_profiles {
            for grant in &profile.read_paths {
                let Some(path) = entity.read_paths.iter().find(|path| path.id == grant.path) else {
                    continue;
                };
                if gated(&path.through) || gated(&path.to) {
                    errors.push(Diagnostic::error(
                        "breg.consent.require-read-path-target",
                        format!(
                            "recordTypes[id={}].accessProfiles[id={}].readPaths",
                            entity.id, profile.id
                        ),
                        "consent on a read path's intermediate or target entity is not inherited from the root; use the gated entity's direct read route",
                    ));
                }
            }
        }
    }
}

/// The recipient claim binds only a consent record's recipient field on a
/// get and list feed. The decision claim is always synthesized.
fn validate_reserved_claims(
    project: &RegistryProject,
    entities: &BTreeMap<String, EntitySource>,
    errors: &mut Vec<Diagnostic>,
) {
    for entity in entities.values() {
        for profile in &entity.access_profiles {
            let path = format!(
                "recordTypes[id={}].accessProfiles[id={}]",
                entity.id, profile.id
            );
            if is_reserved_claim(&profile.principal_claim) {
                refuse_claim(&format!("{path}.principalClaim"), errors);
            }
            for boundary in &profile.row_boundaries {
                let Some(claim) = boundary.claim() else {
                    continue;
                };
                if !is_reserved_claim(claim) {
                    continue;
                }
                let feed = claim == RECIPIENTS_CLAIM
                    && boundary.operator == BoundaryOperator::In
                    && entity
                        .consent_record
                        .as_ref()
                        .is_some_and(|record| record.recipient == boundary.field)
                    && profile
                        .operations
                        .iter()
                        .all(|operation| matches!(operation, Operation::Get | Operation::List));
                if !feed {
                    refuse_claim(&format!("{path}.rowBoundaries"), errors);
                }
            }
            // A verified-claim lookup would select rows by a reserved claim
            // without the feed's decision bound.
            for lookup in &profile.lookups {
                if lookup
                    .claim_mapping
                    .values()
                    .any(|claim| is_reserved_claim(claim))
                {
                    refuse_claim(
                        &format!("{path}.lookups[selector={}].claimMapping", lookup.selector),
                        errors,
                    );
                }
            }
        }
        if entity
            .access_requirements
            .as_ref()
            .is_some_and(|requirements| {
                requirements
                    .row_boundaries
                    .iter()
                    .filter_map(RowBoundarySource::claim)
                    .any(is_reserved_claim)
            })
        {
            refuse_claim(
                &format!(
                    "recordTypes[id={}].accessRequirements.rowBoundaries",
                    entity.id
                ),
                errors,
            );
        }
    }
    for profile in &project.access_profiles {
        if is_reserved_claim(&profile.principal_claim) {
            refuse_claim(
                &format!("project.accessProfiles[id={}].principalClaim", profile.id),
                errors,
            );
        }
    }
}

fn refuse_claim(path: &str, errors: &mut Vec<Diagnostic>) {
    errors.push(Diagnostic::error(
        "breg.consent.feed-claim",
        path,
        "registry:recipients binds only an in row boundary on a consent record's recipient field in a get and list permission, and registry:consent-decisions claims are synthesized by the compiler",
    ));
}

/// Resolve consent records and requirements onto compiled entities, add the
/// feed decision bound, and return the declared recipients.
pub(crate) fn compile(
    project: &RegistryProject,
    sources: &BTreeMap<String, EntitySource>,
    entities: &mut BTreeMap<String, CompiledEntity>,
) -> CompiledRecipients {
    for source in sources.values() {
        let entity = entities.get_mut(&source.id).expect("compiled entity");
        if let Some(record) = &source.consent_record {
            let column = |id: &str| entity.fields[id].physical_name.clone();
            let compiled = CompiledConsentRecord {
                subject_column: column(&record.subject),
                recipient_column: column(&record.recipient),
                purpose_column: column(&record.purpose),
                scope_column: column(&record.scope),
                decision_field: record.decision.field.clone(),
                decision_column: column(&record.decision.field),
                from_column: column(&record.validity.from),
                until_column: record.validity.until.as_deref().map(column),
                gives: record.decision.gives.iter().cloned().collect(),
                revokes: record.decision.revokes.iter().cloned().collect(),
                refusals: record.decision.refusals.iter().cloned().collect(),
                maximum_duration_days: record.validity.maximum_duration_days,
            };
            let claim = decisions_claim(&entity.id);
            for profile in entity.access_profiles.values_mut() {
                if profile
                    .row_boundaries
                    .iter()
                    .any(|boundary| boundary.claim() == Some(RECIPIENTS_CLAIM))
                {
                    profile.row_boundaries.push(RowBoundarySource::for_claim(
                        compiled.decision_field.clone(),
                        claim.clone(),
                        BoundaryOperator::In,
                    ));
                }
            }
            entity.consent_record = Some(compiled);
        }
        entity.consent_requirements = source
            .access_profiles
            .iter()
            .filter(|profile| !profile.require_consent.is_empty())
            .map(|profile| {
                let requirements = profile
                    .require_consent
                    .iter()
                    .map(|requirement| CompiledConsentRequirement {
                        record: requirement.record.clone(),
                        on: requirement.on.clone(),
                    })
                    .collect();
                (profile.id.clone(), requirements)
            })
            .collect();
    }
    project
        .recipients
        .as_ref()
        .map(|recipients| CompiledRecipients {
            organizations: recipients.organizations.clone(),
            groups: recipients.groups.clone(),
        })
        .unwrap_or_default()
}

/// The consent checks of one profile over one entity.
pub(crate) fn requirements<'a>(
    entity: &'a CompiledEntity,
    profile: &str,
) -> &'a [CompiledConsentRequirement] {
    entity
        .consent_requirements
        .get(profile)
        .map(Vec::as_slice)
        .unwrap_or_default()
}

/// Action-phase rules for one action: every action creating consent rows
/// declares its issuer, and a self issuer binds the subject through the
/// caller's own principal link.
pub(crate) fn validate_action(
    action: &ActionSource,
    entities: &BTreeMap<String, CompiledEntity>,
    profiles: &[ProjectAccessProfileSource],
    errors: &mut Vec<Diagnostic>,
) {
    let is_record = |entity: Option<&String>| {
        entity
            .and_then(|id| entities.get(id))
            .is_some_and(|entity| entity.consent_record.is_some())
    };
    let creates = action
        .effects()
        .iter()
        .filter(|effect| effect.operation == Operation::Create)
        .filter(|effect| is_record(effect.target.entity.as_ref()))
        .collect::<Vec<_>>();
    let handler_creates = match &action.plan {
        crate::contract::ActionPlanSource::Function { writes, .. } => writes.iter().any(|write| {
            write.operation == Operation::Create && is_record(write.target.entity.as_ref())
        }),
        crate::contract::ActionPlanSource::Fixed { .. } => false,
    };
    let Some(issuer) = action.consent_issuer else {
        if !creates.is_empty() || handler_creates {
            errors.push(Diagnostic::error(
                "breg.consent.issuer-declared",
                "actions[].consentIssuer",
                "an action creating consent rows declares consentIssuer: self or steward",
            ));
        }
        return;
    };
    if creates.is_empty() && !handler_creates {
        errors.push(Diagnostic::error(
            "breg.consent.issuer-declared",
            "actions[].consentIssuer",
            "consentIssuer is declared only on actions that create consent rows",
        ));
        return;
    }
    if issuer == ConsentIssuerSource::Steward {
        return;
    }
    let bound = matches!(action.plan, crate::contract::ActionPlanSource::Fixed { .. })
        && creates.iter().all(|effect| {
            let record = entities[effect.target.entity.as_ref().expect("record target")]
                .consent_record
                .as_ref()
                .expect("consent record");
            let subject_field = entities[effect.target.entity.as_ref().expect("record target")]
                .fields
                .iter()
                .find(|(_, field)| field.physical_name == record.subject_column)
                .map(|(id, _)| id.clone());
            let Some(subject_input) = subject_field
                .and_then(|field| effect.set.get(&field))
                .filter(|value| value.from_effect.is_none())
                .and_then(|value| value.from_field.as_deref())
            else {
                return false;
            };
            subject_bound_through_link(action, subject_input, entities, profiles)
        });
    if !bound {
        errors.push(Diagnostic::error(
            "breg.consent.issuer-self-binding",
            "actions[].consentIssuer",
            "a self issuer uses fixed effects, sets the subject from an input S, requires target guards on link L with {field: <link subject>, equals: {input: S}} and {field: <link active>, equals: true}, and every permission bounds L's target to the caller's principal",
        ));
    }
}

/// The target entities a compiled `self` issuer reaches only through the
/// caller's principal link: each consent record it creates, and the entity of
/// each subject input unless another reference input can name a row of that
/// entity. The compiler refuses a `self` issuer whose subject is not bound
/// through the link, so these targets never reach every row.
pub(crate) fn self_bound_targets(
    action: &CompiledAction,
    entities: &BTreeMap<String, CompiledEntity>,
) -> BTreeSet<String> {
    let mut bound = BTreeSet::new();
    if action.consent_issuer != Some(ConsentIssuerSource::Subject) {
        return bound;
    }
    let mut subject_inputs = BTreeSet::new();
    for effect in &action.effects {
        let Some(entity) = entities.get(&effect.target.entity_id) else {
            continue;
        };
        let Some(record) = entity.consent_record.as_ref() else {
            continue;
        };
        if effect.operation != Operation::Create {
            continue;
        }
        bound.insert(entity.id.clone());
        let subject_field = entity
            .fields
            .iter()
            .find(|(_, field)| field.physical_name == record.subject_column)
            .map(|(id, _)| id.as_str());
        for mutation in &effect.mutations {
            if let CompiledPlanMutation::Set {
                field,
                value: CompiledPlanValue::FromInput { input },
            } = mutation
            {
                if Some(field.as_str()) == subject_field {
                    subject_inputs.insert(input.as_str());
                }
            }
        }
    }
    fn reference_target(input: &CompiledActionInput) -> Option<&str> {
        match &input.field_type {
            FieldTypeSource::Reference { target, .. } => Some(target.as_str()),
            _ => None,
        }
    }
    for input in &action.inputs {
        let Some(target) =
            reference_target(input).filter(|_| subject_inputs.contains(input.id.as_str()))
        else {
            continue;
        };
        if action.inputs.iter().all(|other| {
            reference_target(other) != Some(target) || subject_inputs.contains(other.id.as_str())
        }) {
            bound.insert(target.to_owned());
        }
    }
    bound
}

/// Collect top-level conjunct leaf tests (flattening `AllOf`, ignoring `AnyOf`/`Not`)
/// so only conditions that hold unconditionally can establish self-issued binding.
fn collect_guard_conjuncts<'a>(
    expr: &'a registry_platform_predicate::PredicateExpr,
    out: &mut Vec<&'a registry_platform_predicate::FieldTest>,
) {
    match expr {
        registry_platform_predicate::PredicateExpr::AllOf(items) => {
            for item in items {
                collect_guard_conjuncts(item, out);
            }
        }
        registry_platform_predicate::PredicateExpr::Test(test) => out.push(test),
        registry_platform_predicate::PredicateExpr::AnyOf(_)
        | registry_platform_predicate::PredicateExpr::Not(_) => {}
    }
}

/// Whether `subject_input` is tied by `commitGuards.targets` to a link input
/// whose target every permission of the action binds to the verified principal.
fn subject_bound_through_link(
    action: &ActionSource,
    subject_input: &str,
    entities: &BTreeMap<String, CompiledEntity>,
    profiles: &[ProjectAccessProfileSource],
) -> bool {
    use registry_platform_predicate::{FieldOperator, Operand, ScalarValue, SubjectKind};

    let link_inputs = action
        .commit_guards
        .targets
        .iter()
        .map(|requirement| requirement.input.as_str())
        .collect::<BTreeSet<_>>();
    link_inputs.into_iter().any(|link_input| {
        let Some(link) = action
            .inputs
            .iter()
            .find(|input| input.id == link_input)
            .and_then(|input| match &input.field_type {
                FieldTypeSource::Reference { target, .. } => entities.get(target),
                _ => None,
            })
        else {
            return false;
        };
        let mut conjuncts = Vec::new();
        for requirement in action
            .commit_guards
            .targets
            .iter()
            .filter(|requirement| requirement.input == link_input)
        {
            if let Some(when) = &requirement.when {
                collect_guard_conjuncts(when, &mut conjuncts);
            }
        }
        let reference_field = conjuncts.iter().any(|test| {
            test.subject_kind == SubjectKind::Field
                && matches!(&test.operator, FieldOperator::Equals(Operand::Input(input)) if input == subject_input)
                && link.fields.get(&test.subject).is_some_and(|field| {
                    matches!(field.field_type, FieldTypeSource::Reference { .. })
                        && field.encryption.is_none()
                })
        });
        let active = conjuncts.iter().any(|test| {
            test.subject_kind == SubjectKind::Field
                && matches!(
                    &test.operator,
                    FieldOperator::Equals(Operand::Literal(ScalarValue::Boolean(true)))
                )
                && link
                    .fields
                    .get(&test.subject)
                    .is_some_and(|field| matches!(field.field_type, FieldTypeSource::Boolean))
        });
        let permissions = profiles
            .iter()
            .flat_map(|profile| {
                profile
                    .permissions
                    .actions
                    .iter()
                    .filter(|grant| grant.action == action.id)
                    .map(move |grant| (profile, grant))
            })
            .collect::<Vec<_>>();
        let principal_bound = !permissions.is_empty()
            && permissions.iter().all(|(profile, grant)| {
                let claim = profile.principal_claim.as_str();
                grant
                    .targets
                    .iter()
                    .filter(|target| target.entity == link.id)
                    .any(|target| {
                        target.row_boundaries.iter().any(|boundary| {
                            boundary.claim() == Some(claim)
                                && boundary.operator == BoundaryOperator::Equals
                                && link.fields.get(&boundary.field).is_some_and(|field| {
                                    principal_field(field.field_type.clone())
                                        && field.encryption.is_none()
                                })
                        })
                    })
            });
        reference_field && active && principal_bound
    })
}

fn principal_field(field_type: FieldTypeSource) -> bool {
    matches!(
        field_type,
        FieldTypeSource::String { .. } | FieldTypeSource::Text { .. }
    )
}

/// Action-permission rules: a gated profile is read-only, so it holds no
/// action reaching a gated entity.
pub(crate) fn validate_action_permission(
    profile: &ProjectAccessProfileSource,
    grant: &crate::contract::ActionPermissionSource,
    entities: &BTreeMap<String, CompiledEntity>,
    errors: &mut Vec<Diagnostic>,
) {
    if grant.targets.iter().any(|target| {
        entities
            .get(&target.entity)
            .is_some_and(|entity| !requirements(entity, &profile.id).is_empty())
    }) {
        errors.push(Diagnostic::error(
            "breg.consent.require-read-only",
            "project.accessProfiles[].permissions.actions[].action",
            "a consent-checked profile is read-only: it cannot invoke an action targeting its gated entity",
        ));
    }
    if grant.targets.iter().any(|target| {
        target
            .row_boundaries
            .iter()
            .filter_map(RowBoundarySource::claim)
            .any(is_reserved_claim)
    }) {
        refuse_claim(
            "project.accessProfiles[].permissions.actions[].targets[].rowBoundaries",
            errors,
        );
    }
}

pub(crate) fn validate_proposal_permission(
    profile: &ProjectAccessProfileSource,
    grant: &crate::contract::ProposalPermissionSource,
    entities: &BTreeMap<String, CompiledEntity>,
    errors: &mut Vec<Diagnostic>,
) {
    // Review display grants explicitly select context fields. Record/Changes
    // projections use current ordinary disclosure and consent for each snapshot;
    // Input projections expose only the separately selected frozen input. Other
    // Proposal operations can expose broader input or mutate lifecycle state,
    // so they still need separate authority.
    let display_only = grant.operations.iter().all(|operation| {
        matches!(
            operation,
            crate::contract::ProposalOperation::GetReviewContext
                | crate::contract::ProposalOperation::GetTaskGrantContext
        )
    });
    if !display_only
        && grant.targets.iter().any(|target| {
            entities
                .get(&target.record_type)
                .is_some_and(|entity| !requirements(entity, &profile.id).is_empty())
        })
    {
        errors.push(Diagnostic::error(
            "breg.consent.require-read-only",
            "accessProfiles[].permissions.proposals",
            "a consent-checked Record profile permits only get-review-context; use separate authority for other Proposal operations",
        ));
    }
    if grant.targets.iter().any(|target| {
        target
            .row_boundaries
            .iter()
            .filter_map(RowBoundarySource::claim)
            .any(is_reserved_claim)
    }) {
        refuse_claim(
            "accessProfiles[].permissions.proposals[].targets[].rowBoundaries",
            errors,
        );
    }
}

/// The interval a give lasts from its ordering time: the whole days the
/// consent record states.
fn duration_interval(record: &CompiledConsentRecord) -> String {
    format!(
        "make_interval(0, 0, 0, {}, 0, 0, 0)",
        record.maximum_duration_days
    )
}

fn valid_identifier(value: &str) -> bool {
    value.len() <= 64
        && value
            .bytes()
            .next()
            .is_some_and(|byte| byte.is_ascii_lowercase())
        && value.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'-' | b'_')
        })
}

/// The `registry_context` probe answering one `requireConsent` entry of one
/// profile. Its hash domain is its own, so it never collides with a
/// membership probe of the same entity, profile and index.
pub(crate) fn function_name(entity: &str, profile: &str, index: usize) -> String {
    let mut hash = Sha256::new();
    hash.update(b"breg/consent-probe/v1");
    for part in [entity, profile, &index.to_string()] {
        hash.update((part.len() as u64).to_be_bytes());
        hash.update(part.as_bytes());
    }
    format!("consent_{}", hex_prefix(&hash.finalize(), 12))
}

/// Every consent probe of one profile over one entity, keyed by the
/// requirement's `on` field.
pub(crate) fn row_probes(entity: &CompiledEntity, profile: &str) -> Vec<RowProbe> {
    requirements(entity, profile)
        .iter()
        .enumerate()
        .map(|(index, requirement)| RowProbe {
            kind: crate::membership::RowProbeKind::Consent,
            function: function_name(&entity.id, profile, index),
            fields: vec![requirement.on.clone()],
            source: Some(requirement.record.clone()),
            form: RowProbeForm::KeySet,
        })
        .collect()
}

/// The consent table's policy guard for one probe: only that probe, running
/// under the gated profile, sees the decision rows.
pub(crate) fn source_guard(entity: &str, profile: &str, index: usize) -> String {
    format!(
        "NULLIF(current_setting('registry.consent_probe', true), '') = {} AND NULLIF(current_setting('registry.access_profile', true), '') = {}",
        quote_literal(&function_name(entity, profile, index)),
        quote_literal(profile)
    )
}

/// The consent table's rows under a probe guard: every active decision. The
/// probe's own query restricts to the request's recipients, purpose and
/// scope; a narrower policy would hide revokes and resurrect withdrawn
/// consent.
pub(crate) fn source_predicate(alias: &str) -> String {
    format!("{alias}.record_lifecycle = 'active'")
}

/// The plpgsql body of one consent probe: every subject for which the
/// caller's recipient set holds a current, unsuperseded give under the
/// request purpose and the active profile. The probe takes no key, so a read
/// path tests its rows against the one set the query computes once, rather
/// than scanning the consent table per row. `registry.recipients` must be a
/// JSON array of strings; a missing or empty value matches nothing and
/// anything else raises, so both fail closed. The marker is set only while
/// `RETURN QUERY` runs the scan; the rows it returns are already collected
/// when the marker is restored.
pub(crate) fn probe_body(name: &str, table: &str, record: &CompiledConsentRecord) -> String {
    let column = |alias: &str, column: &str| format!("{alias}.{}", quote_identifier(column));
    let order = |alias: &str| {
        format!(
            "LEAST({}, {alias}.created_at)",
            column(alias, &record.from_column)
        )
    };
    let key_matches = [
        &record.subject_column,
        &record.recipient_column,
        &record.purpose_column,
        &record.scope_column,
    ]
    .into_iter()
    .map(|key| format!("revoked.{0} = given.{0}", quote_identifier(key)))
    .collect::<Vec<_>>()
    .join(" AND ");
    let cap = format!("{} + {}", order("given"), duration_interval(record));
    let expiry = match &record.until_column {
        Some(until) => format!("LEAST({}, {cap})", column("given", until)),
        None => cap,
    };
    let given = format!(
        "{scope} = NULLIF(current_setting('registry.access_profile', true), '') AND {purpose} = NULLIF(current_setting('registry.purpose', true), '') AND {recipient} = ANY(recipients) AND {decision} IN ({gives}) AND given.record_lifecycle = 'active' AND {from} <= now() AND now() < {expiry}",
        recipient = column("given", &record.recipient_column),
        purpose = column("given", &record.purpose_column),
        scope = column("given", &record.scope_column),
        decision = column("given", &record.decision_column),
        gives = literal_list(&record.gives),
        from = column("given", &record.from_column),
    );
    let superseded = format!(
        "SELECT 1 FROM registry_data.{table} AS revoked WHERE {key_matches} AND {decision} IN ({revokes}) AND revoked.record_lifecycle = 'active' AND {revoked_order} >= {given_order}",
        table = quote_identifier(table),
        decision = column("revoked", &record.decision_column),
        revokes = literal_list(&record.revokes),
        revoked_order = order("revoked"),
        given_order = order("given"),
    );
    format!(
        "DECLARE prior_marker text := current_setting('registry.consent_probe', true); recipients_text text := NULLIF(current_setting('registry.recipients', true), ''); recipients_json jsonb; recipients text[] := ARRAY[]::text[]; BEGIN PERFORM set_config('registry.consent_probe', {marker}, true); IF recipients_text IS NOT NULL THEN recipients_json := recipients_text::jsonb; IF jsonb_typeof(recipients_json) <> 'array' OR EXISTS (SELECT 1 FROM jsonb_array_elements(recipients_json) AS element(value) WHERE jsonb_typeof(element.value) <> 'string') THEN RAISE EXCEPTION 'registry.recipients must be a JSON array of strings' USING ERRCODE = '22023'; END IF; recipients := ARRAY(SELECT jsonb_array_elements_text(recipients_json)); END IF; RETURN QUERY SELECT {subject} FROM registry_data.{table} AS given WHERE {given} AND NOT EXISTS ({superseded}); PERFORM set_config('registry.consent_probe', COALESCE(prior_marker, ''), true); RETURN; EXCEPTION WHEN OTHERS THEN RAISE; END",
        marker = quote_literal(name),
        subject = column("given", &record.subject_column),
        table = quote_identifier(table),
    )
}

fn literal_list(values: &BTreeSet<String>) -> String {
    values
        .iter()
        .map(|value| quote_literal(value))
        .collect::<Vec<_>>()
        .join(", ")
}

/// The two indexes behind a consent record's probe: the decision key, and a
/// partial index over active revokes ordered by `LEAST(from, created_at)` for
/// the supersession check. Each is `(statement id, index name, SQL)`.
pub(crate) fn index_statements(entity: &CompiledEntity) -> Vec<(String, String, String)> {
    let Some(record) = &entity.consent_record else {
        return Vec::new();
    };
    let table = quote_identifier(&entity.physical_table);
    // The probe's scan fixes scope and purpose, matches a few recipients and
    // reads subjects, so the key leads with the columns it fixes.
    let key = [
        &record.scope_column,
        &record.purpose_column,
        &record.recipient_column,
        &record.subject_column,
    ]
    .into_iter()
    .map(|column| quote_identifier(column))
    .collect::<Vec<_>>()
    .join(", ");
    let name = |kind: &str| {
        let digest =
            Sha256::digest(format!("breg/consent-index/v1/{}/{kind}", entity.id).as_bytes());
        format!("breg_consent_{kind}_{}", hex_prefix(&digest, 10))
    };
    let key_name = name("key");
    let revoke_name = name("revoke");
    vec![
        (
            format!("entity.{}.consent.key-index", entity.id),
            key_name.clone(),
            format!(
                "CREATE INDEX {} ON registry_data.{table} ({key})",
                quote_identifier(&key_name)
            ),
        ),
        (
            format!("entity.{}.consent.revoke-index", entity.id),
            revoke_name.clone(),
            format!(
                "CREATE INDEX {} ON registry_data.{table} ({key}, (LEAST({}, created_at))) WHERE {} IN ({}) AND record_lifecycle = 'active'",
                quote_identifier(&revoke_name),
                quote_identifier(&record.from_column),
                quote_identifier(&record.decision_column),
                literal_list(&record.revokes),
            ),
        ),
    ]
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::{probe_body, validate, RowProbeForm};
    use crate::contract::{parse_project_yaml, EntitySource};

    /// The grammar refuses `encrypted` on reference, vocabulary-code and
    /// timestamp fields, so these rules are reached only by a source that
    /// bypassed it. They must still refuse.
    fn codes_with_encrypted(entity: &str, field: &str) -> Vec<String> {
        let project = parse_project_yaml(include_bytes!("../tests/fixtures/consent-access.yaml"))
            .expect("consent fixture parses");
        let mut entities = project
            .entities
            .iter()
            .cloned()
            .map(|entity| (entity.id.clone(), entity))
            .collect::<BTreeMap<String, EntitySource>>();
        entities
            .get_mut(entity)
            .expect("entity")
            .fields
            .iter_mut()
            .find(|candidate| candidate.id == field)
            .expect("field")
            .encrypted = true;
        let mut errors = Vec::new();
        crate::compiler::expand_project_access(&project, &mut entities, &mut errors);
        assert!(errors.is_empty(), "{errors:?}");
        validate(&project, &entities, &mut errors);
        errors.into_iter().map(|error| error.code).collect()
    }

    #[test]
    fn encrypted_consent_fields_are_refused_even_past_the_grammar() {
        for field in [
            "subject",
            "recipient",
            "purpose",
            "scope",
            "decision",
            "effective-at",
            "expires-at",
        ] {
            assert!(
                codes_with_encrypted("consent-decision", field)
                    .contains(&"breg.consent.record-plaintext".to_owned()),
                "{field}"
            );
        }
        assert!(codes_with_encrypted("enrolment", "person")
            .contains(&"breg.consent.require-key".to_owned()));
        let unrelated = codes_with_encrypted("enrolment", "programme");
        assert!(!unrelated.contains(&"breg.consent.require-key".to_owned()));
        assert!(!unrelated.contains(&"breg.consent.record-plaintext".to_owned()));
    }

    #[test]
    fn probe_names_have_their_own_hash_domain() {
        let name = super::function_name("person", "food-targeting", 0);
        assert!(name.starts_with("consent_"), "{name}");
        assert_eq!(name.len(), "consent_".len() + 24, "{name}");
        assert_eq!(name, super::function_name("person", "food-targeting", 0));
        assert_ne!(name, super::function_name("person", "food-targeting", 1));
        assert_ne!(name, super::function_name("person", "food-targeting-2", 0));
        let membership = crate::membership::function_name("person", "food-targeting", 0);
        assert_ne!(
            name.trim_start_matches("consent_"),
            membership.trim_start_matches("membership_")
        );
    }

    #[test]
    fn consent_probes_return_the_consented_set_for_one_uncorrelated_scan() {
        let project =
            crate::parse_project_yaml(include_bytes!("../tests/fixtures/consent-access.yaml"))
                .expect("consent fixture parses");
        let registry = crate::compile_project(&project, &[], crate::CompileProfile::Authoring)
            .expect("consent fixture compiles");
        let name = super::function_name("person", "food-targeting", 0);
        let function = registry
            .ddl()
            .functions
            .iter()
            .find(|function| function.name == name)
            .expect("the gated profile compiles a consent probe");
        assert_eq!(function.arguments, "");
        let statement = registry
            .ddl()
            .statements
            .iter()
            .find(|statement| statement.id == format!("registry_context.{name}"))
            .expect("probe statement");
        assert!(
            statement.sql.starts_with(&format!(
                "CREATE FUNCTION registry_context.\"{name}\"() RETURNS SETOF uuid LANGUAGE plpgsql STABLE SECURITY INVOKER SET search_path = pg_catalog AS "
            )),
            "{}",
            statement.sql
        );
        assert!(!statement.sql.contains("$1"), "{}", statement.sql);
        let predicate = crate::membership::predicate(
            &registry.entities()["person"],
            "food-targeting",
            RowProbeForm::KeySet,
            |_| "record_id".to_owned(),
        );
        let probe = format!(
            "record_id IN (SELECT consented.subject FROM registry_context.\"{name}\"() AS consented(subject))"
        );
        assert_eq!(predicate, probe);
        assert!(crate::membership::predicate(
            &registry.entities()["person"],
            "food-targeting",
            RowProbeForm::PerKey,
            |_| "record_id".to_owned(),
        )
        .is_empty());
        // With role-scoped policies, the row-boundary context check runs once
        // as an InitPlan subquery before the consent probe scan.
        let policy = registry
            .ddl()
            .tables
            .iter()
            .find(|table| table.entity_id == "person")
            .expect("person table")
            .policies
            .iter()
            .find(|policy| {
                policy.name.starts_with("registry_rls_select_")
                    && policy.access_profile == "food-targeting"
            })
            .expect("gated select policy");
        let using = policy.using_expression.as_deref().expect("using");
        let probe_at = using
            .find(&format!("registry_context.\"{name}\"()"))
            .expect("probe in policy");
        let boundaries_at = using.find("jsonb_typeof(").expect("row boundaries");
        assert!(boundaries_at < probe_at, "{using}");
        assert!(using.contains("FROM (SELECT NULLIF(current_setting('registry.row_boundaries', true), '')::jsonb AS rb) AS _ctx"), "{using}");
    }

    #[test]
    fn consent_indexes_cover_the_key_and_the_active_revokes() {
        let project =
            crate::parse_project_yaml(include_bytes!("../tests/fixtures/consent-access.yaml"))
                .expect("consent fixture parses");
        let registry = crate::compile_project(&project, &[], crate::CompileProfile::Authoring)
            .expect("consent fixture compiles");
        let entities = registry.entities();
        assert!(super::index_statements(&entities["person"]).is_empty());
        let indexes = super::index_statements(&entities["consent-decision"]);
        let ids = indexes
            .iter()
            .map(|(id, _, _)| id.as_str())
            .collect::<Vec<_>>();
        assert_eq!(
            ids,
            [
                "entity.consent-decision.consent.key-index",
                "entity.consent-decision.consent.revoke-index"
            ]
        );
        let (_, key_name, key_sql) = &indexes[0];
        assert!(key_name.starts_with("breg_consent_key_"), "{key_name}");
        assert!(!key_sql.contains("WHERE"), "{key_sql}");
        // The consented-set scan fixes scope, purpose and recipients and
        // reads subjects, so the key index leads with the fixed columns.
        let record = entities["consent-decision"]
            .consent_record
            .as_ref()
            .expect("consent record");
        assert!(
            key_sql.ends_with(&format!(
                "(\"{}\", \"{}\", \"{}\", \"{}\")",
                record.scope_column,
                record.purpose_column,
                record.recipient_column,
                record.subject_column
            )),
            "{key_sql}"
        );
        let (_, revoke_name, revoke_sql) = &indexes[1];
        assert!(
            revoke_name.starts_with("breg_consent_revoke_"),
            "{revoke_name}"
        );
        assert!(
            revoke_sql.contains("IN ('invalidated', 'refused', 'withdrawn')")
                && revoke_sql.ends_with("AND record_lifecycle = 'active'")
                && revoke_sql.contains("created_at)))"),
            "{revoke_sql}"
        );
    }

    fn consent_record(maximum_duration_days: u32) -> crate::model::CompiledConsentRecord {
        crate::model::CompiledConsentRecord {
            subject_column: "subject".to_owned(),
            recipient_column: "recipient".to_owned(),
            purpose_column: "purpose".to_owned(),
            scope_column: "scope".to_owned(),
            decision_field: "decision".to_owned(),
            decision_column: "decision".to_owned(),
            from_column: "effective_at".to_owned(),
            until_column: None,
            gives: ["given".to_owned()].into(),
            revokes: ["withdrawn".to_owned()].into(),
            refusals: Default::default(),
            maximum_duration_days,
        }
    }

    #[test]
    fn the_probe_caps_a_give_at_its_whole_days() {
        let body = probe_body("consent_probe", "consent_decision", &consent_record(365));
        assert!(
            body.contains(
                "now() < LEAST(given.\"effective_at\", given.created_at) + make_interval(0, 0, 0, 365, 0, 0, 0)"
            ),
            "{body}"
        );
    }
}
