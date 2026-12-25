// SPDX-License-Identifier: Apache-2.0

//! Compile-time rules for disclosure conditions and the read-trigger hook.

use std::collections::{BTreeMap, BTreeSet};

use crate::contract::{
    ConstraintSource, DisclosureConditionSource, DisclosureWithholdSource, EntitySource,
    EventTrigger, FieldTypeSource, HookHandlerSource, Operation, ProjectAccessProfileSource,
    UniqueSet,
};
use crate::diagnostics::Diagnostic;
use crate::model::{CompiledDisclosureCondition, CompiledEntity, DisclosureWithhold};

mod reach;

pub(super) use reach::{
    refresh_withheld_root_findings, validate_derived_reads, validate_external_views,
    validate_timer_creates,
};

/// The most conditions one record type declares.
const MAX_CONDITIONS: usize = 8;

/// The compiled form of an entity's conditions, by id. A condition
/// that fails validation is still compiled, because the compile result is
/// discarded whenever a diagnostic is raised.
pub(super) fn compile_conditions(source: &EntitySource) -> Vec<CompiledDisclosureCondition> {
    source
        .disclosure_conditions
        .iter()
        .map(|condition| CompiledDisclosureCondition {
            id: condition.id.clone(),
            when: condition.when.clone(),
            withhold: match condition.withhold {
                DisclosureWithholdSource::Record => DisclosureWithhold::Record,
                DisclosureWithholdSource::History => DisclosureWithhold::History,
                DisclosureWithholdSource::Fields => {
                    DisclosureWithhold::Fields(condition.fields.iter().cloned().collect())
                }
            },
            exempt_profiles: condition.exempt_profiles.iter().cloned().collect(),
        })
        .collect()
}

/// Why a profile that requires an access reason cannot hold a grant.
const ACCESS_REASON_UNSUPPORTED: &str = "a profile that requires an access reason cannot hold this permission, because its route does not check the Registry-Access-Reason header";
const ACCESS_REASON_CODE: &str = "breg.access-profile.access-reason-operation-unsupported";

/// Whether any operation is one whose route does not check the header.
fn holds_unchecked_operation(operations: &UniqueSet<Operation>) -> bool {
    operations
        .iter()
        .any(|operation| matches!(operation, Operation::Import))
}

/// The same refusal for profiles a module contributes to a record type, which
/// carry their grant directly. Runs before project profiles expand onto the
/// entities, so every profile it sees is a module's. Bulk export is refused
/// too: its client sends no reason, so the list route would refuse every page.
pub(super) fn validate_module_access_reason_operations(
    entities: &BTreeMap<String, EntitySource>,
    errors: &mut Vec<Diagnostic>,
) {
    for entity in entities.values() {
        for profile in entity
            .access_profiles
            .iter()
            .filter(|profile| profile.require_access_reason)
        {
            let root = format!(
                "recordTypes[id={}].accessProfiles[id={}]",
                entity.id, profile.id
            );
            if holds_unchecked_operation(&profile.operations) {
                errors.push(Diagnostic::error(
                    ACCESS_REASON_CODE,
                    format!("{root}.operations"),
                    ACCESS_REASON_UNSUPPORTED,
                ));
            }
            if profile.allow_data_export {
                errors.push(Diagnostic::error(
                    ACCESS_REASON_CODE,
                    format!("{root}.allowDataExport"),
                    ACCESS_REASON_UNSUPPORTED,
                ));
            }
        }
    }
}

/// Refuse a profile that requires an access reason yet holds a permission whose
/// route does not check the header. The reason is enforced on record reads and
/// direct writes only, so every other grant would admit a request with no reason
/// on record.
pub(super) fn validate_access_reason_operations(
    profile: &ProjectAccessProfileSource,
    errors: &mut Vec<Diagnostic>,
) {
    if !profile.require_access_reason {
        return;
    }
    let root = format!("project.accessProfiles[id={}].permissions", profile.id);
    let mut refuse = |path: String| {
        errors.push(Diagnostic::error(
            ACCESS_REASON_CODE,
            path,
            ACCESS_REASON_UNSUPPORTED,
        ));
    };
    let permissions = &profile.permissions;
    for grant in &permissions.entities {
        if holds_unchecked_operation(&grant.operations) {
            refuse(format!(
                "{root}.records[recordType={}].operations",
                grant.entity
            ));
        }
        if grant.allow_data_export {
            refuse(format!(
                "{root}.records[recordType={}].allowDataExport",
                grant.entity
            ));
        }
    }
    for (name, present) in [
        ("datasets", !permissions.datasets.is_empty()),
        ("externalViews", !permissions.external_views.is_empty()),
        ("mandateChecks", !permissions.mandate_checks.is_empty()),
        (
            "refreshExternalProjections",
            !permissions.refresh_external_projections.is_empty(),
        ),
    ] {
        if present {
            refuse(format!("{root}.{name}"));
        }
    }
}

/// Validate one entity's disclosure conditions and read hooks against the
/// access profiles every entity declares. A condition may also exempt a
/// profile that writes this entity only through an Action or a Proposal.
pub(super) fn validate(
    entity: &EntitySource,
    entities: &BTreeMap<String, EntitySource>,
    project_profiles: &[ProjectAccessProfileSource],
    errors: &mut Vec<Diagnostic>,
) {
    let known_profiles: BTreeSet<&str> = entities
        .values()
        .flat_map(|entity| entity.access_profiles.iter())
        .map(|profile| profile.id.as_str())
        .collect();
    validate_read_hooks(entity, &known_profiles, errors);
    validate_direct_profile_field_rules(entity, errors);
    let mut exemptable = known_profiles;
    exemptable.extend(workflow_writers(entity, project_profiles));
    if entity.disclosure_conditions.len() > MAX_CONDITIONS {
        errors.push(Diagnostic::error(
            "breg.disclosure.too-many",
            "recordTypes[].disclosureConditions",
            &format!("a record type declares at most {MAX_CONDITIONS} disclosure conditions"),
        ));
    }
    for condition in &entity.disclosure_conditions {
        let root = format!("recordTypes[].disclosureConditions[id={}]", condition.id);
        validate_when(entity, condition, &root, errors);
        validate_fields(entity, condition, &root, errors);
        validate_exempt_profiles(condition, &exemptable, &root, errors);
        validate_exposure(entity, condition, &root, errors);
        reach::validate_withholdable(entity, condition, &root, errors);
        reach::validate_spatial_queries(entity, condition, &root, errors);
        reach::validate_boundaries(entity, condition, &root, errors);
        reach::validate_read_paths(entity, condition, entities, &root, errors);
        reach::validate_timers(entity, condition, &root, errors);
        validate_consent_record(entity, condition, entities, &root, errors);
    }
}

fn field_rule_entries(
    entity: &EntitySource,
) -> Vec<(
    &str,
    &'static str,
    &registry_platform_predicate::PredicateExpr,
)> {
    let mut entries = Vec::new();
    for field in &entity.fields {
        if let Some(expr) = &field.required_when {
            entries.push((field.id.as_str(), "required-when", expr));
        }
        if let Some(expr) = &field.allowed_when {
            entries.push((field.id.as_str(), "allowed-when", expr));
        }
    }
    entries
}

/// Direct Record profiles that touch a conditional field rule must be able to
/// write the governed field whenever they write any controlling field (D4),
/// and must be able to read the governed field and every controlling field
/// whenever they write any of them (D6).
fn validate_direct_profile_field_rules(entity: &EntitySource, errors: &mut Vec<Diagnostic>) {
    let rules = field_rule_entries(entity);
    if rules.is_empty() {
        return;
    }
    for profile in &entity.access_profiles {
        for (governed, kind, expr) in &rules {
            let controlling = expr.subjects();
            let writes_controlling = controlling
                .iter()
                .any(|field_id| profile.writable_fields.contains(field_id));
            let writes_governed = profile.writable_fields.contains(*governed);
            if writes_controlling && !writes_governed {
                let rule_id = crate::predicate::site::field_rule_id(governed, kind);
                errors.push(Diagnostic::error(
                    "breg.field-rule.governed-field-not-writable",
                    format!(
                        "recordTypes[id={}].accessProfiles[id={}].writableFields",
                        entity.id, profile.id
                    ),
                    &format!(
                        "access profile `{}` writes a controlling field of rule `{rule_id}` on `{}` without governed field `{governed}`: add `{governed}` to `writableFields`",
                        profile.id, entity.id
                    ),
                ));
            }
            if writes_governed || writes_controlling {
                let mut participating = BTreeSet::new();
                participating.insert(*governed);
                participating.extend(controlling.iter().map(String::as_str));
                let missing: Vec<&str> = participating
                    .into_iter()
                    .filter(|field_id| !profile.readable_fields.contains(*field_id))
                    .collect();
                if !missing.is_empty() {
                    let rule_id = crate::predicate::site::field_rule_id(governed, kind);
                    let list = missing.join(", ");
                    errors.push(Diagnostic::error(
                        "breg.field-rule.writer-cannot-read",
                        format!(
                            "recordTypes[id={}].accessProfiles[id={}].readableFields",
                            entity.id, profile.id
                        ),
                        &format!(
                            "access profile `{}` writes a field participating in rule `{rule_id}` on `{}` but cannot read {list}: add {list} to `readableFields`",
                            profile.id, entity.id
                        ),
                    ));
                }
            }
        }
    }
}

/// The consent check of `requireConsent` reads its consent record type under
/// the gated profile, so a `record` condition that profile does not pass would
/// hide a later revocation from the check and let the earlier consent stand.
fn validate_consent_record(
    entity: &EntitySource,
    condition: &DisclosureConditionSource,
    entities: &BTreeMap<String, EntitySource>,
    root: &str,
    errors: &mut Vec<Diagnostic>,
) {
    if condition.withhold != DisclosureWithholdSource::Record {
        return;
    }
    let required = entities
        .values()
        .flat_map(|gated| gated.access_profiles.iter())
        .flat_map(|profile| profile.require_consent.iter())
        .any(|requirement| requirement.record == entity.id);
    if required {
        errors.push(Diagnostic::error(
            "breg.disclosure.consent-record-condition",
            root,
            "requireConsent reads this consent record type under the gated profile, so a record condition could hide a revocation and let an earlier consent stand: withhold fields or history instead",
        ));
    }
}

fn validate_when(
    entity: &EntitySource,
    condition: &DisclosureConditionSource,
    root: &str,
    errors: &mut Vec<Diagnostic>,
) {
    let mut catalog = registry_platform_predicate::SubjectCatalog::default();
    let mut encrypted = BTreeSet::new();
    for field in &entity.fields {
        catalog.fields.insert(
            field.id.clone(),
            crate::predicate::breg_subject_spec(&field.field_type),
        );
        if field.encrypted {
            encrypted.insert(field.id.as_str());
        }
    }
    let checked = match registry_platform_predicate::typecheck(
        &condition.when,
        &catalog,
        &crate::predicate::BregSite::DisclosureWhen.profile(),
        &format!("{root}.when"),
    ) {
        Ok(checked) => checked,
        Err(diags) => {
            for d in diags {
                errors.push(Diagnostic::error(d.code, d.path, &d.message));
            }
            return;
        }
    };
    for field_id in &checked.referenced_subjects {
        let Some(source) = entity.fields.iter().find(|s| s.id == *field_id) else {
            continue;
        };
        if source.encrypted {
            errors.push(Diagnostic::error(
                "breg.predicate.field-encrypted",
                format!("{root}.when"),
                &format!("disclosure predicate cannot read encrypted field `{field_id}`"),
            ));
        } else if !matches!(
            source.field_type,
            FieldTypeSource::Boolean
                | FieldTypeSource::String { .. }
                | FieldTypeSource::Text { .. }
                | FieldTypeSource::VocabularyCode { .. }
                | FieldTypeSource::Int64
                | FieldTypeSource::Date
                | FieldTypeSource::Uuid
        ) {
            errors.push(Diagnostic::error(
                "breg.disclosure.when-field-invalid",
                format!("{root}.when"),
                "a disclosure predicate tests an unencrypted boolean, string, text, vocabulary-code, int64, date or uuid field",
            ));
        }
    }
}

fn validate_fields(
    entity: &EntitySource,
    condition: &DisclosureConditionSource,
    root: &str,
    errors: &mut Vec<Diagnostic>,
) {
    let path = format!("{root}.fields");
    if condition.withhold != DisclosureWithholdSource::Fields {
        if !condition.fields.is_empty() {
            errors.push(Diagnostic::error(
                "breg.disclosure.fields-invalid",
                path,
                "only a condition that withholds fields names fields",
            ));
        }
        return;
    }
    if condition.fields.is_empty() {
        errors.push(Diagnostic::error(
            "breg.disclosure.fields-invalid",
            path,
            "a condition that withholds fields names at least one field",
        ));
        return;
    }
    for field in condition.fields.iter() {
        if !entity.fields.iter().any(|source| source.id == *field) {
            errors.push(Diagnostic::error(
                "breg.disclosure.fields-invalid",
                format!("{path}[field={field}]"),
                "a withheld field is a stored field of its record type",
            ));
        }
    }
}

/// One finding for each field a `fields` condition withholds that a
/// cross-record constraint also covers. A Create that repeats the value of a
/// hidden record answers a conflict and any other value succeeds, so the
/// constraint confirms a guess. A uniqueness constraint member, a field a
/// partial uniqueness constraint's `when` reads, an encrypted field's unique
/// blind index and a temporal non-overlap key field answer this way. The
/// runtime write rule closes the same probe on a Patch of the marked record.
pub(super) fn withheld_field_probe_findings(
    entities: &BTreeMap<String, EntitySource>,
) -> Vec<Diagnostic> {
    let mut findings = Vec::new();
    for entity in entities.values() {
        for condition in entity
            .disclosure_conditions
            .iter()
            .filter(|condition| condition.withhold == DisclosureWithholdSource::Fields)
        {
            for field in condition.fields.iter() {
                if constrained_across_records(entity, field) {
                    findings.push(Diagnostic::finding(
                        "breg.disclosure.withheld-field-probe",
                        format!(
                            "recordTypes[id={}].disclosureConditions[id={}].fields[field={field}]",
                            entity.id, condition.id
                        ),
                        "a Create, or a Patch of another record, that a constraint over this withheld field refuses with 409 confirms its value on a hidden record",
                    ));
                }
            }
        }
    }
    findings
}

fn constrained_across_records(entity: &EntitySource, field: &str) -> bool {
    // A temporal non-overlap compares the valid-time fields whether or not it
    // names them.
    let valid_time = entity
        .fields
        .iter()
        .any(|source| source.id == field && source.valid_time_role.is_some());
    entity
        .constraints
        .iter()
        .any(|constraint| match constraint {
            // A partial constraint holds only for the records its `when`
            // matches, so a repeated value conflicts exactly when the hidden
            // record's `when` field meets the predicate.
            ConstraintSource::Unique { fields, when, .. } => {
                fields.iter().any(|id| id == field)
                    || when
                        .as_ref()
                        .is_some_and(|expr| expr.subjects().contains(field))
            }
            ConstraintSource::TemporalNonOverlap { scope_fields, .. } => {
                valid_time || scope_fields.iter().any(|id| id == field)
            }
            // These check one record's own values against each other or a
            // literal, so another record's value never decides them.
            ConstraintSource::Compare { .. }
            | ConstraintSource::IntRange { .. }
            | ConstraintSource::Vocabulary { .. } => false,
        })
        || entity.fields.iter().any(|source| {
            source.id == field && source.lookup.as_ref().is_some_and(|lookup| lookup.unique)
        })
}

/// The profiles whose Action or Proposal permission targets `entity`. They
/// write it through the Action or the Proposal apply, where the condition binds
/// them unless it exempts them, though they may hold no record grant on it.
fn workflow_writers<'a>(
    entity: &'a EntitySource,
    project_profiles: &'a [ProjectAccessProfileSource],
) -> impl Iterator<Item = &'a str> {
    project_profiles
        .iter()
        .filter(|profile| {
            let permissions = &profile.permissions;
            permissions.actions.iter().any(|permission| {
                permission
                    .targets
                    .iter()
                    .any(|target| target.entity == entity.id)
            }) || permissions.proposals.iter().any(|permission| {
                permission
                    .targets
                    .iter()
                    .any(|target| target.record_type == entity.id)
            })
        })
        .map(|profile| profile.id.as_str())
}

fn validate_exempt_profiles(
    condition: &DisclosureConditionSource,
    known_profiles: &BTreeSet<&str>,
    root: &str,
    errors: &mut Vec<Diagnostic>,
) {
    let path = format!("{root}.exemptProfiles");
    if condition.exempt_profiles.is_empty() {
        errors.push(Diagnostic::error(
            "breg.disclosure.exempt-profiles-invalid",
            path,
            "name at least one exempt access profile, so someone can still reach the record",
        ));
        return;
    }
    for profile in condition.exempt_profiles.iter() {
        if !known_profiles.contains(profile.as_str()) {
            errors.push(Diagnostic::error(
                "breg.disclosure.exempt-profiles-invalid",
                format!("{path}[profile={profile}]"),
                "an exempt profile is an access profile some record type declares, or one whose Action or Proposal permission targets this record type",
            ));
        }
    }
}

/// A condition that withholds fields is bypassed by any surface that lets a
/// profile it does not exempt filter, sort, look up or export the field, so
/// those surfaces are refused for that profile. A hook event leaves the
/// Registry with no profile, so no hook projects a withheld field, and a
/// record type that withholds records projects nothing at all.
fn validate_exposure(
    entity: &EntitySource,
    condition: &DisclosureConditionSource,
    root: &str,
    errors: &mut Vec<Diagnostic>,
) {
    let mut refuse = |surface: &str, profile: &str, field: &str| {
        errors.push(Diagnostic::error(
            "breg.disclosure.withheld-field-exposed",
            format!("{root}.fields[field={field}]"),
            &format!(
                "access profile `{profile}` is not exempt but reaches withheld field `{field}` through {surface}: remove the field from it, or exempt the profile"
            ),
        ));
    };
    if condition.withhold == DisclosureWithholdSource::Fields {
        for profile in entity
            .access_profiles
            .iter()
            .filter(|profile| !condition.exempt_profiles.contains(&profile.id))
        {
            for field in &condition.fields {
                if profile.filterable_fields.contains(field) {
                    refuse("filterableFields", &profile.id, field);
                }
                if profile.sortable_fields.contains(field) {
                    refuse("sortableFields", &profile.id, field);
                }
                if profile.allow_data_export && profile.readable_fields.contains(field) {
                    refuse("allowDataExport", &profile.id, field);
                }
                for lookup in &profile.lookups {
                    let selects = entity.selector_profiles.iter().any(|selector| {
                        selector.id == lookup.selector && selector.fields.contains(field)
                    });
                    if selects {
                        refuse("a lookup selector", &profile.id, field);
                    }
                }
                let rule_exposes = entity.fields.iter().any(|target| {
                    let check = |expr: &registry_platform_predicate::PredicateExpr| {
                        let controlling = expr.subjects();
                        let involves_withheld =
                            target.id == *field || controlling.contains(field.as_str());
                        let profile_writes = profile.writable_fields.contains(&target.id)
                            || controlling
                                .iter()
                                .any(|c| profile.writable_fields.contains(c));
                        involves_withheld && profile_writes
                    };
                    target.required_when.as_ref().is_some_and(check)
                        || target.allowed_when.as_ref().is_some_and(check)
                });
                if rule_exposes {
                    refuse("a field rule", &profile.id, field);
                }
            }
        }
    }
    for hook in entity
        .hooks
        .iter()
        .filter(|hook| hook.trigger != EventTrigger::Read)
    {
        match condition.withhold {
            DisclosureWithholdSource::Fields => {
                for field in condition
                    .fields
                    .iter()
                    .filter(|f| hook.projection.contains(*f))
                {
                    errors.push(Diagnostic::error(
                        "breg.disclosure.withheld-field-exposed",
                        format!("{root}.fields[field={field}]"),
                        &format!(
                            "hook `{}` projects withheld field `{field}` to destinations that hold no access profile: remove it from the projection",
                            hook.id
                        ),
                    ));
                }
            }
            DisclosureWithholdSource::Record | DisclosureWithholdSource::History => {
                if !hook.projection.is_empty() {
                    errors.push(Diagnostic::error(
                        "breg.disclosure.withheld-field-exposed",
                        root.to_owned(),
                        &format!(
                            "hook `{}` projects record values to destinations that hold no access profile, which a withheld record must not reach: remove the hook or its projection",
                            hook.id
                        ),
                    ));
                }
            }
        }
    }
}

fn validate_read_hooks(
    entity: &EntitySource,
    known_profiles: &BTreeSet<&str>,
    errors: &mut Vec<Diagnostic>,
) {
    for hook in &entity.hooks {
        let path = format!("recordTypes[].hooks[id={}]", hook.id);
        if hook.trigger != EventTrigger::Read {
            if !hook.profiles.is_empty() {
                errors.push(Diagnostic::error(
                    "breg.hook.read-trigger-invalid",
                    format!("{path}.profiles"),
                    "profiles belong to the read trigger only",
                ));
            }
            continue;
        }
        if hook.profiles.is_empty() {
            errors.push(Diagnostic::error(
                "breg.hook.read-trigger-invalid",
                format!("{path}.profiles"),
                "a read hook names at least one access profile",
            ));
        }
        for profile in hook.profiles.iter() {
            if !known_profiles.contains(profile.as_str()) {
                errors.push(Diagnostic::error(
                    "breg.hook.read-trigger-invalid",
                    format!("{path}.profiles[profile={profile}]"),
                    "a read hook names an access profile some record type declares",
                ));
            }
        }
        if !hook.projection.is_empty() {
            errors.push(Diagnostic::error(
                "breg.hook.read-trigger-invalid",
                format!("{path}.projection"),
                "a read event carries no record values: declare projection: []",
            ));
        }
        if matches!(hook.handler, Some(HookHandlerSource::Rhai { .. })) {
            errors.push(Diagnostic::error(
                "breg.hook.handler-kind-unsupported",
                format!("{path}.handler.type"),
                "a read hook notifies a receiver and answers nothing: deliver to a destination with handler type url",
            ));
        }
        if hook.principal.is_some() {
            errors.push(Diagnostic::error(
                "breg.hook.read-trigger-invalid",
                format!("{path}.principal"),
                "a read hook notifies a receiver and answers nothing: remove principal",
            ));
        }
        // The read event is written with the subject access log entry, so
        // without accessLog the alert would never fire.
        if entity.access_log.is_none() {
            errors.push(Diagnostic::error(
                "breg.disclosure.read-hook-access-log-required",
                format!("{path}.trigger"),
                "a read hook raises its event with the subject access log entry, so its record type declares accessLog",
            ));
        }
    }
}

/// What one statistical dataset reads and who may read it.
pub(super) struct DatasetReach<'a> {
    pub dataset_id: &'a str,
    pub entities: &'a BTreeMap<String, CompiledEntity>,
    pub dependency_entities: &'a BTreeSet<String>,
    /// The derived relations of the unit the dataset's fields read.
    pub used_relations: &'a BTreeSet<String>,
    pub unit: &'a CompiledEntity,
    pub referenced_fields: &'a BTreeSet<String>,
    pub publisher: Option<&'a str>,
    /// Every profile that reads the dataset live or exactly, from current records.
    pub live_readers: &'a BTreeSet<String>,
    /// Every profile that reads the dataset live, exactly or as releases.
    pub readers: &'a BTreeSet<String>,
    pub root: &'a str,
}

/// A release must include every subject, so the profile that publishes a
/// dataset is never bound by a `record` condition on a dependency type, and
/// no dataset releases a field a condition withholds from a profile that reads
/// the dataset.
pub(super) fn validate_dataset(reach: &DatasetReach<'_>, errors: &mut Vec<Diagnostic>) {
    let DatasetReach {
        dataset_id,
        entities,
        dependency_entities,
        used_relations: _,
        unit,
        referenced_fields,
        publisher,
        live_readers: _,
        readers,
        root,
    } = *reach;
    if let Some(publisher) = publisher {
        for entity_id in dependency_entities {
            let bound = entities[entity_id]
                .disclosure_conditions
                .iter()
                .any(|condition| {
                    condition.withhold == DisclosureWithhold::Record
                        && !condition.exempt_profiles.contains(publisher)
                });
            if bound {
                errors.push(Diagnostic::error(
                    "breg.disclosure.statistics-publisher-bound",
                    format!("{root}.releases"),
                    &format!(
                        "statistical dataset `{dataset_id}` is published by `{publisher}`, which a record condition on `{entity_id}` withholds records from: exempt the publisher, or release from a profile every record reaches"
                    ),
                ));
            }
        }
    }
    for condition in &unit.disclosure_conditions {
        let DisclosureWithhold::Fields(withheld) = &condition.withhold else {
            continue;
        };
        let reached = publisher
            .into_iter()
            .map(str::to_owned)
            .chain(readers.iter().cloned())
            .find(|profile| !condition.exempt_profiles.contains(profile));
        for field in withheld.intersection(referenced_fields) {
            if let Some(profile) = &reached {
                errors.push(Diagnostic::error(
                    "breg.disclosure.withheld-field-exposed",
                    format!("{root}.dimensions"),
                    &format!(
                        "statistical dataset `{dataset_id}` reads withheld field `{field}` of `{}` for access profile `{profile}`, which the condition does not exempt: remove the field from the dataset, or exempt the profile",
                        unit.id
                    ),
                ));
            }
        }
    }
    reach::validate_dataset_reads(reach, errors);
}
