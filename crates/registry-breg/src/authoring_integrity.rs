// SPDX-License-Identifier: Apache-2.0
//! Product-specific authoring integrity checks over positioned BReg documents.

use std::collections::BTreeMap;

use registry_platform_yaml::{
    duplicate_display_text_diagnostics, duplicate_display_text_location_diagnostics,
    local_id_collision_diagnostics, lookalike_local_id_pairs, AuthoredDisplayText,
    AuthoredDisplayTextLocation, AuthoredId, Decoded, Severity,
};

use crate::compiler::derived_constraint_id;
use crate::contract::{
    ActionExecutionSource, ActionPlanSource, ActionSource, ConstraintSource, EntityExtensionSource,
    EntitySource, FieldTypeSource, ManifestProjectionTextSource, RegistryModule, RegistryProject,
};
use crate::immediate_actions::effective_action_effect_id;

type LocatedId = (String, String);
type LocatedDisplayText = (String, String, String);
type LocatedDisplayTextLocation = (String, String);

fn id_entries(values: &[LocatedId]) -> Vec<AuthoredId<'_>> {
    values
        .iter()
        .map(|(id, pointer)| AuthoredId::at_value(id, pointer))
        .collect()
}

fn key_id_entries(values: &[LocatedId]) -> Vec<AuthoredId<'_>> {
    values
        .iter()
        .map(|(id, pointer)| AuthoredId::at_key(id, pointer))
        .collect()
}

fn display_entries(values: &[LocatedDisplayText]) -> Vec<AuthoredDisplayText<'_>> {
    values
        .iter()
        .map(|(id, text, pointer)| AuthoredDisplayText { id, text, pointer })
        .collect()
}

fn display_location_entries(
    values: &[LocatedDisplayTextLocation],
) -> Vec<AuthoredDisplayTextLocation<'_>> {
    values
        .iter()
        .map(|(text, pointer)| AuthoredDisplayTextLocation { text, pointer })
        .collect()
}

fn indexed_ids<T>(base: &str, values: &[T], id: impl Fn(&T) -> &str) -> Vec<LocatedId> {
    values
        .iter()
        .enumerate()
        .map(|(index, value)| (id(value).to_owned(), format!("{base}/{index}/id")))
        .collect()
}

/// The pointer of an item an id-keyed mapping holds under `id`.
fn keyed_pointer(base: &str, id: &str) -> String {
    format!(
        "{base}/{}",
        registry_platform_yaml::escape_pointer_segment(id)
    )
}

fn keyed_ids<T>(base: &str, values: &[T], id: impl Fn(&T) -> &str) -> Vec<LocatedId> {
    values
        .iter()
        .map(|value| (id(value).to_owned(), keyed_pointer(base, id(value))))
        .collect()
}

fn keyed_display_labels<T>(
    base: &str,
    values: &[T],
    id: impl Fn(&T) -> &str,
    label: impl Fn(&T) -> Option<&str>,
) -> Vec<LocatedDisplayText> {
    values
        .iter()
        .filter_map(|value| {
            label(value).map(|label| {
                (
                    id(value).to_owned(),
                    label.to_owned(),
                    format!("{}/label", keyed_pointer(base, id(value))),
                )
            })
        })
        .collect()
}

fn display_labels<T>(
    base: &str,
    values: &[T],
    id: impl Fn(&T) -> &str,
    label: impl Fn(&T) -> Option<&str>,
) -> Vec<LocatedDisplayText> {
    values
        .iter()
        .enumerate()
        .filter_map(|(index, value)| {
            label(value).map(|label| {
                (
                    id(value).to_owned(),
                    label.to_owned(),
                    format!("{base}/{index}/label"),
                )
            })
        })
        .collect()
}

fn localized_display_texts(
    default_language: &str,
    id: Option<&str>,
    pointer: &str,
    text: &ManifestProjectionTextSource,
    identified: &mut BTreeMap<String, Vec<LocatedDisplayText>>,
    anonymous: &mut BTreeMap<String, Vec<LocatedDisplayTextLocation>>,
) {
    let mut add = |language: &str, text: &str, pointer: String| {
        let language = language.to_ascii_lowercase();
        if let Some(id) = id {
            identified
                .entry(language)
                .or_default()
                .push((id.to_owned(), text.to_owned(), pointer));
        } else {
            anonymous
                .entry(language)
                .or_default()
                .push((text.to_owned(), pointer));
        }
    };
    match text {
        ManifestProjectionTextSource::Plain(text) => {
            add(default_language, text.as_str(), pointer.to_owned());
        }
        ManifestProjectionTextSource::Localized(values) => {
            for (language, text) in values {
                add(
                    language.as_str(),
                    text.as_str(),
                    format!(
                        "{pointer}/{}",
                        registry_platform_yaml::escape_pointer_segment(language.as_str())
                    ),
                );
            }
        }
    }
}

fn entity_field_display_labels(base: &str, entity: &EntitySource) -> Vec<LocatedDisplayText> {
    let mut values = display_labels(
        &format!("{base}/fields"),
        &entity.fields,
        |field| &field.id,
        |field| field.label.as_deref(),
    );
    for (derived_index, derived) in entity.derived.iter().enumerate() {
        values.extend(display_labels(
            &format!("{base}/derived/{derived_index}/fields"),
            &derived.fields,
            |field| &field.id,
            |field| field.label.as_deref(),
        ));
    }
    values
}

fn extension_field_display_labels(
    base: &str,
    extension: &EntityExtensionSource,
) -> Vec<LocatedDisplayText> {
    let mut values = display_labels(
        &format!("{base}/fields"),
        &extension.fields,
        |field| &field.id,
        |field| field.label.as_deref(),
    );
    for (derived_index, derived) in extension.derived.iter().enumerate() {
        values.extend(display_labels(
            &format!("{base}/derived/{derived_index}/fields"),
            &derived.fields,
            |field| &field.id,
            |field| field.label.as_deref(),
        ));
    }
    values
}

fn add_collisions(
    document: &registry_platform_yaml::Document,
    errors: &mut Vec<registry_platform_yaml::Diagnostic>,
    code: &str,
    values: &[LocatedId],
) {
    errors.extend(local_id_collision_diagnostics(
        document,
        code,
        &id_entries(values),
    ));
}

fn add_key_collisions(
    document: &registry_platform_yaml::Document,
    errors: &mut Vec<registry_platform_yaml::Diagnostic>,
    code: &str,
    values: &[LocatedId],
) {
    errors.extend(local_id_collision_diagnostics(
        document,
        code,
        &key_id_entries(values),
    ));
}

fn add_value_type_diagnostics(
    document: &registry_platform_yaml::Document,
    errors: &mut Vec<registry_platform_yaml::Diagnostic>,
    value_types: &BTreeMap<String, FieldTypeSource>,
) {
    for (id, field_type) in value_types {
        if !matches!(
            field_type,
            FieldTypeSource::Reference { .. }
                | FieldTypeSource::Crs84Point { .. }
                | FieldTypeSource::Crs84Polygon { .. }
                | FieldTypeSource::Structured { .. }
        ) {
            continue;
        }
        let pointer = format!(
            "/valueTypes/{}",
            registry_platform_yaml::escape_pointer_segment(id)
        );
        errors.push(document.diagnostic_at_value(
            Severity::Error,
            "breg.value-type.scalar-required",
            &pointer,
            "reusable value types must declare scalar constraints",
            "Declare the reference, CRS84 geometry, or structured type directly on each record field or Action input.",
        ));
    }
}

/// Lookalike ids across two groups of mapping keys: `first` holds the
/// project's access profiles, `second` a record type's own.
fn add_cross_group_collisions(
    document: &registry_platform_yaml::Document,
    errors: &mut Vec<registry_platform_yaml::Diagnostic>,
    code: &str,
    first: &[LocatedId],
    second: &[LocatedId],
) {
    let mut values = first.to_vec();
    let boundary = values.len();
    values.extend_from_slice(second);
    for (left, right) in lookalike_local_id_pairs(values.iter().map(|(id, _)| id.as_str())) {
        if (left < boundary) == (right < boundary) {
            continue;
        }
        let site = |index: usize| AuthoredId::at_key(&values[index].0, &values[index].1);
        let pair = [site(left), site(right)];
        errors.extend(local_id_collision_diagnostics(document, code, &pair));
    }
}

fn add_duplicate_labels(
    document: &registry_platform_yaml::Document,
    warnings: &mut Vec<registry_platform_yaml::Diagnostic>,
    code: &str,
    kind: &str,
    values: &[LocatedDisplayText],
) {
    warnings.extend(duplicate_display_text_diagnostics(
        document,
        code,
        kind,
        &display_entries(values),
    ));
}

fn add_duplicate_locations(
    document: &registry_platform_yaml::Document,
    warnings: &mut Vec<registry_platform_yaml::Diagnostic>,
    code: &str,
    kind: &str,
    values: &[LocatedDisplayTextLocation],
) {
    warnings.extend(duplicate_display_text_location_diagnostics(
        document,
        code,
        kind,
        &display_location_entries(values),
    ));
}

fn map_ids(base: &str, values: &BTreeMap<String, FieldTypeSource>) -> Vec<LocatedId> {
    values
        .keys()
        .map(|id| {
            (
                id.clone(),
                format!(
                    "{base}/{}",
                    registry_platform_yaml::escape_pointer_segment(id)
                ),
            )
        })
        .collect()
}

fn constraint_ids(base: &str, values: &[ConstraintSource]) -> Vec<LocatedId> {
    values
        .iter()
        .enumerate()
        .map(|(index, value)| {
            let pointer = if value.explicit_id().is_some() {
                format!("{base}/{index}/id")
            } else {
                format!("{base}/{index}")
            };
            (derived_constraint_id(value), pointer)
        })
        .collect()
}

fn entity_integrity(
    document: &registry_platform_yaml::Document,
    errors: &mut Vec<registry_platform_yaml::Diagnostic>,
    base: &str,
    entity: &EntitySource,
) {
    let mut fields = indexed_ids(&format!("{base}/fields"), &entity.fields, |field| &field.id);
    for (derived_index, derived) in entity.derived.iter().enumerate() {
        fields.extend(indexed_ids(
            &format!("{base}/derived/{derived_index}/fields"),
            &derived.fields,
            |field| &field.id,
        ));
    }
    add_collisions(document, errors, "breg.field.id-collision", &fields);
    for (code, values) in [
        (
            "breg.derived.id-collision",
            indexed_ids(&format!("{base}/derived"), &entity.derived, |item| &item.id),
        ),
        (
            "breg.constraint.id-collision",
            constraint_ids(&format!("{base}/constraints"), &entity.constraints),
        ),
        (
            "breg.index.id-collision",
            indexed_ids(&format!("{base}/indexes"), &entity.indexes, |item| &item.id),
        ),
        (
            "breg.selector-profile.id-collision",
            indexed_ids(
                &format!("{base}/lookups"),
                &entity.selector_profiles,
                |item| &item.id,
            ),
        ),
        (
            "breg.timer.id-collision",
            indexed_ids(&format!("{base}/timers"), &entity.timers, |item| &item.id),
        ),
        (
            "breg.read-path.id-collision",
            indexed_ids(&format!("{base}/readPaths"), &entity.read_paths, |item| {
                &item.id
            }),
        ),
    ] {
        add_collisions(document, errors, code, &values);
    }
    add_key_collisions(
        document,
        errors,
        "breg.access-profile.id-collision",
        &keyed_ids(
            &format!("{base}/accessProfiles"),
            &entity.access_profiles,
            |item| &item.id,
        ),
    );
}

#[allow(clippy::too_many_lines)]
fn extension_integrity(
    document: &registry_platform_yaml::Document,
    errors: &mut Vec<registry_platform_yaml::Diagnostic>,
    entities: &[EntitySource],
    extensions: &[EntityExtensionSource],
) {
    #[derive(Default)]
    struct Namespaces {
        fields: Vec<LocatedId>,
        derived: Vec<LocatedId>,
        constraints: Vec<LocatedId>,
        indexes: Vec<LocatedId>,
        profiles: Vec<LocatedId>,
        selectors: Vec<LocatedId>,
        timers: Vec<LocatedId>,
        read_paths: Vec<LocatedId>,
    }

    let mut targets = BTreeMap::<String, Namespaces>::new();
    for entity in entities {
        let base = keyed_pointer("/recordTypes", &entity.id);
        let target = targets.entry(entity.id.clone()).or_default();
        target.fields.extend(indexed_ids(
            &format!("{base}/fields"),
            &entity.fields,
            |field| &field.id,
        ));
        for (derived_index, derived) in entity.derived.iter().enumerate() {
            target.fields.extend(indexed_ids(
                &format!("{base}/derived/{derived_index}/fields"),
                &derived.fields,
                |field| &field.id,
            ));
        }
        target.derived.extend(indexed_ids(
            &format!("{base}/derived"),
            &entity.derived,
            |item| &item.id,
        ));
        target.constraints.extend(constraint_ids(
            &format!("{base}/constraints"),
            &entity.constraints,
        ));
        target.indexes.extend(indexed_ids(
            &format!("{base}/indexes"),
            &entity.indexes,
            |item| &item.id,
        ));
        target.profiles.extend(keyed_ids(
            &format!("{base}/accessProfiles"),
            &entity.access_profiles,
            |item| &item.id,
        ));
        target.selectors.extend(indexed_ids(
            &format!("{base}/lookups"),
            &entity.selector_profiles,
            |item| &item.id,
        ));
        target.timers.extend(indexed_ids(
            &format!("{base}/timers"),
            &entity.timers,
            |item| &item.id,
        ));
        target.read_paths.extend(indexed_ids(
            &format!("{base}/readPaths"),
            &entity.read_paths,
            |item| &item.id,
        ));
    }
    for extension in extensions {
        let base = keyed_pointer("/extendRecordTypes", &extension.entity);
        let target = targets.entry(extension.entity.clone()).or_default();
        target.fields.extend(indexed_ids(
            &format!("{base}/fields"),
            &extension.fields,
            |field| &field.id,
        ));
        for (derived_index, derived) in extension.derived.iter().enumerate() {
            target.fields.extend(indexed_ids(
                &format!("{base}/derived/{derived_index}/fields"),
                &derived.fields,
                |field| &field.id,
            ));
        }
        target.derived.extend(indexed_ids(
            &format!("{base}/derived"),
            &extension.derived,
            |item| &item.id,
        ));
        target.constraints.extend(constraint_ids(
            &format!("{base}/constraints"),
            &extension.constraints,
        ));
        target.indexes.extend(indexed_ids(
            &format!("{base}/indexes"),
            &extension.indexes,
            |item| &item.id,
        ));
        target.profiles.extend(keyed_ids(
            &format!("{base}/accessProfiles"),
            &extension.access_profiles,
            |item| &item.id,
        ));
        target.selectors.extend(indexed_ids(
            &format!("{base}/lookups"),
            &extension.selector_profiles,
            |item| &item.id,
        ));
        target.timers.extend(indexed_ids(
            &format!("{base}/timers"),
            &extension.timers,
            |item| &item.id,
        ));
        target.read_paths.extend(indexed_ids(
            &format!("{base}/readPaths"),
            &extension.read_paths,
            |item| &item.id,
        ));
    }
    for target in targets.values() {
        for (code, values) in [
            ("breg.field.id-collision", &target.fields),
            ("breg.derived.id-collision", &target.derived),
            ("breg.constraint.id-collision", &target.constraints),
            ("breg.index.id-collision", &target.indexes),
            ("breg.selector-profile.id-collision", &target.selectors),
            ("breg.timer.id-collision", &target.timers),
            ("breg.read-path.id-collision", &target.read_paths),
        ] {
            add_collisions(document, errors, code, values);
        }
        add_key_collisions(
            document,
            errors,
            "breg.access-profile.id-collision",
            &target.profiles,
        );
    }
}

fn action_integrity(
    document: &registry_platform_yaml::Document,
    errors: &mut Vec<registry_platform_yaml::Diagnostic>,
    base: &str,
    action: &ActionSource,
) {
    for (code, values) in [
        (
            "breg.action-input.id-collision",
            indexed_ids(&format!("{base}/inputs"), &action.inputs, |item| &item.id),
        ),
        (
            "breg.action-evidence.id-collision",
            indexed_ids(&format!("{base}/evidence"), &action.evidence, |item| {
                &item.id
            }),
        ),
        (
            "breg.commit-evidence.id-collision",
            indexed_ids(
                &format!("{base}/commitGuards/evidence"),
                &action.commit_guards.evidence,
                |item| &item.id,
            ),
        ),
    ] {
        add_collisions(document, errors, code, &values);
    }
    if let ActionPlanSource::Function { writes, .. } = &action.plan {
        let values = indexed_ids(&format!("{base}/plan/writes"), writes, |item| &item.id);
        add_collisions(document, errors, "breg.action-write.id-collision", &values);
    }
    if let ActionPlanSource::Fixed { effects } = &action.plan {
        let values = effects
            .iter()
            .enumerate()
            .map(|(index, effect)| {
                let pointer = if effect.id.is_some() {
                    format!("{base}/plan/effects/{index}/id")
                } else {
                    format!("{base}/plan/effects/{index}")
                };
                (effective_action_effect_id(effect, index), pointer)
            })
            .collect::<Vec<_>>();
        add_collisions(document, errors, "breg.action-effect.id-collision", &values);
    }
    if let ActionExecutionSource::Proposal { proposal } = &action.execution {
        let forms = format!("{base}/execution/proposal/additionalForms");
        let form_ids: Vec<_> = proposal
            .additional_forms
            .keys()
            .map(|id| (id.clone(), keyed_pointer(&forms, id)))
            .collect();
        add_key_collisions(
            document,
            errors,
            "breg.additional-form.id-collision",
            &form_ids,
        );
        for (id, form) in &proposal.additional_forms {
            let inputs = format!("{}/inputs", keyed_pointer(&forms, id));
            add_collisions(
                document,
                errors,
                "breg.additional-form-input.id-collision",
                &indexed_ids(&inputs, &form.inputs, |input| &input.id),
            );
        }
        for (code, values) in [
            (
                "breg.attachment.id-lookalike",
                indexed_ids(
                    &format!("{base}/execution/proposal/attachments"),
                    &proposal.attachments,
                    |item| &item.id,
                ),
            ),
            (
                "breg.proposal-hook.id-collision",
                indexed_ids(
                    &format!("{base}/execution/proposal/hooks"),
                    &proposal.hooks,
                    |item| &item.id,
                ),
            ),
        ] {
            add_collisions(document, errors, code, &values);
        }
        for (index, slot) in proposal.attachments.iter().enumerate() {
            add_collisions(
                document,
                errors,
                "breg.attachment.document-type-lookalike",
                &indexed_ids(
                    &format!("{base}/execution/proposal/attachments/{index}/documentTypes"),
                    slot.document_types.as_deref().unwrap_or_default(),
                    |item| &item.id,
                ),
            );
        }
        if let Some(submit_guards) = &proposal.submit_guards {
            let identity = format!("{base}/execution/proposal/submitGuards/identity");
            add_collisions(
                document,
                errors,
                "breg.proposal-submit-guard.id-collision",
                &indexed_ids(&identity, &submit_guards.identity, |guard| &guard.id),
            );
        }
    }
}

#[allow(clippy::too_many_lines)]
pub(crate) fn project_diagnostics(
    decoded: &mut Decoded<RegistryProject>,
) -> Vec<registry_platform_yaml::Diagnostic> {
    let project = &decoded.value;
    let document = &decoded.document;
    let mut errors = Vec::new();
    let mut warnings = Vec::new();
    for (code, values) in [
        (
            "breg.evidence-provider.id-collision",
            keyed_ids("/evidenceProviders", &project.evidence_providers, |item| {
                &item.id
            }),
        ),
        (
            "breg.module.id-collision",
            keyed_ids("/modules", &project.modules, |item| &item.id),
        ),
        (
            "breg.record-type.id-collision",
            keyed_ids("/recordTypes", &project.entities, |item| &item.id),
        ),
        (
            "breg.dataset.id-collision",
            keyed_ids("/datasets", &project.datasets, |item| &item.id),
        ),
        (
            "breg.review-authority.id-collision",
            keyed_ids("/reviewAuthorities", &project.review_authorities, |item| {
                &item.id
            }),
        ),
        (
            "breg.action-plan.id-collision",
            keyed_ids("/actionPlans", &project.functions, |item| &item.id),
        ),
        (
            "breg.action.id-collision",
            keyed_ids("/actions", &project.actions, |item| &item.id),
        ),
        (
            "breg.vocabulary.id-collision",
            keyed_ids("/vocabularies", &project.vocabularies, |item| &item.id),
        ),
        (
            "breg.statistical-dataset.id-collision",
            keyed_ids(
                "/statisticalDatasets",
                &project.statistical_datasets,
                |item| item.id.as_str(),
            ),
        ),
    ] {
        add_collisions(document, &mut errors, code, &values);
    }
    add_key_collisions(
        document,
        &mut errors,
        "breg.access-profile.id-collision",
        &keyed_ids("/accessProfiles", &project.access_profiles, |item| &item.id),
    );
    for dataset in &project.statistical_datasets {
        let path = format!(
            "{}/measures",
            keyed_pointer("/statisticalDatasets", dataset.id.as_str())
        );
        let code = "breg.statistical-dataset.measure-id-collision";
        if dataset.historical_statistics {
            let values = indexed_ids(&path, &dataset.measures, |item| item.id().as_str());
            add_collisions(document, &mut errors, code, &values);
        } else {
            let values = keyed_ids(&path, &dataset.measures, |item| item.id().as_str());
            add_key_collisions(document, &mut errors, code, &values);
        }
    }
    add_key_collisions(
        document,
        &mut errors,
        "breg.value-type.id-collision",
        &map_ids("/valueTypes", &project.value_types),
    );
    add_value_type_diagnostics(document, &mut errors, &project.value_types);
    if let Some(recipients) = &project.recipients {
        let mut values = indexed_ids(
            "/recipients/organizations",
            &recipients.organizations,
            |item| &item.id,
        );
        values.extend(indexed_ids(
            "/recipients/groups",
            &recipients.groups,
            |item| &item.id,
        ));
        add_collisions(
            document,
            &mut errors,
            "breg.recipient.id-collision",
            &values,
        );
    }
    if let Some(projection) = &project.manifest_projection {
        let base = "/manifestProjection";
        for (code, values) in [
            (
                "breg.manifest.application-profile-id-collision",
                indexed_ids(
                    &format!("{base}/catalog/applicationProfiles"),
                    &projection.catalog.application_profiles,
                    |item| &item.id,
                ),
            ),
            (
                "breg.manifest.authority-id-collision",
                indexed_ids(
                    &format!("{base}/authorities"),
                    &projection.authorities,
                    |item| &item.id,
                ),
            ),
            (
                "breg.manifest.public-service-id-collision",
                indexed_ids(
                    &format!("{base}/publicServices"),
                    &projection.public_services,
                    |item| &item.id,
                ),
            ),
            (
                "breg.manifest.dataset-id-collision",
                indexed_ids(&format!("{base}/datasets"), &projection.datasets, |item| {
                    &item.id
                }),
            ),
            (
                "breg.manifest.data-service-id-collision",
                indexed_ids(
                    &format!("{base}/dataServices"),
                    &projection.data_services,
                    |item| &item.id,
                ),
            ),
            (
                "breg.manifest.distribution-id-collision",
                indexed_ids(
                    &format!("{base}/distributions"),
                    &projection.distributions,
                    |item| &item.id,
                ),
            ),
            (
                "breg.manifest.record-type-id-collision",
                indexed_ids(&format!("{base}/entities"), &projection.entities, |item| {
                    &item.id
                }),
            ),
            (
                "breg.manifest.vocabulary-id-collision",
                indexed_ids(
                    &format!("{base}/vocabularies"),
                    &projection.vocabularies,
                    |item| &item.id,
                ),
            ),
        ] {
            add_collisions(document, &mut errors, code, &values);
        }
        for (index, entity) in projection.entities.iter().enumerate() {
            let values = indexed_ids(
                &format!("{base}/entities/{index}/fields"),
                &entity.fields,
                |item| &item.id,
            );
            add_collisions(
                document,
                &mut errors,
                "breg.manifest.field-id-collision",
                &values,
            );
        }
    }
    for entity in &project.entities {
        entity_integrity(
            document,
            &mut errors,
            &keyed_pointer("/recordTypes", &entity.id),
            entity,
        );
        let entity_profiles = keyed_ids(
            &format!(
                "{}/accessProfiles",
                keyed_pointer("/recordTypes", &entity.id)
            ),
            &entity.access_profiles,
            |profile| &profile.id,
        );
        let project_profiles = project
            .access_profiles
            .iter()
            .filter(|profile| {
                profile
                    .permissions
                    .entities
                    .iter()
                    .any(|grant| grant.entity == entity.id)
            })
            .map(|profile| {
                (
                    profile.id.clone(),
                    keyed_pointer("/accessProfiles", &profile.id),
                )
            })
            .collect::<Vec<_>>();
        add_cross_group_collisions(
            document,
            &mut errors,
            "breg.access-profile.id-collision",
            &project_profiles,
            &entity_profiles,
        );
    }
    let hooks = project
        .entities
        .iter()
        .flat_map(|entity| {
            indexed_ids(
                &format!("{}/hooks", keyed_pointer("/recordTypes", &entity.id)),
                &entity.hooks,
                |hook| &hook.id,
            )
        })
        .collect::<Vec<_>>();
    add_collisions(document, &mut errors, "breg.hook.id-collision", &hooks);
    for action in &project.actions {
        action_integrity(
            document,
            &mut errors,
            &keyed_pointer("/actions", &action.id),
            action,
        );
    }

    let warning_groups = [
        (
            "breg.access-profile.duplicate-label",
            "access profiles",
            keyed_display_labels(
                "/accessProfiles",
                &project.access_profiles,
                |item| &item.id,
                |item| item.label.as_deref(),
            ),
        ),
        (
            "breg.statistical-dataset.duplicate-label",
            "statistical datasets",
            keyed_display_labels(
                "/statisticalDatasets",
                &project.statistical_datasets,
                |item| &item.id,
                |item| item.label.as_deref(),
            ),
        ),
        (
            "breg.dataset.duplicate-label",
            "datasets",
            keyed_display_labels(
                "/datasets",
                &project.datasets,
                |item| &item.id,
                |item| item.label.as_deref(),
            ),
        ),
        (
            "breg.review-authority.duplicate-label",
            "review authorities",
            keyed_display_labels(
                "/reviewAuthorities",
                &project.review_authorities,
                |item| &item.id,
                |item| item.label.as_deref(),
            ),
        ),
        (
            "breg.record-type.duplicate-label",
            "record types",
            keyed_display_labels(
                "/recordTypes",
                &project.entities,
                |item| &item.id,
                |item| item.label.as_deref(),
            ),
        ),
        (
            "breg.action.duplicate-label",
            "actions",
            keyed_display_labels(
                "/actions",
                &project.actions,
                |item| &item.id,
                |item| item.label.as_deref(),
            ),
        ),
    ];
    for (code, kind, values) in &warning_groups {
        add_duplicate_labels(document, &mut warnings, code, kind, values);
    }
    add_project_display_warnings(document, &mut warnings, project);
    add_profile_and_hook_display_warnings(
        document,
        &mut warnings,
        &project.entities,
        &[],
        &project.access_profiles,
    );
    add_nested_display_warnings(
        document,
        &mut warnings,
        "/recordTypes",
        &project.entities,
        "/actions",
        &project.actions,
    );
    for warning in warnings {
        decoded.document.push_warning(warning);
    }
    errors
}

#[allow(clippy::too_many_lines)]
fn add_project_display_warnings(
    document: &registry_platform_yaml::Document,
    warnings: &mut Vec<registry_platform_yaml::Diagnostic>,
    project: &RegistryProject,
) {
    if let Some(recipients) = &project.recipients {
        let mut names = recipients
            .organizations
            .iter()
            .enumerate()
            .map(|(index, item)| {
                (
                    item.id.clone(),
                    item.name.clone(),
                    format!("/recipients/organizations/{index}/name"),
                )
            })
            .collect::<Vec<_>>();
        names.extend(recipients.groups.iter().enumerate().map(|(index, item)| {
            (
                item.id.clone(),
                item.name.clone(),
                format!("/recipients/groups/{index}/name"),
            )
        }));
        add_duplicate_labels(
            document,
            warnings,
            "breg.recipient.duplicate-name",
            "recipients",
            &names,
        );
    }

    let Some(projection) = &project.manifest_projection else {
        return;
    };
    let default_language = &project.project.default_language;
    for (code, kind, values) in [
        (
            "breg.manifest-public-service.duplicate-title",
            "manifest public services",
            projection
                .public_services
                .iter()
                .enumerate()
                .map(|(index, item)| {
                    (
                        item.id.as_str(),
                        format!("/manifestProjection/publicServices/{index}/title"),
                        Some(&item.title),
                    )
                })
                .collect::<Vec<_>>(),
        ),
        (
            "breg.manifest-dataset.duplicate-title",
            "manifest datasets",
            projection
                .datasets
                .iter()
                .enumerate()
                .map(|(index, item)| {
                    (
                        item.id.as_str(),
                        format!("/manifestProjection/datasets/{index}/title"),
                        Some(&item.title),
                    )
                })
                .collect::<Vec<_>>(),
        ),
        (
            "breg.manifest-data-service.duplicate-title",
            "manifest data services",
            projection
                .data_services
                .iter()
                .enumerate()
                .map(|(index, item)| {
                    (
                        item.id.as_str(),
                        format!("/manifestProjection/dataServices/{index}/title"),
                        Some(&item.title),
                    )
                })
                .collect::<Vec<_>>(),
        ),
        (
            "breg.manifest-distribution.duplicate-title",
            "manifest distributions",
            projection
                .distributions
                .iter()
                .enumerate()
                .map(|(index, item)| {
                    (
                        item.id.as_str(),
                        format!("/manifestProjection/distributions/{index}/title"),
                        item.title.as_ref(),
                    )
                })
                .collect::<Vec<_>>(),
        ),
        (
            "breg.manifest-record-type.duplicate-title",
            "manifest entities",
            projection
                .entities
                .iter()
                .enumerate()
                .map(|(index, item)| {
                    (
                        item.id.as_str(),
                        format!("/manifestProjection/entities/{index}/title"),
                        item.title.as_ref(),
                    )
                })
                .collect::<Vec<_>>(),
        ),
    ] {
        let mut identified = BTreeMap::new();
        let mut anonymous = BTreeMap::new();
        for (id, pointer, text) in values {
            if let Some(text) = text {
                localized_display_texts(
                    default_language,
                    Some(id),
                    &pointer,
                    text,
                    &mut identified,
                    &mut anonymous,
                );
            }
        }
        for values in identified.values() {
            add_duplicate_labels(document, warnings, code, kind, values);
        }
    }

    for (vocabulary_index, vocabulary) in projection.vocabularies.iter().enumerate() {
        let mut identified = BTreeMap::new();
        let mut anonymous = BTreeMap::new();
        for (concept_index, concept) in vocabulary.concepts.iter().enumerate() {
            if let Some(label) = &concept.label {
                localized_display_texts(
                    default_language,
                    None,
                    &format!(
                        "/manifestProjection/vocabularies/{vocabulary_index}/concepts/{concept_index}/label"
                    ),
                    label,
                    &mut identified,
                    &mut anonymous,
                );
            }
        }
        for values in anonymous.values() {
            add_duplicate_locations(
                document,
                warnings,
                "breg.manifest-vocabulary-concept.duplicate-label",
                "manifest vocabulary concepts",
                values,
            );
        }
    }
}

fn add_nested_display_warnings(
    document: &registry_platform_yaml::Document,
    warnings: &mut Vec<registry_platform_yaml::Diagnostic>,
    entity_base: &str,
    entities: &[EntitySource],
    action_base: &str,
    actions: &[ActionSource],
) {
    for entity in entities {
        let values = entity_field_display_labels(&keyed_pointer(entity_base, &entity.id), entity);
        add_duplicate_labels(
            document,
            warnings,
            "breg.field.duplicate-label",
            "fields",
            &values,
        );
    }
    for action in actions {
        let action_pointer = keyed_pointer(action_base, &action.id);
        let values = display_labels(
            &format!("{action_pointer}/inputs"),
            &action.inputs,
            |input| &input.id,
            |input| input.label.as_deref(),
        );
        add_duplicate_labels(
            document,
            warnings,
            "breg.action-input.duplicate-label",
            "action inputs",
            &values,
        );
        if let ActionExecutionSource::Proposal { proposal } = &action.execution {
            let values = display_labels(
                &format!("{action_pointer}/execution/proposal/hooks"),
                &proposal.hooks,
                |hook| &hook.id,
                |hook| hook.label.as_deref(),
            );
            add_duplicate_labels(
                document,
                warnings,
                "breg.proposal-hook.duplicate-label",
                "Proposal hooks",
                &values,
            );
            let attachments = format!("{action_pointer}/execution/proposal/attachments");
            let values = display_labels(
                &attachments,
                &proposal.attachments,
                |slot| &slot.id,
                |slot| slot.label.as_deref(),
            );
            add_duplicate_labels(
                document,
                warnings,
                "breg.attachment.duplicate-label",
                "attachment slots",
                &values,
            );
            for (index, slot) in proposal.attachments.iter().enumerate() {
                let values = display_labels(
                    &format!("{attachments}/{index}/documentTypes"),
                    slot.document_types.as_deref().unwrap_or_default(),
                    |document_type| &document_type.id,
                    |document_type| Some(document_type.label.as_str()),
                );
                add_duplicate_labels(
                    document,
                    warnings,
                    "breg.attachment.document-type-duplicate-label",
                    "document types of one attachment slot",
                    &values,
                );
            }
            if let Some(submit_guards) = &proposal.submit_guards {
                let values = display_labels(
                    &format!("{action_pointer}/execution/proposal/submitGuards/identity"),
                    &submit_guards.identity,
                    |guard| &guard.id,
                    |guard| Some(guard.label.as_str()),
                );
                add_duplicate_labels(
                    document,
                    warnings,
                    "breg.proposal-submit-guard.duplicate-label",
                    "Proposal Submit identity guards",
                    &values,
                );
            }
        }
        if let ActionPlanSource::Function { refusals, .. } = &action.plan {
            let values = refusals
                .iter()
                .enumerate()
                .map(|(refusal_index, refusal)| {
                    (
                        refusal.label.clone(),
                        format!("{action_pointer}/plan/refusals/{refusal_index}/label"),
                    )
                })
                .collect::<Vec<_>>();
            add_duplicate_locations(
                document,
                warnings,
                "breg.action-refusal.duplicate-label",
                "action refusals",
                &values,
            );
        }
    }
}

fn add_profile_and_hook_display_warnings(
    document: &registry_platform_yaml::Document,
    warnings: &mut Vec<registry_platform_yaml::Diagnostic>,
    entities: &[EntitySource],
    extensions: &[EntityExtensionSource],
    project_profiles: &[crate::contract::ProjectAccessProfileSource],
) {
    let mut profiles = BTreeMap::<&str, Vec<LocatedDisplayText>>::new();
    let mut hooks = BTreeMap::<&str, Vec<LocatedDisplayText>>::new();
    let members = entities
        .iter()
        .map(|entity| {
            (
                entity.id.as_str(),
                keyed_pointer("/recordTypes", &entity.id),
                &entity.access_profiles,
                &entity.hooks,
            )
        })
        .chain(extensions.iter().map(|extension| {
            (
                extension.entity.as_str(),
                keyed_pointer("/extendRecordTypes", &extension.entity),
                &extension.access_profiles,
                &extension.hooks,
            )
        }));
    for (entity, base, local_profiles, local_hooks) in members {
        profiles
            .entry(entity)
            .or_default()
            .extend(keyed_display_labels(
                &format!("{base}/accessProfiles"),
                local_profiles,
                |profile| &profile.id,
                |profile| profile.display.label.as_deref(),
            ));
        hooks.entry(entity).or_default().extend(display_labels(
            &format!("{base}/hooks"),
            local_hooks,
            |hook| &hook.id,
            |hook| hook.label.as_deref(),
        ));
    }
    for (entity, values) in profiles {
        add_duplicate_labels(
            document,
            warnings,
            "breg.access-profile.duplicate-label",
            "access profiles",
            &values,
        );
        // Root profile pairs are already checked once in their own inventory.
        // Only compare their applicable grants with local profiles here.
        for profile in project_profiles {
            if !profile
                .permissions
                .entities
                .iter()
                .any(|grant| grant.entity == entity)
            {
                continue;
            }
            if let Some(label) = &profile.label {
                for local in &values {
                    add_duplicate_labels(
                        document,
                        warnings,
                        "breg.access-profile.duplicate-label",
                        "access profiles",
                        &[
                            (
                                profile.id.clone(),
                                label.clone(),
                                format!("{}/label", keyed_pointer("/accessProfiles", &profile.id)),
                            ),
                            local.clone(),
                        ],
                    );
                }
            }
        }
    }
    for values in hooks.values() {
        add_duplicate_labels(
            document,
            warnings,
            "breg.hook.duplicate-label",
            "record hooks",
            values,
        );
    }
}

#[allow(clippy::too_many_lines)]
pub(crate) fn module_diagnostics(
    decoded: &mut Decoded<RegistryModule>,
) -> Vec<registry_platform_yaml::Diagnostic> {
    let module = &decoded.value;
    let document = &decoded.document;
    let mut errors = Vec::new();
    let mut warnings = Vec::new();
    for (code, values) in [
        (
            "breg.record-type.id-collision",
            keyed_ids("/recordTypes", &module.entities, |item| &item.id),
        ),
        (
            "breg.action-plan.id-collision",
            keyed_ids("/actionPlans", &module.functions, |item| &item.id),
        ),
        (
            "breg.action.id-collision",
            keyed_ids("/actions", &module.actions, |item| &item.id),
        ),
    ] {
        add_collisions(document, &mut errors, code, &values);
    }
    add_key_collisions(
        document,
        &mut errors,
        "breg.value-type.id-collision",
        &map_ids("/valueTypes", &module.value_types),
    );
    add_value_type_diagnostics(document, &mut errors, &module.value_types);
    extension_integrity(
        document,
        &mut errors,
        &module.entities,
        &module.extend_entities,
    );
    let mut hooks = module
        .entities
        .iter()
        .flat_map(|entity| {
            indexed_ids(
                &format!("{}/hooks", keyed_pointer("/recordTypes", &entity.id)),
                &entity.hooks,
                |hook| &hook.id,
            )
        })
        .collect::<Vec<_>>();
    hooks.extend(module.extend_entities.iter().flat_map(|extension| {
        indexed_ids(
            &format!(
                "{}/hooks",
                keyed_pointer("/extendRecordTypes", &extension.entity)
            ),
            &extension.hooks,
            |hook| &hook.id,
        )
    }));
    add_collisions(document, &mut errors, "breg.hook.id-collision", &hooks);
    for action in &module.actions {
        action_integrity(
            document,
            &mut errors,
            &keyed_pointer("/actions", &action.id),
            action,
        );
    }

    for (code, kind, values) in [
        (
            "breg.record-type.duplicate-label",
            "record types",
            keyed_display_labels(
                "/recordTypes",
                &module.entities,
                |item| &item.id,
                |item| item.label.as_deref(),
            ),
        ),
        (
            "breg.action.duplicate-label",
            "actions",
            keyed_display_labels(
                "/actions",
                &module.actions,
                |item| &item.id,
                |item| item.label.as_deref(),
            ),
        ),
    ] {
        add_duplicate_labels(document, &mut warnings, code, kind, &values);
    }
    add_nested_display_warnings(
        document,
        &mut warnings,
        "/recordTypes",
        &[],
        "/actions",
        &module.actions,
    );
    add_profile_and_hook_display_warnings(
        document,
        &mut warnings,
        &module.entities,
        &module.extend_entities,
        &[],
    );

    let mut merged_field_labels = BTreeMap::<String, Vec<LocatedDisplayText>>::new();
    for entity in &module.entities {
        merged_field_labels
            .entry(entity.id.clone())
            .or_default()
            .extend(entity_field_display_labels(
                &keyed_pointer("/recordTypes", &entity.id),
                entity,
            ));
    }
    for extension in &module.extend_entities {
        merged_field_labels
            .entry(extension.entity.clone())
            .or_default()
            .extend(extension_field_display_labels(
                &keyed_pointer("/extendRecordTypes", &extension.entity),
                extension,
            ));
    }
    for values in merged_field_labels.values() {
        add_duplicate_labels(
            document,
            &mut warnings,
            "breg.field.duplicate-label",
            "fields",
            values,
        );
    }
    for warning in warnings {
        decoded.document.push_warning(warning);
    }
    errors
}
