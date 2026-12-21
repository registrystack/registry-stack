// SPDX-License-Identifier: Apache-2.0
//! Read-only, value-free change classification for operator tooling.

use serde::{Deserialize, Serialize};

use crate::model::CompiledRegistry;
use crate::package::{
    compiled_registry_change_set, CompiledRegistryChange, CompiledRegistryChangeClass,
    CompiledRegistryChangeCode,
};

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum DiffClassification {
    CompatibleAdditive,
    DataBackfillRequired,
    LockOrRewriteRisk,
    AccessChange,
    DisclosureWidening,
    DisclosureNarrowing,
    DestructiveOrIrreversible,
    Unsupported,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ClassifiedRegistryChange {
    pub classification: DiffClassification,
    pub change: CompiledRegistryChange,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub access_details: Vec<AccessChangeDetail>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct AccessChangeDetail {
    pub field: String,
    pub direction: AccessChangeDirection,
    pub before: serde_json::Value,
    pub after: serde_json::Value,
    /// Why a guard asks for review, when the direction alone does not say.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum AccessChangeDirection {
    Widening,
    Narrowing,
    ReviewRequired,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CompiledRegistryDiff {
    pub baseline_package_revision: String,
    pub baseline_registry_revision: String,
    pub candidate_registry_revision: String,
    pub changes: Vec<ClassifiedRegistryChange>,
}

/// Compare the rederived package Registry with an authoring candidate.
///
/// The compiler-owned inventory remains authoritative. This layer only refines
/// classifications that can be proven from the two compiled models. It never
/// inspects source values, generated SQL, records, or a database.
pub fn classify_registry_diff(
    baseline: &CompiledRegistry,
    candidate: &CompiledRegistry,
    baseline_package_revision: &str,
) -> CompiledRegistryDiff {
    let change_set = compiled_registry_change_set(baseline, candidate, baseline_package_revision);
    let changes = change_set
        .changes
        .into_iter()
        .map(|change| ClassifiedRegistryChange {
            classification: classify_change(baseline, candidate, &change),
            access_details: access_change_details(baseline, candidate, &change),
            change,
        })
        .collect();
    CompiledRegistryDiff {
        baseline_package_revision: baseline_package_revision.to_owned(),
        baseline_registry_revision: baseline.revision().to_owned(),
        candidate_registry_revision: candidate.revision().to_owned(),
        changes,
    }
}

fn classify_change(
    baseline: &CompiledRegistry,
    candidate: &CompiledRegistry,
    change: &CompiledRegistryChange,
) -> DiffClassification {
    use CompiledRegistryChangeClass as BaseClass;
    use CompiledRegistryChangeCode as Code;

    match change.code {
        Code::ConstraintAdded
        | Code::IndexAdded
        | Code::FieldAddedOptional
        | Code::FieldVocabularyCodesAdded
        | Code::FieldLengthWidened
        | Code::FieldRequiredWhenAdded
        | Code::FieldRequiredWhenChanged
        | Code::FieldAllowedWhenAdded
        | Code::FieldAllowedWhenChanged => {
            if locks_or_rewrites_a_table(candidate, change) {
                DiffClassification::LockOrRewriteRisk
            } else {
                DiffClassification::CompatibleAdditive
            }
        }
        Code::DerivedRelationChanged if change.class == BaseClass::CompatibleAdditive => {
            DiffClassification::CompatibleAdditive
        }
        Code::DerivedRelationAdded => DiffClassification::CompatibleAdditive,
        Code::DerivedRelationRemoved | Code::DerivedRelationChanged => {
            DiffClassification::DestructiveOrIrreversible
        }
        Code::EntityClassificationChanged | Code::FieldClassificationChanged => {
            classification_direction(baseline, candidate, change)
        }
        Code::AccessProfileChanged => access_profile_direction(baseline, candidate, change),
        Code::EntityRouteChanged
        | Code::EntityMutationModeChanged
        | Code::AccessProfileAdded
        | Code::AccessProfileRemoved
        | Code::EntityAccessRequirementsChanged
        | Code::RouteAdded
        | Code::RouteRemoved
        | Code::RouteChanged => DiffClassification::AccessChange,
        Code::QueryInventoryChanged => match change.class {
            BaseClass::AccessOrDisclosureChange => DiffClassification::AccessChange,
            _ => DiffClassification::Unsupported,
        },
        Code::EventAdded => DiffClassification::DisclosureWidening,
        Code::EventRemoved => DiffClassification::DisclosureNarrowing,
        Code::EventChanged => DiffClassification::AccessChange,
        Code::StatisticalDatasetAdded => DiffClassification::DisclosureWidening,
        Code::StatisticalDatasetRemoved => DiffClassification::DisclosureNarrowing,
        Code::StatisticalDatasetChanged => {
            statistical_dataset_direction(baseline, candidate, change)
        }
        // Consent configuration and actions change who may read or write
        // without changing storage; their details carry the review reasons.
        Code::ConsentRecordChanged
        | Code::RecipientOrganizationAdded
        | Code::RecipientOrganizationRemoved
        | Code::RecipientOrganizationChanged
        | Code::RecipientGroupAdded
        | Code::RecipientGroupRemoved
        | Code::RecipientGroupChanged
        | Code::ActionAdded
        | Code::ActionRemoved
        | Code::ActionChanged
        | Code::TimerAdded
        | Code::TimerRemoved
        | Code::TimerChanged
        // These decide who may read, write or receive a Record and are
        // enforced at request time or by row security, not by storage.
        | Code::EntityDatasetChanged
        | Code::EntityBatchChanged
        | Code::EntityMembershipChanged
        | Code::EntityHierarchyAdded
        | Code::EntityHierarchyChanged
        | Code::EntityHierarchyRemoved
        | Code::EntityConsentRequirementsChanged
        | Code::EntityLookupsChanged
        | Code::EntityReadPathsChanged
        | Code::EntityChangeControlChanged
        | Code::EntityDisclosureConditionsChanged
        | Code::DerivedFieldChanged => DiffClassification::AccessChange,
        // A renamed field is a changed public address, as a renamed Record
        // type is.
        Code::FieldApiNameChanged => DiffClassification::AccessChange,
        _ => match change.class {
            BaseClass::CompatibleAdditive => DiffClassification::CompatibleAdditive,
            BaseClass::DataBackfillRequired => DiffClassification::DataBackfillRequired,
            BaseClass::DestructiveOrIrreversible => DiffClassification::DestructiveOrIrreversible,
            BaseClass::Unsupported => DiffClassification::Unsupported,
            // A new compiler change code must be reviewed here rather than
            // inheriting an access/disclosure guess.
            BaseClass::AccessOrDisclosureChange => DiffClassification::Unsupported,
        },
    }
}

/// Whether a change the compiler applies without reviewed SQL still takes a
/// table lock that blocks writes while it checks or rewrites every row. `diff`
/// and the plan's unattended answer both read it, so they cannot disagree.
pub(crate) fn locks_or_rewrites_a_table(
    candidate: &CompiledRegistry,
    change: &CompiledRegistryChange,
) -> bool {
    use CompiledRegistryChangeCode as Code;

    match change.code {
        Code::ConstraintAdded | Code::IndexAdded => true,
        // A rule is a CHECK constraint validated against every row. Removing
        // one only drops the constraint.
        Code::FieldRequiredWhenAdded
        | Code::FieldRequiredWhenChanged
        | Code::FieldAllowedWhenAdded
        | Code::FieldAllowedWhenChanged => true,
        // The column arrives empty, yet its CHECK, pattern or rule constraint is
        // validated against every row, a unique lookup or a spatial
        // projection builds its index without CONCURRENTLY, and a reference
        // validates its foreign key.
        Code::FieldAddedOptional => change
            .target
            .record_type_id
            .as_deref()
            .and_then(|entity| candidate.entities().get(entity))
            .zip(change.target.member_id.as_deref())
            .and_then(|(entity, field)| entity.fields.get(field).map(|field| (entity, field)))
            .is_none_or(|(entity, field)| {
                crate::generated_ddl::added_column_has_check(field)
                    || field.pattern.is_some()
                    || field.required_when.is_some()
                    || field.allowed_when.is_some()
                    || crate::package::field_requires_unique_lookup_index(field)
                    || matches!(
                        field.field_type,
                        crate::contract::FieldTypeSource::Reference { .. }
                    )
                    || crate::generated_ddl::spatial_projection_fields(entity).contains(&field.id)
            }),
        // The migration stays additive, but it replaces the column check under
        // an exclusive table lock and validates every row against it. An
        // encrypted column stores envelopes and carries no check to replace.
        Code::FieldVocabularyCodesAdded | Code::FieldLengthWidened => change
            .target
            .record_type_id
            .as_deref()
            .and_then(|entity| candidate.entities().get(entity))
            .zip(change.target.member_id.as_deref())
            .and_then(|(entity, field)| entity.fields.get(field))
            .is_none_or(|field| field.encryption.is_none()),
        _ => false,
    }
}

fn statistical_dataset_direction(
    baseline: &CompiledRegistry,
    candidate: &CompiledRegistry,
    change: &CompiledRegistryChange,
) -> DiffClassification {
    let Some(id) = change.target.member_id.as_deref() else {
        return DiffClassification::AccessChange;
    };
    let Some(before) = baseline.statistical_datasets().get(id) else {
        return DiffClassification::AccessChange;
    };
    let Some(after) = candidate.statistical_datasets().get(id) else {
        return DiffClassification::AccessChange;
    };

    let mut before_definition = before.clone();
    before_definition.live_profiles.clear();
    before_definition.access_profiles.clear();
    if let Some(releases) = &mut before_definition.releases {
        releases.readers.clear();
    }
    if let Some(exact_reads) = &mut before_definition.exact_reads {
        exact_reads.readers.clear();
    }
    let mut after_definition = after.clone();
    after_definition.live_profiles.clear();
    after_definition.access_profiles.clear();
    if let Some(releases) = &mut after_definition.releases {
        releases.readers.clear();
    }
    if let Some(exact_reads) = &mut after_definition.exact_reads {
        exact_reads.readers.clear();
    }
    if !crate::package::statistical_dataset_behavior_eq(before_definition, after_definition) {
        return DiffClassification::AccessChange;
    }
    if before.access_profiles.iter().any(|(profile, definition)| {
        after.access_profiles.get(profile).is_some_and(|candidate| {
            !crate::package::access_profile_behavior_eq(definition, candidate)
        })
    }) {
        return DiffClassification::AccessChange;
    }

    let profiles = before
        .access_profiles
        .keys()
        .chain(after.access_profiles.keys())
        .collect::<std::collections::BTreeSet<_>>();
    let mut widens = false;
    let mut narrows = false;
    for profile in profiles {
        let before_operations =
            crate::statistical_artifacts::statistical_dataset_operations(before, profile);
        let after_operations =
            crate::statistical_artifacts::statistical_dataset_operations(after, profile);
        widens |= !after_operations.is_subset(&before_operations);
        narrows |= !before_operations.is_subset(&after_operations);
    }
    match (widens, narrows) {
        (true, false) => DiffClassification::DisclosureWidening,
        (false, true) => DiffClassification::DisclosureNarrowing,
        _ => DiffClassification::AccessChange,
    }
}

/// The bound destination of a hook that delivers to one, for change summaries.
///
/// A hook with no handler, or one this engine does not deliver, summarizes as
/// null rather than inventing a destination the operator never declared.
fn hook_destination_id(hook: &crate::contract::HookSource) -> Option<&String> {
    match hook.handler.as_ref() {
        Some(crate::contract::HookHandlerSource::Url { destination_id }) => Some(destination_id),
        Some(_) | None => None,
    }
}

fn access_change_details(
    baseline: &CompiledRegistry,
    candidate: &CompiledRegistry,
    change: &CompiledRegistryChange,
) -> Vec<AccessChangeDetail> {
    use serde_json::{json, Value};
    use CompiledRegistryChangeCode as Code;
    match change.code {
        Code::RecipientOrganizationAdded
        | Code::RecipientOrganizationRemoved
        | Code::RecipientOrganizationChanged
        | Code::RecipientGroupAdded
        | Code::RecipientGroupRemoved
        | Code::RecipientGroupChanged => return recipient_details(baseline, candidate, change),
        Code::ActionAdded | Code::ActionChanged => {
            return action_details(baseline, candidate, change);
        }
        _ => {}
    }
    let Some(entity) = change.target.record_type_id.as_deref() else {
        return vec![];
    };
    let before_entity = baseline.entities().get(entity);
    let after_entity = candidate.entities().get(entity);
    let member = change.target.member_id.as_deref().unwrap_or("");
    let serialize_profile = |entity: Option<&crate::model::CompiledEntity>| {
        entity
            .and_then(|e| e.access_profiles.get(member))
            .map(|p| json!(p))
            .unwrap_or(Value::Null)
    };
    let (before, after) = match change.code {
        Code::AccessProfileAdded | Code::AccessProfileRemoved | Code::AccessProfileChanged => (
            serialize_profile(before_entity),
            serialize_profile(after_entity),
        ),
        Code::EntityAccessRequirementsChanged => (
            json!(before_entity.and_then(|e| e.access_requirements.as_ref())),
            json!(after_entity.and_then(|e| e.access_requirements.as_ref())),
        ),
        Code::EventChanged => {
            let summarize = |entity: Option<&crate::model::CompiledEntity>| {
                entity.and_then(|e| e.hooks.get(member)).map(|e| json!({"projection": e.projection, "destinationId": hook_destination_id(e)})).unwrap_or(Value::Null)
            };
            (summarize(before_entity), summarize(after_entity))
        }
        Code::ConsentRecordChanged => {
            let mut details = consent_record_details(
                before_entity.and_then(|e| e.consent_record.as_ref()),
                after_entity.and_then(|e| e.consent_record.as_ref()),
            );
            details.extend(consent_index_details(before_entity, after_entity));
            return details;
        }
        Code::FieldTypeChanged => {
            return consent_vocabulary_details(
                before_entity.and_then(|e| e.fields.get(member)),
                after_entity.and_then(|e| e.fields.get(member)),
            );
        }
        _ => return vec![],
    };
    if before.is_null() || after.is_null() {
        return vec![AccessChangeDetail {
            field: "profileOrRequirements".into(),
            direction: AccessChangeDirection::ReviewRequired,
            before,
            after,
            reason: None,
        }];
    }
    // A gated profile id is a consent scope: every subject consented to the
    // scope as it stood, so nothing may widen under the same id.
    let gated = change.code == Code::AccessProfileChanged
        && before_entity
            .and_then(|e| e.access_profiles.get(member))
            .is_some_and(|profile| !profile.require_consent.is_empty());
    object_details(&before, &after, |field, left, right| {
        let direction = if change.code == Code::EventChanged {
            AccessChangeDirection::ReviewRequired
        } else {
            access_direction(field, left, right)
        };
        if !gated {
            (direction, None)
        } else if field == "requireConsent" && right.is_null() {
            (AccessChangeDirection::ReviewRequired, Some(UNGATED_SCOPE))
        } else if direction == AccessChangeDirection::Widening
            || (matches!(field, "lookups" | "readPaths") && adds_items(left, right))
        {
            (
                AccessChangeDirection::ReviewRequired,
                Some(GATED_SCOPE_WIDENED),
            )
        } else {
            (direction, None)
        }
    })
}

const GATED_SCOPE_WIDENED: &str = "this profile is a consent scope and subjects consented to the narrower scope; a new profile id is a new scope and asks again";
const UNGATED_SCOPE: &str = "removing requireConsent reads without the consent the scope was declared under; rename the profile and list the old id in retiredConsentScopes instead";
const CLIENT_ADDED: &str = "a new client extends every existing consent given to this organization, and to every group it belongs to, onto the new client";
const GROUP_MEMBERS_CHANGED: &str = "changing a group's members changes who holds every existing consent given to the group; prefer a new group id with a new notice clause";
const MAX_DURATION_RAISED: &str =
    "raising maximumDurationDays makes existing gives last longer than the notice said";
const CODE_REMOVED: &str = "consent vocabulary codes are append-only; retire the code instead (an organization with no clients, or an id in retiredConsentScopes), since the migration also fails against existing rows that carry it";
const STEWARD_ISSUER: &str = "steward actions create consent without the subject's principal";
const ACTION_CODES_CHANGED: &str = "the Action's accepted input codes changed; review the revised frozen execution contract and the codes it may write";
const CONSENT_INDEXES_REBUILT: &str = "the migration builds these consent indexes with a plain CREATE INDEX inside its transaction, which blocks writes to the consent table until it commits, and dropping a prior index blocks reads as well; apply it when the table can wait";

/// Whether `after` holds an item `before` lacks, reading an omitted list as empty.
fn adds_items(before: &serde_json::Value, after: &serde_json::Value) -> bool {
    let before = before.as_array().map(Vec::as_slice).unwrap_or_default();
    after
        .as_array()
        .is_some_and(|after| after.iter().any(|item| !before.contains(item)))
}

/// One detail per changed key of two serialized objects, each with its guard.
fn object_details(
    before: &serde_json::Value,
    after: &serde_json::Value,
    guard: impl Fn(
        &str,
        &serde_json::Value,
        &serde_json::Value,
    ) -> (AccessChangeDirection, Option<&'static str>),
) -> Vec<AccessChangeDetail> {
    let keys = before
        .as_object()
        .into_iter()
        .flat_map(|v| v.keys())
        .chain(after.as_object().into_iter().flat_map(|v| v.keys()))
        .collect::<std::collections::BTreeSet<_>>();
    keys.into_iter()
        .filter_map(|field| {
            let left = &before[field];
            let right = &after[field];
            if left == right {
                return None;
            }
            let (direction, reason) = guard(field, left, right);
            Some(AccessChangeDetail {
                field: field.clone(),
                direction,
                before: left.clone(),
                after: right.clone(),
                reason: reason.map(str::to_owned),
            })
        })
        .collect()
}

fn recipient_details(
    baseline: &CompiledRegistry,
    candidate: &CompiledRegistry,
    change: &CompiledRegistryChange,
) -> Vec<AccessChangeDetail> {
    use serde_json::{json, Value};
    use AccessChangeDirection::{Narrowing, ReviewRequired};
    use CompiledRegistryChangeCode as Code;
    let Some(id) = change.target.member_id.as_deref() else {
        return vec![];
    };
    let organization = |registry: &CompiledRegistry| {
        registry
            .recipients()
            .organizations
            .iter()
            .find(|organization| organization.id == id)
            .map(|organization| json!(organization))
            .unwrap_or(Value::Null)
    };
    let group = |registry: &CompiledRegistry| {
        registry
            .recipients()
            .groups
            .iter()
            .find(|group| group.id == id)
            .map(|group| json!(group))
            .unwrap_or(Value::Null)
    };
    let (field, before, after) = match change.code {
        Code::RecipientOrganizationAdded
        | Code::RecipientOrganizationRemoved
        | Code::RecipientOrganizationChanged => (
            "organization",
            organization(baseline),
            organization(candidate),
        ),
        _ => ("group", group(baseline), group(candidate)),
    };
    if before.is_null() || after.is_null() {
        // A new code has no consent yet; a removed one breaks every row that
        // carries it.
        return vec![AccessChangeDetail {
            field: field.into(),
            direction: ReviewRequired,
            reason: after.is_null().then(|| CODE_REMOVED.to_owned()),
            before,
            after,
        }];
    }
    object_details(&before, &after, |field, left, right| match field {
        "clients" if adds_items(left, right) => (ReviewRequired, Some(CLIENT_ADDED)),
        "clients" => (Narrowing, None),
        "members" => (ReviewRequired, Some(GROUP_MEMBERS_CHANGED)),
        _ => (ReviewRequired, None),
    })
}

fn consent_record_details(
    before: Option<&crate::model::CompiledConsentRecord>,
    after: Option<&crate::model::CompiledConsentRecord>,
) -> Vec<AccessChangeDetail> {
    use serde_json::json;
    use AccessChangeDirection::{Narrowing, ReviewRequired};
    let (Some(before), Some(after)) = (before, after) else {
        return vec![AccessChangeDetail {
            field: "consentRecord".into(),
            direction: ReviewRequired,
            before: json!(before),
            after: json!(after),
            reason: None,
        }];
    };
    let raised = after.maximum_duration_days > before.maximum_duration_days;
    object_details(&json!(before), &json!(after), |field, _, _| match field {
        "maximumDurationDays" if raised => (ReviewRequired, Some(MAX_DURATION_RAISED)),
        "maximumDurationDays" => (Narrowing, None),
        _ => (ReviewRequired, None),
    })
}

/// The consent indexes a migration drops (`before`) and builds (`after`),
/// named by statement id, when a changed consent record changes their SQL.
///
/// A successor's statements run in one transaction, so the build cannot use
/// `CREATE INDEX CONCURRENTLY`: its lock is held until the migration commits.
fn consent_index_details(
    before: Option<&crate::model::CompiledEntity>,
    after: Option<&crate::model::CompiledEntity>,
) -> Option<AccessChangeDetail> {
    let statements = |entity: Option<&crate::model::CompiledEntity>| {
        entity
            .map(crate::consent::index_statements)
            .unwrap_or_default()
    };
    let (before, after) = (statements(before), statements(after));
    let only_in = |side: &[(String, String, String)], other: &[(String, String, String)]| {
        side.iter()
            .filter(|(_, _, sql)| !other.iter().any(|(_, _, other)| other == sql))
            .map(|(id, _, _)| id.clone())
            .collect::<Vec<_>>()
    };
    let (dropped, built) = (only_in(&before, &after), only_in(&after, &before));
    (!built.is_empty() || !dropped.is_empty()).then(|| AccessChangeDetail {
        field: "consentIndexes".into(),
        direction: AccessChangeDirection::ReviewRequired,
        before: serde_json::json!(dropped),
        after: serde_json::json!(built),
        reason: Some(CONSENT_INDEXES_REBUILT.to_owned()),
    })
}

/// A field bound to a consent vocabulary that lost a code.
fn consent_vocabulary_details(
    before: Option<&crate::model::CompiledField>,
    after: Option<&crate::model::CompiledField>,
) -> Vec<AccessChangeDetail> {
    use crate::contract::FieldTypeSource;
    let codes = |field: Option<&crate::model::CompiledField>| match field.map(|f| &f.field_type) {
        Some(FieldTypeSource::VocabularyCode { vocabulary, values })
            if crate::consent::is_reserved_vocabulary(vocabulary) =>
        {
            Some(values.clone())
        }
        _ => None,
    };
    let (Some(before), Some(after)) = (codes(before), codes(after)) else {
        return vec![];
    };
    if before.iter().all(|code| after.contains(code)) {
        return vec![];
    }
    vec![AccessChangeDetail {
        field: "values".into(),
        direction: AccessChangeDirection::ReviewRequired,
        before: serde_json::json!(before),
        after: serde_json::json!(after),
        reason: Some(CODE_REMOVED.to_owned()),
    }]
}

fn action_details(
    baseline: &CompiledRegistry,
    candidate: &CompiledRegistry,
    change: &CompiledRegistryChange,
) -> Vec<AccessChangeDetail> {
    use crate::contract::ConsentIssuerSource;
    use serde_json::{json, Map, Value};
    use CompiledRegistryChangeCode as Code;
    let Some(id) = change.target.member_id.as_deref() else {
        return vec![];
    };
    let action = |registry: &CompiledRegistry| {
        registry
            .actions()
            .actions
            .iter()
            .find(|action| action.id == id)
            .cloned()
    };
    let (before, Some(after)) = (action(baseline), action(candidate)) else {
        return vec![];
    };
    let mut details = Vec::new();
    let before_issuer = before.as_ref().and_then(|action| action.consent_issuer);
    if after.consent_issuer == Some(ConsentIssuerSource::Steward)
        && before_issuer != Some(ConsentIssuerSource::Steward)
    {
        details.push(AccessChangeDetail {
            field: "consentIssuer".into(),
            direction: AccessChangeDirection::ReviewRequired,
            before: json!(before_issuer),
            after: json!(after.consent_issuer),
            reason: Some(STEWARD_ISSUER.to_owned()),
        });
    }
    if change.code == Code::ActionChanged {
        let Some(before) = before else {
            return details;
        };
        details.extend(target_boundary_details(&before, &after));
        let codes = |input: &crate::model::CompiledActionInput| match &input.field_type {
            crate::contract::FieldTypeSource::VocabularyCode { values, .. } => json!(values),
            _ => Value::Null,
        };
        let mut widened_before = Map::new();
        let mut widened_after = Map::new();
        for input in &after.inputs {
            let Some(previous) = before
                .inputs
                .iter()
                .find(|previous| previous.id == input.id)
            else {
                continue;
            };
            if previous.field_type != input.field_type && !codes(input).is_null() {
                widened_before.insert(input.id.clone(), codes(previous));
                widened_after.insert(input.id.clone(), codes(input));
            }
        }
        if widened_after.is_empty() {
            return details;
        }
        details.push(AccessChangeDetail {
            field: "inputCodes".into(),
            direction: AccessChangeDirection::ReviewRequired,
            before: Value::Object(widened_before),
            after: Value::Object(widened_after),
            reason: Some(ACTION_CODES_CHANGED.to_owned()),
        });
    }
    details
}

fn target_boundary_details(
    before: &crate::model::CompiledAction,
    after: &crate::model::CompiledAction,
) -> Vec<AccessChangeDetail> {
    use crate::model::CompiledActionExecution;
    use serde_json::json;

    let mut details = Vec::new();
    let mut compare = |profile: &str, entity: &str, surface: &str, before, after| {
        details.extend(
            object_details(&before, &after, |field, left, right| {
                (access_direction(field, left, right), None)
            })
            .into_iter()
            .map(|mut detail| {
                detail.reason = Some(format!("{surface} target {entity} in profile {profile}"));
                detail
            }),
        );
    };
    for grant in &before.permissions {
        let Some(next) = after
            .permissions
            .iter()
            .find(|next| next.profile_id == grant.profile_id)
        else {
            continue;
        };
        for target in grant.entity_target_locks() {
            let Some(other) = next
                .entity_target_locks()
                .find(|other| other.entity_id == target.entity_id)
            else {
                continue;
            };
            compare(
                &grant.profile_id,
                &target.entity_id,
                "Action",
                json!({"rowBoundaries": target.row_boundaries, "membershipBoundaries": target.membership_boundaries}),
                json!({"rowBoundaries": other.row_boundaries, "membershipBoundaries": other.membership_boundaries}),
            );
        }
    }
    if let (
        CompiledActionExecution::Proposal { proposal: before },
        CompiledActionExecution::Proposal { proposal: after },
    ) = (&before.execution, &after.execution)
    {
        for grant in &before.permissions {
            let Some(next) = after
                .permissions
                .iter()
                .find(|next| next.profile_id == grant.profile_id)
            else {
                continue;
            };
            for target in &grant.targets {
                let Some(other) = next
                    .targets
                    .iter()
                    .find(|other| other.entity_id == target.entity_id)
                else {
                    continue;
                };
                compare(
                    &grant.profile_id,
                    &target.entity_id,
                    "Proposal",
                    json!({"rowBoundaries": target.row_boundaries, "membershipBoundaries": target.membership_boundaries}),
                    json!({"rowBoundaries": other.row_boundaries, "membershipBoundaries": other.membership_boundaries}),
                );
            }
        }
    }
    details
}

fn access_direction(
    field: &str,
    before: &serde_json::Value,
    after: &serde_json::Value,
) -> AccessChangeDirection {
    use AccessChangeDirection::{Narrowing, ReviewRequired, Widening};
    // Empty membership requirements are omitted from the serialized profile.
    // Compare them as an empty conjunction when the first or last rule changes.
    let empty = serde_json::Value::Array(Vec::new());
    let before = if field == "membershipBoundaries" && before.is_null() {
        &empty
    } else {
        before
    };
    let after = if field == "membershipBoundaries" && after.is_null() {
        &empty
    } else {
        after
    };
    let reverse = matches!(
        field,
        "requiredScopes" | "rowBoundaries" | "membershipBoundaries"
    );
    if let (Some(before), Some(after)) = (before.as_array(), after.as_array()) {
        if matches!(field, "requiredPurposes" | "allowedPurposes") {
            if after.is_empty() {
                return Widening;
            }
            if before.is_empty() {
                return Narrowing;
            }
        }
        if matches!(field, "lookups" | "readPaths") {
            return ReviewRequired;
        }
        let added_only = before.iter().all(|item| after.contains(item));
        let removed_only = after.iter().all(|item| before.contains(item));
        if added_only && removed_only {
            return ReviewRequired;
        }
        if added_only {
            return if reverse { Narrowing } else { Widening };
        }
        if removed_only {
            return if reverse { Widening } else { Narrowing };
        }
    }
    if matches!(field, "allowCount" | "revisionAccess" | "allowDataExport") {
        return if after == &serde_json::Value::Bool(true) {
            Widening
        } else {
            Narrowing
        };
    }
    ReviewRequired
}

fn access_profile_direction(
    baseline: &CompiledRegistry,
    candidate: &CompiledRegistry,
    change: &CompiledRegistryChange,
) -> DiffClassification {
    let (Some(entity_id), Some(profile_id)) = (
        change.target.record_type_id.as_deref(),
        change.target.member_id.as_deref(),
    ) else {
        return DiffClassification::Unsupported;
    };
    let (Some(before), Some(after)) = (
        baseline
            .entities()
            .get(entity_id)
            .and_then(|entity| entity.access_profiles.get(profile_id)),
        candidate
            .entities()
            .get(entity_id)
            .and_then(|entity| entity.access_profiles.get(profile_id)),
    ) else {
        // A mandate grant can carry this target without a Record grant on either side.
        if [baseline, candidate]
            .into_iter()
            .flat_map(|registry| &registry.access().mandate_checks)
            .any(|grant| grant.profile.id == profile_id && grant.sources.contains(entity_id))
        {
            return DiffClassification::AccessChange;
        }
        return DiffClassification::Unsupported;
    };
    if before.readable_fields == after.readable_fields {
        return DiffClassification::AccessChange;
    }
    let mut before_without_disclosure = before.clone();
    before_without_disclosure.readable_fields.clear();
    let mut after_without_disclosure = after.clone();
    after_without_disclosure.readable_fields.clear();
    if !crate::package::access_profile_behavior_eq(
        &before_without_disclosure,
        &after_without_disclosure,
    ) {
        return DiffClassification::AccessChange;
    }
    if before.readable_fields.is_subset(&after.readable_fields) {
        DiffClassification::DisclosureWidening
    } else if after.readable_fields.is_subset(&before.readable_fields) {
        DiffClassification::DisclosureNarrowing
    } else {
        DiffClassification::AccessChange
    }
}

fn classification_direction(
    baseline: &CompiledRegistry,
    candidate: &CompiledRegistry,
    change: &CompiledRegistryChange,
) -> DiffClassification {
    let Some(entity_id) = change.change_target_entity_id() else {
        return DiffClassification::Unsupported;
    };
    let Some(before_entity) = baseline.entities().get(entity_id) else {
        return DiffClassification::Unsupported;
    };
    let Some(after_entity) = candidate.entities().get(entity_id) else {
        return DiffClassification::Unsupported;
    };
    let direction = match change.code {
        CompiledRegistryChangeCode::EntityClassificationChanged => before_entity
            .classification
            .cmp(&after_entity.classification),
        CompiledRegistryChangeCode::FieldClassificationChanged => {
            let Some(field_id) = change.change_target_member_id() else {
                return DiffClassification::Unsupported;
            };
            let Some(before) = before_entity.fields.get(field_id) else {
                return DiffClassification::Unsupported;
            };
            let Some(after) = after_entity.fields.get(field_id) else {
                return DiffClassification::Unsupported;
            };
            before.classification.cmp(&after.classification)
        }
        _ => return DiffClassification::Unsupported,
    };
    match direction {
        // A lower candidate classification expands where the field/entity can
        // be processed and disclosed.
        std::cmp::Ordering::Greater => DiffClassification::DisclosureWidening,
        std::cmp::Ordering::Less => DiffClassification::DisclosureNarrowing,
        std::cmp::Ordering::Equal => DiffClassification::Unsupported,
    }
}

trait ChangeTargetIds {
    fn change_target_entity_id(&self) -> Option<&str>;
    fn change_target_member_id(&self) -> Option<&str>;
}

impl ChangeTargetIds for CompiledRegistryChange {
    fn change_target_entity_id(&self) -> Option<&str> {
        self.target.record_type_id.as_deref()
    }

    fn change_target_member_id(&self) -> Option<&str> {
        self.target.member_id.as_deref()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compiler::{compile_project, module_digest, CompileProfile};
    use crate::contract::{parse_module_json, parse_project_json};
    use crate::package::CompiledRegistryChangeCode;

    const PACKAGE_REVISION: &str =
        "sha256:1111111111111111111111111111111111111111111111111111111111111111";

    #[test]
    fn event_disclosure_classification_and_apply_gate_agree() {
        let extra =
            r#",{"id":"note","type":"string","maximumLength":16,"classification":"internal"}"#;
        let without = compiled("1", "internal", extra, "", "principal");
        let event = |destination: &str, projection: &str| {
            compiled(
                "1",
                "internal",
                extra,
                &format!(
                    r#", "hooks":[{{"id":"notify","phase":"after","trigger":"created","projection":{projection},"handler":{{"type":"url","destinationId":"{destination}"}}}}]"#
                ),
                "principal",
            )
        };
        let before = event("first-destination", r#"["code"]"#);
        let after = event("second-destination", r#"["code"]"#);
        let projected = event("first-destination", r#"["code","note"]"#);
        let presented = compiled(
            "1",
            "internal",
            extra,
            r#", "hooks":[{"id":"notify","label":"A clearer notification","phase":"after","trigger":"created","projection":["code"],"handler":{"type":"url","destinationId":"first-destination"}}]"#,
            "principal",
        );
        let conditioned = compiled(
            "1",
            "internal",
            extra,
            r#", "hooks":[{"id":"notify","phase":"after","trigger":"created","when":{"after":{"field":"code","equals":"active"}},"projection":["code"],"handler":{"type":"url","destinationId":"first-destination"}}]"#,
            "principal",
        );
        assert_class(
            &without,
            &before,
            CompiledRegistryChangeCode::EventAdded,
            DiffClassification::DisclosureWidening,
        );
        assert_class(
            &before,
            &without,
            CompiledRegistryChangeCode::EventRemoved,
            DiffClassification::DisclosureNarrowing,
        );
        for (candidate, field) in [(&after, "destinationId"), (&projected, "projection")] {
            assert_class(
                &before,
                candidate,
                CompiledRegistryChangeCode::EventChanged,
                DiffClassification::AccessChange,
            );
            let diff = classify_registry_diff(&before, candidate, PACKAGE_REVISION);
            let event_change = diff
                .changes
                .iter()
                .find(|change| change.change.code == CompiledRegistryChangeCode::EventChanged)
                .unwrap();
            assert!(event_change
                .access_details
                .iter()
                .any(|detail| detail.field == field
                    && detail.direction == AccessChangeDirection::ReviewRequired));
        }
        assert_ne!(before.revision(), presented.revision());
        assert!(
            classify_registry_diff(&before, &presented, PACKAGE_REVISION)
                .changes
                .iter()
                .all(|change| change.change.code != CompiledRegistryChangeCode::EventChanged),
            "record-hook presentation is retained in package identity without becoming an authority change"
        );
        assert_class(
            &before,
            &conditioned,
            CompiledRegistryChangeCode::EventChanged,
            DiffClassification::AccessChange,
        );
        for (baseline, candidate) in [
            (&without, &before),
            (&before, &without),
            (&before, &after),
            (&before, &projected),
        ] {
            let changes = compiled_registry_change_set(baseline, candidate, PACKAGE_REVISION);
            assert!(
                crate::package::change_set_to_applicable_migration_plan(&changes).is_ok(),
                "event disclosure review does not require reviewed migration SQL"
            );
        }
    }

    #[test]
    fn a_conditional_rule_locks_its_table_when_it_arrives_and_not_when_it_leaves() {
        let with_note = |rule: &str| {
            compiled(
                "1",
                "internal",
                &format!(
                    r#",{{"id":"status","type":"string","maximumLength":16,"classification":"internal"}},{{"id":"note","type":"string","maximumLength":16,"classification":"internal"{rule}}}"#
                ),
                "",
                "principal",
            )
        };
        let without = with_note("");
        for (keyword, [added, changed, removed]) in [
            (
                "requiredWhen",
                [
                    CompiledRegistryChangeCode::FieldRequiredWhenAdded,
                    CompiledRegistryChangeCode::FieldRequiredWhenChanged,
                    CompiledRegistryChangeCode::FieldRequiredWhenRemoved,
                ],
            ),
            (
                "allowedWhen",
                [
                    CompiledRegistryChangeCode::FieldAllowedWhenAdded,
                    CompiledRegistryChangeCode::FieldAllowedWhenChanged,
                    CompiledRegistryChangeCode::FieldAllowedWhenRemoved,
                ],
            ),
        ] {
            let ruled = |value: &str| {
                with_note(&format!(
                    r#","{keyword}":{{"field":"status","equals":"{value}"}}"#
                ))
            };
            let (open, closed) = (ruled("open"), ruled("closed"));
            assert_class(
                &without,
                &open,
                added,
                DiffClassification::LockOrRewriteRisk,
            );
            assert_class(
                &open,
                &closed,
                changed,
                DiffClassification::LockOrRewriteRisk,
            );
            assert_class(
                &open,
                &without,
                removed,
                DiffClassification::CompatibleAdditive,
            );
            assert_class(
                &compiled("1", "internal", "", "", "principal"),
                &open,
                CompiledRegistryChangeCode::FieldAddedOptional,
                DiffClassification::LockOrRewriteRisk,
            );
        }
    }

    #[test]
    fn disclosure_direction_threat_is_enforced_by_exact_classification_order_negative() {
        let internal = compiled("1", "internal", "", "", "principal");
        let public = compiled("1", "public", "", "", "principal");

        let widening = classify_registry_diff(&internal, &public, PACKAGE_REVISION);
        let widening_again = classify_registry_diff(&internal, &public, PACKAGE_REVISION);
        assert_eq!(widening, widening_again, "diff order and bytes are stable");
        assert!(widening.changes.iter().any(|change| {
            change.change.code == CompiledRegistryChangeCode::FieldClassificationChanged
                && change.classification == DiffClassification::DisclosureWidening
        }));

        let narrowing = classify_registry_diff(&public, &internal, PACKAGE_REVISION);
        assert!(narrowing.changes.iter().any(|change| {
            change.change.code == CompiledRegistryChangeCode::FieldClassificationChanged
                && change.classification == DiffClassification::DisclosureNarrowing
        }));
    }

    #[test]
    fn every_supported_diff_class_is_derived_from_an_exact_compiler_change() {
        let baseline = compiled("1", "internal", "", "", "principal");
        let optional = compiled(
            "1",
            "internal",
            r#",{"id":"optional","type":"string","maximumLength":16,"classification":"internal"}"#,
            "",
            "principal",
        );
        assert_class(
            &baseline,
            &optional,
            CompiledRegistryChangeCode::FieldAddedOptional,
            DiffClassification::CompatibleAdditive,
        );

        let required = compiled(
            "1",
            "internal",
            r#",{"id":"required","type":"string","maximumLength":16,"required":true,"classification":"internal"}"#,
            "",
            "principal",
        );
        assert_class(
            &baseline,
            &required,
            CompiledRegistryChangeCode::FieldAddedRequired,
            DiffClassification::DataBackfillRequired,
        );

        let constrained = compiled(
            "1",
            "internal",
            "",
            r#", "constraints":[{"type":"unique","id":"code-unique","fields":["code"]}],"indexes":[{"id":"code-index","fields":["code"]}]"#,
            "principal",
        );
        assert_class(
            &baseline,
            &constrained,
            CompiledRegistryChangeCode::ConstraintAdded,
            DiffClassification::LockOrRewriteRisk,
        );
        assert_class(
            &baseline,
            &constrained,
            CompiledRegistryChangeCode::IndexAdded,
            DiffClassification::LockOrRewriteRisk,
        );

        let short_note = compiled(
            "1",
            "internal",
            r#",{"id":"note","type":"text","maximumLength":80,"classification":"internal"}"#,
            "",
            "principal",
        );
        let long_note = compiled(
            "1",
            "internal",
            r#",{"id":"note","type":"text","maximumLength":200,"classification":"internal"}"#,
            "",
            "principal",
        );
        assert_class(
            &short_note,
            &long_note,
            CompiledRegistryChangeCode::FieldLengthWidened,
            DiffClassification::LockOrRewriteRisk,
        );

        let access = compiled("1", "internal", "", "", "subject");
        assert_class(
            &baseline,
            &access,
            CompiledRegistryChangeCode::AccessProfileChanged,
            DiffClassification::AccessChange,
        );

        assert_class(
            &optional,
            &baseline,
            CompiledRegistryChangeCode::FieldRemoved,
            DiffClassification::DestructiveOrIrreversible,
        );

        let identity_changed = compiled("2", "internal", "", "", "principal");
        assert_class(
            &baseline,
            &identity_changed,
            CompiledRegistryChangeCode::RegistryIdentityChanged,
            DiffClassification::Unsupported,
        );
    }

    #[test]
    fn query_removed_by_snapshot_profile_revocation_is_supported_access_change() {
        let baseline = compiled_temporal_with_profile(r#""list","snapshot""#, "");
        let candidate = compiled_temporal_with_profile(r#""list""#, "");

        let diff = classify_registry_diff(&baseline, &candidate, PACKAGE_REVISION);
        let query_changes = diff
            .changes
            .iter()
            .filter(|change| {
                change.change.code == CompiledRegistryChangeCode::QueryInventoryChanged
            })
            .collect::<Vec<_>>();

        assert!(
            !query_changes.is_empty(),
            "snapshot revocation removes query operations"
        );
        assert!(query_changes
            .iter()
            .all(|change| change.classification == DiffClassification::AccessChange));
        assert!(diff
            .changes
            .iter()
            .all(|change| change.classification != DiffClassification::Unsupported));
    }

    #[test]
    fn query_added_by_snapshot_profile_grant_is_supported_access_change() {
        let baseline = compiled_temporal_with_profile(r#""list""#, "");
        let candidate = compiled_temporal_with_profile(r#""list","snapshot""#, "");

        let diff = classify_registry_diff(&baseline, &candidate, PACKAGE_REVISION);
        let query_changes = diff
            .changes
            .iter()
            .filter(|change| {
                change.change.code == CompiledRegistryChangeCode::QueryInventoryChanged
            })
            .collect::<Vec<_>>();

        assert!(
            !query_changes.is_empty(),
            "snapshot adoption adds query operations"
        );
        assert!(query_changes
            .iter()
            .all(|change| change.classification == DiffClassification::AccessChange));
        assert!(diff
            .changes
            .iter()
            .all(|change| change.classification != DiffClassification::Unsupported));
    }

    #[test]
    fn query_rewrite_from_readable_filterable_delta_is_supported_access_change() {
        let baseline = compiled_temporal_with_profile(r#""list","snapshot""#, "");
        let candidate = compiled_temporal_with_profile_fields(
            r#""list","snapshot""#,
            r#",{"id":"label","type":"string","maximumLength":32,"classification":"internal"}"#,
            r#""readableFields":["subject","valid-from","valid-to","label"],"filterableFields":["subject","valid-from","label"]"#,
            "",
        );

        let diff = classify_registry_diff(&baseline, &candidate, PACKAGE_REVISION);

        assert!(diff.changes.iter().any(|change| {
            change.change.code == CompiledRegistryChangeCode::QueryInventoryChanged
                && change.classification == DiffClassification::AccessChange
        }));
    }

    #[test]
    fn changed_query_shape_without_operation_removal_requires_reviewed_access_change() {
        let baseline = compiled_temporal_with_profile(r#""list","snapshot""#, "");
        let candidate =
            compiled_temporal_with_profile(r#""list","snapshot""#, r#", "allowCount": true"#);

        let diff = classify_registry_diff(&baseline, &candidate, PACKAGE_REVISION);

        assert!(diff.changes.iter().any(|change| {
            change.change.code == CompiledRegistryChangeCode::QueryInventoryChanged
                && change.classification == DiffClassification::AccessChange
        }));
    }

    /// A predecessor packaged by an engine that emitted fewer indexes
    /// recompiles with them under this one. Classifying against the packaged
    /// migration baseline still reports the index the successor plan creates.
    #[cfg(feature = "runtime")]
    #[test]
    fn a_packaged_baseline_without_an_index_reports_the_index_the_plan_adds() {
        let registry = compiled(
            "1",
            "internal",
            "",
            r#", "indexes":[{"id":"code-index","fields":["code"]}]"#,
            "principal",
        );
        let mut packaged = crate::package::CompiledRegistryMigrationBaseline::from_compiled(
            PACKAGE_REVISION,
            &registry,
        );
        for entity in packaged.entities.values_mut() {
            entity.indexes.clear();
        }
        for names in packaged.physical_names.entities.values_mut() {
            names.indexes.clear();
        }

        let recompiled = classify_registry_diff(&registry, &registry, PACKAGE_REVISION);
        assert!(recompiled.changes.is_empty());

        let baseline = registry.with_migration_baseline_schema(&packaged);
        assert_class(
            &baseline,
            &registry,
            CompiledRegistryChangeCode::IndexAdded,
            DiffClassification::LockOrRewriteRisk,
        );
    }

    fn assert_class(
        baseline: &CompiledRegistry,
        candidate: &CompiledRegistry,
        code: CompiledRegistryChangeCode,
        classification: DiffClassification,
    ) {
        let diff = classify_registry_diff(baseline, candidate, PACKAGE_REVISION);
        assert!(diff.changes.iter().any(|change| {
            change.change.code == code && change.classification == classification
        }));
    }

    #[test]
    fn profile_presentation_does_not_hide_readable_field_direction() {
        let extra =
            r#",{"id":"note","type":"string","maximumLength":16,"classification":"internal"}"#;
        let baseline = compiled_temporal_with_profile_fields(
            r#""list""#,
            extra,
            r#""readableFields":["subject","valid-from","valid-to"],"filterableFields":["subject","valid-from"]"#,
            "",
        );
        let candidate = compiled_temporal_with_profile_fields(
            r#""list""#,
            extra,
            r#""readableFields":["subject","valid-from","valid-to","note"],"filterableFields":["subject","valid-from"]"#,
            r#","label":"Reader presentation""#,
        );
        assert_class(
            &baseline,
            &candidate,
            CompiledRegistryChangeCode::AccessProfileChanged,
            DiffClassification::DisclosureWidening,
        );
        assert_class(
            &candidate,
            &baseline,
            CompiledRegistryChangeCode::AccessProfileChanged,
            DiffClassification::DisclosureNarrowing,
        );
    }

    fn compiled_temporal_with_profile(operations: &str, profile_extra: &str) -> CompiledRegistry {
        compiled_temporal_with_profile_fields(
            operations,
            "",
            r#""readableFields":["subject","valid-from","valid-to"],"filterableFields":["subject","valid-from"]"#,
            profile_extra,
        )
    }

    fn compiled_temporal_with_profile_fields(
        operations: &str,
        extra_fields: &str,
        access_fields: &str,
        profile_extra: &str,
    ) -> CompiledRegistry {
        let module_bytes = format!(
            r#"{{"apiVersion":"id.registrystack.org/formats/breg/module/v1","kind":"BRegModule","id":"core","version":"1","recordTypes":{{"membership":{{"primaryDataset":"temporal-registry","route":"memberships","mutationMode":"mutable","fields":[{{"id":"subject","type":"string","maximumLength":64,"required":true,"classification":"internal"}},{{"id":"valid-from","type":"date","required":true,"classification":"internal"}},{{"id":"valid-to","type":"date","classification":"internal"}}{extra_fields}],"temporal":{{"startField":"valid-from","endField":"valid-to"}},"constraints":[{{"id":"membership-window","type":"temporal-non-overlap","scopeFields":["subject"],"startField":"valid-from","endField":"valid-to"}}],"accessProfiles":{{"consumer":{{"requiredScopes":"unrestricted","rowBoundaries":"unrestricted","principalClaim":"principal","operations":[{operations}],{access_fields}{profile_extra}}}}}}}}}}}"#
        );
        let module = parse_module_json(module_bytes.as_bytes()).expect("module parses");
        let digest = module_digest(&module);
        let project_bytes = format!(
            r#"{{"apiVersion":"id.registrystack.org/formats/breg/project/v1","kind":"BRegProject","project":{{"id":"temporal-registry","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://package.example.test","timezone":"UTC"}},"package":{{"sourceRevision":"compiler-source-revision"}},"manifestProjection":{{"accessProfile":"consumer","classificationCeiling":"internal","catalog":{{"baseUrl":"https://package.example.test","title":"Temporal Registry Catalog","publisher":{{"id":"temporal-registry-authority","name":"Package Test Publisher"}}}},"authorities":[{{"id":"temporal-registry-authority","name":"Package Test Publisher"}}],"publicServices":[{{"id":"temporal-registry-service","title":"Temporal Registry Catalog","competentAuthority":"temporal-registry-authority"}}],"datasets":[{{"id":"temporal-registry","title":"Temporal Registry Dataset","owner":"Package Test Publisher","status":"active"}}],"dataServices":[{{"id":"temporal-registry-data-service","title":"Temporal Registry Catalog","endpointUrl":"https://package.example.test","servesDatasets":["temporal-registry"]}}]}},"modules":{{"core":{{"version":"1","digest":"{digest}"}}}}}}"#
        );
        let project = parse_project_json(project_bytes.as_bytes()).expect("project parses");
        compile_project(&project, &[module], CompileProfile::Production).expect("fixture compiles")
    }

    fn compiled(
        version: &str,
        classification: &str,
        extra_fields: &str,
        entity_members: &str,
        principal_claim: &str,
    ) -> CompiledRegistry {
        let module_bytes = format!(
            r#"{{"apiVersion":"id.registrystack.org/formats/breg/module/v1","kind":"BRegModule","id":"core","version":"1","recordTypes":{{"record":{{"primaryDataset":"neutral-registry","route":"records","mutationMode":"create-only","fields":[{{"id":"code","type":"string","maximumLength":16,"classification":"{classification}"}}{extra_fields}],"accessProfiles":{{"reader":{{"requiredScopes":"unrestricted","rowBoundaries":"unrestricted","principalClaim":"{principal_claim}","operations":["get"],"readableFields":["code"]}}}}{entity_members}}}}}}}"#
        );
        let module = parse_module_json(module_bytes.as_bytes()).expect("module parses");
        let digest = module_digest(&module);
        let project_bytes = format!(
            r#"{{"apiVersion":"id.registrystack.org/formats/breg/project/v1","kind":"BRegProject","project":{{"id":"neutral-registry","version":"{version}","defaultLanguage":"en","canonicalBaseIri":"https://package.example.test"}},"package":{{"sourceRevision":"compiler-source-revision"}},"manifestProjection":{{"accessProfile":"reader","classificationCeiling":"restricted","catalog":{{"baseUrl":"https://package.example.test","title":"Neutral Registry Catalog","publisher":{{"id":"neutral-registry-authority","name":"Package Test Publisher"}}}},"authorities":[{{"id":"neutral-registry-authority","name":"Package Test Publisher"}}],"publicServices":[{{"id":"neutral-registry-service","title":"Neutral Registry Catalog","competentAuthority":"neutral-registry-authority"}}],"datasets":[{{"id":"neutral-registry","title":"Neutral Registry Dataset","owner":"Package Test Publisher","status":"active"}}],"dataServices":[{{"id":"neutral-registry-data-service","title":"Neutral Registry Catalog","endpointUrl":"https://package.example.test","servesDatasets":["neutral-registry"]}}]}},"modules":{{"core":{{"version":"1","digest":"{digest}"}}}}}}"#
        );
        let project = parse_project_json(project_bytes.as_bytes()).expect("project parses");
        compile_project(&project, &[module], CompileProfile::Production).expect("fixture compiles")
    }
}
