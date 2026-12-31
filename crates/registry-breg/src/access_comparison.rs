// SPDX-License-Identifier: Apache-2.0
//! Pure access comparison shared by the package diff and offline authoring.
//! No file reads, runtime or package construction are needed for this projection.

use crate::contract::AccessProfileSource;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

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

/// Classify changes to one compiled record profile. The old profile determines
/// whether a widening would change the scope of an existing consent.
pub fn compare_profile(
    before: Option<&AccessProfileSource>,
    after: Option<&AccessProfileSource>,
) -> Vec<AccessChangeDetail> {
    if before.is_none() && after.is_none() {
        return vec![];
    }
    let gated = before.is_some_and(|profile| !profile.require_consent.is_empty());
    compare_fields(json!(before), json!(after), gated, false)
}

const CLIENT_ADDED: &str = "a new client extends every existing consent given to this organization, and to every group it belongs to, onto the new client";
const GROUP_MEMBERS_CHANGED: &str = "changing a group's members changes who holds every existing consent given to the group; prefer a new group id with a new notice clause";
const MAX_DURATION_RAISED: &str =
    "raising maximumDurationDays makes existing gives last longer than the notice said";
pub(crate) const CODE_REMOVED: &str = "consent vocabulary codes are append-only; retire the code instead (an organization with no clients, or an id in retiredConsentScopes), since the migration also fails against existing rows that carry it";

/// Pair declarations by stable id. A changed order alone grants no access.
fn changed<'a, T: PartialEq + 'a>(
    before: impl Iterator<Item = (&'a str, &'a T)>,
    after: impl Iterator<Item = (&'a str, &'a T)>,
) -> impl Iterator<Item = (Option<&'a T>, Option<&'a T>)> {
    let mut pairs = std::collections::BTreeMap::new();
    for (id, value) in before {
        pairs.insert(id, (Some(value), None));
    }
    for (id, value) in after {
        pairs.entry(id).or_default().1 = Some(value);
    }
    pairs.into_values().filter(|(old, new)| old != new)
}

/// Compare recipient declarations and consent records with the same guards as
/// the package diff. The values in each detail are for the owner, not for display.
pub fn compare_consent<'a>(
    before: &'a crate::CompiledRegistry,
    after: &'a crate::CompiledRegistry,
) -> impl Iterator<Item = AccessChangeDetail> + 'a {
    let organizations = |r: &'a crate::CompiledRegistry| {
        r.recipients()
            .organizations
            .iter()
            .map(|org| (org.id.as_str(), org))
    };
    let groups = |r: &'a crate::CompiledRegistry| {
        r.recipients()
            .groups
            .iter()
            .map(|group| (group.id.as_str(), group))
    };
    let records = |r: &'a crate::CompiledRegistry| {
        r.entities()
            .iter()
            .filter_map(|(id, entity)| Some((id.as_str(), entity.consent_record.as_ref()?)))
    };
    changed(organizations(before), organizations(after))
        .flat_map(|(old, new)| recipient_changes("organization", json!(old), json!(new)))
        .chain(
            changed(groups(before), groups(after))
                .flat_map(|(old, new)| recipient_changes("group", json!(old), json!(new))),
        )
        .chain(
            changed(records(before), records(after))
                .flat_map(|(old, new)| consent_record_details(old, new)),
        )
}

pub(crate) fn recipient_changes(
    field: &str,
    before: Value,
    after: Value,
) -> Vec<AccessChangeDetail> {
    use AccessChangeDirection::{Narrowing, ReviewRequired};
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
    // The runtime resolves membership by containment. A new list order
    // alone neither removes a client nor transfers existing consent.
    fn ids(list: &Value) -> std::collections::BTreeSet<&str> {
        list.as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect()
    }
    let key = if field == "organization" {
        "clients"
    } else {
        "members"
    };
    let previous = ids(&before[key]);
    let current = ids(&after[key]);
    let mut details = object_details(&before, &after, |field, _, _| match field {
        "clients" if !current.is_subset(&previous) => (ReviewRequired, Some(CLIENT_ADDED)),
        "clients" => (Narrowing, None),
        "members" => (ReviewRequired, Some(GROUP_MEMBERS_CHANGED)),
        _ => (ReviewRequired, None),
    });
    if previous == current {
        details.retain(|detail| detail.field != key);
    }
    details
}

pub(crate) fn consent_record_details(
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

pub(crate) fn compare_fields(
    before: Value,
    after: Value,
    gated: bool,
    event: bool,
) -> Vec<AccessChangeDetail> {
    if before.is_null() || after.is_null() {
        return vec![AccessChangeDetail {
            field: "profileOrRequirements".into(),
            direction: AccessChangeDirection::ReviewRequired,
            before,
            after,
            reason: None,
        }];
    }
    object_details(&before, &after, |field, left, right| {
        let direction = if event {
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
/// Whether `after` holds an item `before` lacks, reading an omitted list as empty.
pub(crate) fn adds_items(before: &serde_json::Value, after: &serde_json::Value) -> bool {
    let before = before.as_array().map(Vec::as_slice).unwrap_or_default();
    after
        .as_array()
        .is_some_and(|after| after.iter().any(|item| !before.contains(item)))
}

/// One detail per changed key of two serialized objects, each with its guard.
pub(crate) fn object_details(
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

pub(crate) fn access_direction(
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
