// SPDX-License-Identifier: Apache-2.0

use registry_breg::contract::{
    AccessProfileSource, AccessRequirementsSource, ActionPermissionSource,
    ActionTargetPermissionSource, EntityPermissionSource, ProposalTargetPermissionSource,
};
use serde::de::DeserializeOwned;
use serde_json::{json, Value};

/// An authored grant states its row reach: `unrestricted`, or at least one
/// boundary. Nothing written, `null`, and an empty list are all refused.
fn requires_explicit_rows<T: DeserializeOwned>(mut value: Value) {
    assert!(serde_json::from_value::<T>(value.clone()).is_err());
    value["rowBoundaries"] = Value::Null;
    assert!(serde_json::from_value::<T>(value.clone()).is_err());
    value["rowBoundaries"] = json!([]);
    assert!(serde_json::from_value::<T>(value.clone()).is_err());
    value["rowBoundaries"] = json!("unrestricted");
    assert!(serde_json::from_value::<T>(value.clone()).is_ok());
    value["rowBoundaries"] = json!([
        {"field":"district", "claim":"districts", "operator":"in"}
    ]);
    assert!(serde_json::from_value::<T>(value).is_ok());
}

/// The compiled form carries the row reach as a list, empty when the grant
/// reaches every row, and still refuses a grant that carries none.
fn carries_compiled_rows<T: DeserializeOwned>(mut value: Value) {
    assert!(serde_json::from_value::<T>(value.clone()).is_err());
    value["rowBoundaries"] = Value::Null;
    assert!(serde_json::from_value::<T>(value.clone()).is_err());
    value["rowBoundaries"] = json!([]);
    assert!(serde_json::from_value::<T>(value.clone()).is_ok());
    value["rowBoundaries"] = json!([
        {"field":"district", "claim":"districts", "operator":"in"}
    ]);
    assert!(serde_json::from_value::<T>(value).is_ok());
}

#[test]
fn every_row_bearing_grant_requires_an_explicit_declaration() {
    requires_explicit_rows::<EntityPermissionSource>(json!({
        "recordType":"record", "operations":["get"]
    }));
    requires_explicit_rows::<ActionTargetPermissionSource>(json!({"recordType":"record"}));
    requires_explicit_rows::<ProposalTargetPermissionSource>(json!({"recordType":"record"}));
}

#[test]
fn invocation_and_mandatory_requirements_do_not_invent_row_grants() {
    let mut invocation = json!({
        "action":"register", "operations":["invoke"],
        "targets":[{"recordType":"record", "rowBoundaries":"unrestricted"}]
    });
    let action: ActionPermissionSource = serde_json::from_value(invocation.clone())
        .expect("invocation declares rows only at its targets");
    assert_eq!(action.targets.len(), 1);
    invocation["rowBoundaries"] = json!("unrestricted");
    assert!(serde_json::from_value::<ActionPermissionSource>(invocation).is_err());
    let floor: AccessRequirementsSource = serde_json::from_value(json!({
        "requiredScopes":["registry:read"]
    }))
    .expect("requirements constrain grants and do not grant rows");
    assert!(floor.row_boundaries.is_empty());
}

#[test]
fn membership_preserves_explicit_row_declarations_and_round_trips() {
    let entry = json!([{"field":"organization", "membership":"membership"}]);
    let mut grant = json!({"recordType":"record", "operations":["get"]});
    requires_explicit_rows::<EntityPermissionSource>(grant.clone());
    grant["rowBoundaries"] = entry.clone();
    grant["readableFields"] = json!({"upToClassification":"restricted"});
    let readable_fields = grant["readableFields"].clone();
    let parsed: EntityPermissionSource = serde_json::from_value(grant).unwrap();
    assert_eq!(parsed.membership_row_boundaries.len(), 1);
    let written = serde_json::to_value(parsed).unwrap();
    assert_eq!(written["rowBoundaries"], entry);
    assert_eq!(written["readableFields"], readable_fields);

    carries_compiled_rows::<AccessProfileSource>(json!({
        "id":"member", "principalClaim":"sub", "operations":["get"],
        "membershipBoundaries": [{
            "field":"organization", "membershipRecordType":"membership",
            "membershipKeyField":"organization", "principalField":"principal", "activeField":"active"
        }]
    }));
}
