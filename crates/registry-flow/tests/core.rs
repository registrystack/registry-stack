// SPDX-License-Identifier: Apache-2.0

use registry_flow::{Advance, Deployment, Error, InstalledPlan, Plan};
use registry_platform_config::service_roles::ServiceRoles;
use serde_json::json;
use std::collections::BTreeMap;

fn installation() -> Deployment {
    let roles: ServiceRoles = serde_json::from_value(json!({"counter-intake":{
        "actorKind":"service", "accessProfiles":{"flow":["intake"]}
    }}))
    .unwrap();
    Deployment {
        institution: "town".into(),
        policy_revision: "approved".into(),
        roles,
        bindings: BTreeMap::new(),
        providers: BTreeMap::new(),
        event_sources: BTreeMap::new(),
    }
}

#[test]
fn quote_uses_the_approved_native_plan_and_role() {
    let dir = tempfile::tempdir().unwrap();
    let pkg = dir.path().join("package");
    let source = registry_flow_core::load("../../products/flow/examples/quote").unwrap();
    let digest = source.build(&pkg).unwrap();
    assert!(InstalledPlan::verify(&pkg, "tampered", installation()).is_err());
    let mut bad = installation();
    bad.roles.clear();
    assert!(InstalledPlan::verify(&pkg, &digest, bad).is_err());
    let plan = InstalledPlan::verify(&pkg, &digest, installation()).unwrap();
    plan.authorize("quote", "counter-intake").unwrap();
    assert!(matches!(
        plan.authorize("quote", "replaced"),
        Err(Error::Denied)
    ));
    assert!(plan
        .validate_admission("quote", "counter-intake", &json!({"level":"3"}))
        .is_err());
    match plan
        .advance("quote", &json!({"level":3}), &BTreeMap::new())
        .unwrap()
    {
        Advance::End { outcome, output } => {
            assert_eq!(outcome, "quoted");
            assert_eq!(output, json!({"band":"higher"}));
        }
        _ => panic!("quote should not dispatch"),
    }
}

#[test]
fn an_offline_provider_contract_alone_cannot_activate_a_permit() {
    let dir = tempfile::tempdir().unwrap();
    let pkg = dir.path().join("package");
    let source = registry_flow_core::load("../../products/flow/examples/permit").unwrap();
    let digest = source.build(&pkg).unwrap();
    assert!(InstalledPlan::verify(&pkg, &digest, installation()).is_err());
}
