// SPDX-License-Identifier: Apache-2.0

use registry_flow::{Deployment, Error, InstalledPlan, Plan};
use registry_flow_core::Stimulus;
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
        schedules: BTreeMap::new(),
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
    let checked = plan.execution().unwrap();
    let start = checked
        .begin("run", "quote", &json!({"level":3}), 0)
        .unwrap();
    let change = checked.decide(&start, 0, Stimulus::Wake).unwrap();
    assert!(change.intents.is_empty());
    assert_eq!(change.state.progress.end.as_deref(), Some("quoted"));
    assert_eq!(change.state.progress.output, json!({"band":"higher"}));
}

#[test]
fn an_offline_provider_contract_alone_cannot_activate_a_permit() {
    let dir = tempfile::tempdir().unwrap();
    let pkg = dir.path().join("package");
    let source = registry_flow_core::load("../../products/flow/examples/permit").unwrap();
    let digest = source.build(&pkg).unwrap();
    assert!(InstalledPlan::verify(&pkg, &digest, installation()).is_err());
}

#[test]
fn office_answers_cannot_supply_a_permit_approval() {
    use registry_flow::{Binding, Kind};
    use registry_flow_core::{Activity, Protection};
    for (name, expected) in [
        ("examples/permit", Kind::Review),
        ("starters/office", Kind::Answer),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let package = dir.path().join("package");
        let project = registry_flow_core::load(format!("../../products/flow/{name}")).unwrap();
        let digest = project.build(&package).unwrap();
        let p = &project.plan;
        let mut deployment = installation();
        deployment.roles=serde_json::from_value(json!({
            "permit-worker":{"actorKind":"service","accessProfiles":{"register":["permit_review","permit_issuer"],"offices":["producer"]}},
            "inspection-worker":{"actorKind":"service","accessProfiles":{"offices":["producer"]}},
            "officer":{"actorKind":"human","accessProfiles":{"flow":["intake"]}}
        })).unwrap();
        deployment.providers = p
            .contracts
            .iter()
            .map(|(alias, provider)| (provider.provider.clone(), p.provider_digests[alias].clone()))
            .collect();
        let mut human = None;
        for process in p.processes.values() {
            if expected == Kind::Review {
                deployment
                    .event_sources
                    .insert(process.id.clone(), "events".into());
            }
            for step in process.steps.values() {
                let Some(op) = p.operation(step) else {
                    continue;
                };
                let kind = match op.activity {
                    Activity::ReadRecord => Kind::Read,
                    Activity::RunRegistryAction => Kind::Exclusive,
                    Activity::RequestDecision | Activity::AskAnOffice => {
                        human = Some(step.reference.clone());
                        expected
                    }
                    _ => panic!("unexpected activity"),
                };
                let policy = &op.recovery;
                deployment.bindings.insert(
                    step.reference.clone(),
                    Binding {
                        destination: "installed".into(),
                        audience: "service".into(),
                        role: process
                            .definition
                            .as_service
                            .as_ref()
                            .unwrap()
                            .role
                            .to_string(),
                        kind,
                        owner_expiry: op.enforces_expiry,
                        maximum_attempts: policy.maximum_attempts.get().try_into().unwrap(),
                        retry_delay_seconds: policy.retry_delay_seconds.get().into(),
                        attempt_timeout_milliseconds: 3000,
                        recovery_seconds: policy.window_seconds.get().into(),
                        receipt_seconds: policy.evidence_seconds.get().into(),
                        business_uniqueness: policy.protection == Protection::BusinessKey,
                    },
                );
            }
        }
        let operation = human.unwrap();
        let mut wrong = deployment.clone();
        wrong.bindings.get_mut(&operation).unwrap().kind = if expected == Kind::Review {
            Kind::Answer
        } else {
            Kind::Review
        };
        assert!(
            InstalledPlan::verify(&package, &digest, wrong).is_err(),
            "reversed {name} binding must fail"
        );
        let installed = InstalledPlan::verify(&package, &digest, deployment).unwrap();
        assert!(installed.package().bindings[&operation].kind == expected);
    }
}

#[test]
fn product_host_can_use_the_single_verified_configuration() {
    fn takes_plan(_: fn(&InstalledPlan) -> &registry_flow_core::Plan) {}
    fn takes_roles(_: fn(&registry_flow::runtime::Runtime) -> &ServiceRoles) {}
    takes_plan(InstalledPlan::checked);
    takes_roles(registry_flow::runtime::Runtime::service_roles);
    let _ = registry_flow::cli::run_loaded;
}

mod support;

#[test]
fn two_subscribers_for_the_same_installed_target_are_rejected() {
    support::permit("1", "event_permits", "permit_issue", "register").unwrap();
    support::permit("2", "event_permits", "replacement", "renamed").unwrap();
    // The check names both flows, so no package can be built from them.
    let refused = support::permit_project("1", "event_permits", "permit_issue", "register", true)
        .err()
        .unwrap();
    let [found] = &refused[..] else {
        panic!("{refused:?}")
    };
    assert_eq!(found.code, "flow.exclusive.owner");
    for flow in ["\"permit_issue\"", "\"competing\""] {
        assert!(found.message.contains(flow), "{found:?}");
    }
}

#[test]
fn two_projections_of_one_action_share_ownership_but_not_their_business_keys() {
    use registry_flow::{Binding, Kind};
    let project = registry_flow_core::load("../../products/flow/examples/inventory").unwrap();
    let dir = tempfile::tempdir().unwrap();
    let package = dir.path().join("package");
    let digest = project.build(&package).unwrap();
    let mut site = installation();
    site.roles=serde_json::from_value(json!({
        "counter-intake":{"actorKind":"service","accessProfiles":{"flow":["intake"]}},
        "inventory-worker":{"actorKind":"service","accessProfiles":{"breg":["inventory_read","inventory_write"]}}
    })).unwrap();
    site.providers = project
        .plan
        .contracts
        .iter()
        .map(|(alias, provider)| {
            (
                provider.provider.clone(),
                project.plan.provider_digests[alias].clone(),
            )
        })
        .collect();
    for (name, kind) in [("read", Kind::Read), ("action", Kind::Exclusive)] {
        site.bindings.insert(
            format!("register.{name}"),
            Binding {
                destination: "breg.inventory".into(),
                audience: "inventory".into(),
                role: "inventory-worker".into(),
                kind,
                owner_expiry: false,
                maximum_attempts: 4,
                retry_delay_seconds: 3,
                attempt_timeout_milliseconds: 3000,
                recovery_seconds: 3600,
                receipt_seconds: 86400,
                business_uniqueness: kind == Kind::Exclusive,
            },
        );
    }
    let installed = InstalledPlan::verify(&package, &digest, site).unwrap();
    assert_eq!(
        installed
            .exclusive_targets()
            .iter()
            .filter(|target| target.action == "create_slot")
            .count(),
        1
    );
    let sample: serde_json::Value = serde_json::from_slice(include_bytes!(
        "../../../products/flow/examples/inventory/examples/transfer.json"
    ))
    .unwrap();
    let checked = installed.execution().unwrap();
    let start = checked
        .begin("run", "transfer", &sample["input"], 0)
        .unwrap();
    let mut change = checked.decide(&start, 0, Stimulus::Wake).unwrap();
    let mut keys = std::collections::BTreeSet::new();
    let reserved = installed
        .subsequent_business_keys("transfer", "origin", &sample["input"])
        .unwrap();
    assert_eq!(reserved.len(), 1);
    assert!(installed
        .subsequent_business_keys("transfer", "destination", &sample["input"])
        .unwrap()
        .is_empty());
    for (index, step) in ["origin", "destination"].into_iter().enumerate() {
        let [intent] = change.intents.as_slice() else {
            panic!("missing dispatch")
        };
        assert_eq!(intent.call.step, step);
        let value = &intent.call.values["businessId"];
        let bytes = registry_platform_canonical_json::canonicalize_json(value).unwrap();
        let key =
            registry_platform_dispatch::idempotency_key(b"registry-flow-canonical-v1", &[&bytes]);
        if step == "destination" {
            assert_eq!(reserved[0], (step.into(), key.clone()));
        }
        assert!(keys.insert(key));
        let event = &sample["events"][index];
        assert_eq!(event["step"], step);
        change = checked
            .decide(
                &change.state,
                0,
                Stimulus::Verified {
                    key: intent.occurrence.key().unwrap(),
                    output: event["response"].clone(),
                    receipt: format!("receipt-{step}"),
                },
            )
            .unwrap();
    }
}

#[test]
fn the_calendar_and_the_service_grant_are_both_required() {
    use registry_flow::{Binding, Kind};
    let project =
        registry_flow_core::load("../registry-flow-core/tests/fixtures/calendar-start").unwrap();
    let dir = tempfile::tempdir().unwrap();
    let pkg = dir.path().join("package");
    let digest = project.build(&pkg).unwrap();
    let mut deployment = installation();
    deployment.roles = serde_json::from_value(json!({
        "clerk":{"actorKind":"service","accessProfiles":{"flow":["intake"]}},
        "licence-reader":{"actorKind":"service","accessProfiles":{"register":["read"]}}
    }))
    .unwrap();
    deployment.providers.insert(
        "breg.licences".into(),
        project.plan.provider_digests["register"].clone(),
    );
    deployment.bindings.insert(
        "register.read".into(),
        Binding {
            destination: "installed".into(),
            audience: "service".into(),
            role: "licence-reader".into(),
            kind: Kind::Read,
            owner_expiry: false,
            maximum_attempts: 2,
            retry_delay_seconds: 1,
            attempt_timeout_milliseconds: 3000,
            recovery_seconds: 60,
            receipt_seconds: 3600,
            business_uniqueness: false,
        },
    );
    let prior = serde_json::to_value(&deployment).unwrap();
    assert!(prior.get("schedules").is_none());
    assert!(InstalledPlan::verify(&pkg, &digest, deployment.clone()).is_err());
    let mut revisions = std::collections::BTreeSet::new();
    for state in ["enabled", "paused", "retired"] {
        let mut installed = prior.clone();
        installed["schedules"] = json!({"due_licences":state});
        let d: Deployment = serde_json::from_value(installed).unwrap();
        let plan = InstalledPlan::verify(&pkg, &digest, d).unwrap();
        assert!(plan.authorize("weekly_check", "clerk").is_err());
        assert!(plan.authorize("weekly_check", "licence-reader").is_err());
        plan.authorize("manual", "clerk").unwrap();
        assert!(revisions.insert(plan.package().binding_revision().unwrap()));
    }
}
