// SPDX-License-Identifier: Apache-2.0
//! Use the maintained, timed permit plan. Only the installed fault-test
//! receiver, evidence and its short retry delays are local to the test.

use registry_flow::{Binding, Deployment, InstalledPlan, Kind, Result};
use registry_flow_core::{load, load_sources, Activity, Diagnostic, Plan, Project, Protection};
use serde_json::json;
use std::collections::BTreeMap;

pub fn permit(version: &str, project: &str, trigger: &str, alias: &str) -> Result<InstalledPlan> {
    let project = permit_project(version, project, trigger, alias, false).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let pkg = dir.path().join("package");
    let digest = project.build(&pkg).unwrap();
    InstalledPlan::verify(&pkg, &digest, deployment(&project.plan))
}

/// With `overlap`, a second flow uses the same register action.
pub fn permit_project(
    version: &str,
    project: &str,
    trigger: &str,
    alias: &str,
    overlap: bool,
) -> std::result::Result<Project, Vec<Diagnostic>> {
    let timed = std::path::Path::new("../../products/flow/examples/permit-timed");
    let mut sources = load("../../products/flow/examples/permit")
        .unwrap()
        .sources()
        .clone();
    for dir in ["processes", "examples"] {
        for entry in std::fs::read_dir(timed.join(dir)).unwrap() {
            let path = entry.unwrap().path();
            sources.insert(
                path.strip_prefix(timed)
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .to_owned(),
                std::fs::read(&path).unwrap(),
            );
        }
    }
    // Only this fault receiver supplies the deadline capability. The
    // bundled offline export must continue to fail installation unchanged.
    let office = sources
        .get_mut("contracts/providers/casework.municipal.json")
        .unwrap();
    let mut test_policy: serde_json::Value = serde_json::from_slice(office).unwrap();
    test_policy["operations"]["review"][0]["enforcesExpiry"] = json!(true);
    *office = serde_json::to_vec_pretty(&test_policy).unwrap();
    let mut files = BTreeMap::new();
    for (path, bytes) in &sources {
        let mut text = String::from_utf8(bytes.clone()).unwrap();
        if path == "flow.yaml" {
            text = text
                .replace("event_permits", project)
                .replace("version: \"1\"", &format!("version: \"{version}\""))
                .replace("[register, offices]", &format!("[{alias}, offices]"))
                .replace("  register:", &format!("  {alias}:"));
            if overlap {
                text=text.replace("decisions:",&format!("  competing:\n    file: processes/competing.bpmn\n    asService: {{role: permit-worker, products: [{alias}, offices]}}\ndecisions:"));
            }
        }
        if path.starts_with("contracts/") {
            text = text.replace("\"retryDelaySeconds\": 5", "\"retryDelaySeconds\": 1");
        }
        text = text.replace("register.", &format!("{alias}."));
        if overlap && (path.starts_with("examples/") || path == "processes/issue.bpmn") {
            let extra = if path.starts_with("examples/") {
                path.replace("examples/", "examples/other-")
            } else {
                "processes/competing.bpmn".to_owned()
            };
            files.insert(
                extra,
                text.replace("permit_issue", "competing").into_bytes(),
            );
        }
        files.insert(
            path.clone(),
            text.replace("permit_issue", trigger).into_bytes(),
        );
    }
    load_sources(files)
}

/// A test installation that approves every flow and operation of this plan.
pub fn deployment(p: &Plan) -> Deployment {
    let roles=serde_json::from_value(json!({"permit-worker":{
        "actorKind":"service","accessProfiles":{"breg":["permit_review","permit_issuer"],"casework":["producer"]}
    }})).unwrap();
    let mut deployment = Deployment {
        institution: "test".into(),
        roles,
        policy_revision: "test-auth".into(),
        bindings: BTreeMap::new(),
        providers: p
            .contracts
            .iter()
            .map(|(alias, provider)| (provider.provider.clone(), p.provider_digests[alias].clone()))
            .collect(),
        schedules: BTreeMap::new(),
        event_sources: BTreeMap::new(),
    };
    for process in p.processes.values() {
        deployment
            .event_sources
            .insert(process.id.clone(), "test-source".into());
        for step in process.steps.values() {
            let Some(op) = p.operation(step) else {
                continue;
            };
            let policy = &op.recovery;
            deployment.bindings.insert(
                step.reference.clone(),
                Binding {
                    destination: "test-office".into(),
                    audience: "fixture".into(),
                    role: "permit-worker".into(),
                    kind: match op.activity {
                        Activity::ReadRecord => Kind::Read,
                        Activity::RequestDecision => Kind::Review,
                        Activity::RunRegistryAction => Kind::Exclusive,
                        _ => panic!("unexpected operation"),
                    },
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
    deployment
}
