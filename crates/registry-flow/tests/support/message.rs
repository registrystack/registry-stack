// SPDX-License-Identifier: Apache-2.0
//! One checked delivery contract, with a second occurrence for the cancellation cases.
use registry_flow::{Binding, Deployment, InstalledPlan, Kind};
use serde_json::{json, Value};
use std::collections::BTreeMap;

#[path = "../../../registry-flow-core/tests/support/recovery.rs"]
mod recovery;

pub fn install(version: &str, twice: bool) -> InstalledPlan {
    let mut files = recovery::project(false);
    let manifest = files.get_mut("flow.yaml").unwrap();
    *manifest = std::str::from_utf8(manifest)
        .unwrap()
        .replace("version: \"1\"", &format!("version: \"{version}\""))
        .into_bytes();
    let (retry, window, receipt) = if twice {
        (1, 8, 60)
    } else {
        (86400, 2592000, 2592000)
    };
    let mut source: Value = serde_json::from_slice(&files[recovery::PROVIDER]).unwrap();
    let address = json!({"type":"string","basis":"confirmed","maximumLength":254});
    source["requests"]["submit"]["fields"]["to"] = address.clone();
    let op = &mut source["operations"]["check"][0];
    op["inputs"]["to"] = address;
    op["origins"]["to"] = json!({"start":true,"group":"filing","field":"to"});
    op["activity"] = json!("send-message");
    op["decision"] = json!("none");
    op["settings"] = json!({"sender":"office","template":"ready","version":"1","locale":"en","evidence":"delivered"});
    op.as_object_mut().unwrap().remove("outputs");
    op["recovery"] = json!({"method":"lookup","settlement":"by-key","protection":if twice {"none"} else {"business-key"},
        "maximumAttempts":1,"retryDelaySeconds":retry,"reconciliationIntervalSeconds":1,"windowSeconds":window,"evidenceSeconds":receipt});
    files.insert(
        recovery::PROVIDER.into(),
        serde_json::to_vec(&source).unwrap(),
    );

    let xml = files.get_mut("processes/accept.bpmn").unwrap();
    let mut process = std::str::from_utf8(xml).unwrap().to_owned();
    let send =
        &process[process.find("<serviceTask").unwrap()..process.find("<sequenceFlow").unwrap()];
    let task=send.replace(r#"ref="office.check">"#,r#"ref="office.check" sender="office" template="ready" version="1" locale="en" evidence="delivered"><flow:input name="to" from="start.to"/>"#);
    let mut routes = String::new();
    for (step, success) in [("first", "send"), ("send", "assess")] {
        if !twice && step == "first" {
            continue;
        }
        routes += &task.replace("question", step);
        routes += &format!(
            r#"<exclusiveGateway id="{step}_report"/>
        <sequenceFlow id="{step}_done" sourceRef="{step}" targetRef="{step}_report"/>"#
        );
        for code in [
            "delivered",
            "delivery-expired",
            "failed",
            "cancelled",
            "no-recipient",
        ] {
            let end = format!("{step}_{code}");
            let target = if code == "delivered" {
                success
            } else {
                routes += &format!(r#"<endEvent id="{end}"/>"#);
                &end
            };
            routes += &format!(
                r#"<sequenceFlow id="to_{end}" sourceRef="{step}_report" targetRef="{target}">
                <conditionExpression xsi:type="bpmn:tFormalExpression">{step}.status = "{code}"</conditionExpression>
            </sequenceFlow>"#
            );
        }
    }
    process = process
        .replace(send, &routes)
        .replace(
            r#"<sequenceFlow id="done" sourceRef="question" targetRef="assess"/>"#,
            "",
        )
        .replace("question", if twice { "first" } else { "send" });
    *xml = process.into_bytes();
    let project = registry_flow_core::load_sources(files).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("approved");
    let digest = project.build(&path).unwrap();
    let binding = Binding {
        role: "worker".into(),
        destination: "local-office".into(),
        audience: "desk".into(),
        kind: Kind::Notification,
        owner_expiry: false,
        business_uniqueness: !twice,
        maximum_attempts: 1,
        retry_delay_seconds: retry,
        attempt_timeout_milliseconds: 1000,
        recovery_seconds: window,
        receipt_seconds: receipt,
    };
    let p = &project.plan;
    let deployment = Deployment {
        roles: serde_json::from_value(
            json!({"worker":{"actorKind":"service","accessProfiles":{"desk":["check"]}},
            "intake":{"actorKind":"service","accessProfiles":{"flow":["intake"]}}}),
        )
        .unwrap(),
        institution: "test".into(),
        policy_revision: version.into(),
        schedules: BTreeMap::new(),
        event_sources: BTreeMap::new(),
        bindings: BTreeMap::from([("office.check".into(), binding)]),
        providers: p
            .contracts
            .iter()
            .map(|(alias, c)| (c.provider.clone(), p.provider_digests[alias].clone()))
            .collect(),
    };
    InstalledPlan::verify(&path, &digest, deployment).unwrap()
}
