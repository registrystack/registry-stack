// SPDX-License-Identifier: Apache-2.0
//! Exercise the call actually emitted by the checked notification project.

use registry_flow::{Binding, Invocation, Kind, Mode, Observation, Owner, Package};
use registry_flow_host::{NotificationInstallation, ProductOwner};
use registry_platform_httputil::client::StaticToken;
use serde_json::{json, Value};
use std::{collections::BTreeMap, path::Path, sync::Arc};
use uuid::Uuid;

fn setup(port: u16) -> (ProductOwner, Invocation) {
    let project = registry_flow_core::load(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../products/flow/examples/notify"),
    )
    .unwrap();
    let input = json!({"eventId":"change-42", "recordRef":"resident-7"});
    let progress = project
        .plan
        .advance("notify", &input, &BTreeMap::new())
        .unwrap();
    let call = progress.next.unwrap();
    let business = project.plan.invocation("notify", &call).unwrap();
    let binding = Binding {
        destination: "partner.local_office".into(),
        audience: "urn:example:office".into(),
        role: "address-notifier".into(),
        kind: Kind::Notification,
        owner_expiry: false,
        maximum_attempts: 3,
        retry_delay_seconds: 5,
        attempt_timeout_milliseconds: 2000,
        recovery_seconds: 3600,
        receipt_seconds: 86400,
        business_uniqueness: true,
    };
    let package = Package {
        institution: "city".into(),
        project: "address_change".into(),
        version: "1".into(),
        package_digest: project.digest().unwrap(),
        bytes: vec![],
        bindings: BTreeMap::from([(call.operation.clone(), binding.clone())]),
    };
    let revision = package.binding_revision().unwrap();
    let request = Invocation {
        run: Uuid::new_v4(),
        step: call.step,
        operation: call.operation.clone(),
        operation_key: "request-42".into(),
        destination: binding.destination,
        audience: binding.audience,
        service_role: binding.role,
        binding_revision: revision.clone(),
        call: business,
        protected: json!({"steps":{}}),
        deadline_seconds: None,
    };
    let mut owner = ProductOwner::new(&package, &revision).unwrap();
    let installation = NotificationInstallation {
        endpoint: format!("http://127.0.0.1:{port}").parse().unwrap(),
        destination: "partner.local_office".into(),
        version: 1,
        business_uniqueness: true,
        token: Arc::new(StaticToken::new("local-test-only").unwrap()),
    };
    owner
        .install_notification(&call.operation, installation)
        .unwrap();
    owner.validate().unwrap();
    (owner, request)
}

#[tokio::test]
async fn refuses_cross_binding_before_using_a_credential() {
    let (owner, request) = setup(4001);
    assert!(owner.permits(&request).await);
    let mut changes = vec![];
    for field in [
        "audience",
        "operation",
        "destination",
        "serviceRole",
        "bindingRevision",
        "step",
    ] {
        let mut changed = serde_json::to_value(&request).unwrap();
        changed[field] = json!("elsewhere");
        changes.push(serde_json::from_value(changed).unwrap());
    }
    let mut extra = request.clone();
    extra.call["values"]["street"] = json!("disallowed");
    changes.push(extra);
    for other in changes {
        assert!(!owner.permits(&other).await);
        assert!(owner.prepare(&other).await.is_err());
        assert!(matches!(
            owner.observe(&other, Mode::Dispatch, None).await,
            Observation::Denied
        ));
    }
}

#[tokio::test]
async fn reservation_binds_endpoint_payload_and_key_before_any_send() {
    let (owner, mut request) = setup(4001);
    let proof = owner.prepare(&request).await.unwrap().unwrap();
    assert_eq!(proof.as_object().unwrap().len(), 1);
    assert!(proof["digest"].as_str().unwrap().starts_with("sha256:"));
    assert!(!proof.to_string().contains("local-test-only"));
    assert!(!proof.to_string().contains("resident-7"));
    assert!(!proof.to_string().contains("127.0.0.1"));
    request.protected["prepared"] = proof.clone();
    let (other, _) = setup(4002);
    assert!(!other.permits(&request).await);
    for mode in [Mode::Lookup, Mode::Dispatch] {
        assert!(matches!(
            other.observe(&request, mode, None).await,
            Observation::Denied
        ));
    }
    assert!(owner.permits(&request).await);
    let mut changed = request.clone();
    changed.call["values"]["record"] = json!("resident-8");
    assert!(!owner.permits(&changed).await);
    request.operation_key.push('x');
    assert!(!owner.permits(&request).await);
}

#[tokio::test]
async fn missing_or_malformed_reservation_cannot_dispatch() {
    let (owner, mut request) = setup(4001);
    for invalid in [Value::Null, json!({}), json!({"digest":12})] {
        request.protected["prepared"] = invalid;
        assert!(matches!(
            owner.observe(&request, Mode::Dispatch, None).await,
            Observation::Denied
        ));
    }
}
