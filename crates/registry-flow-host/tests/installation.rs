// SPDX-License-Identifier: Apache-2.0
//! Operator inputs must come from the trusted installation, including the
//! original provider identity. A draft can rename its local aliases.

use registry_flow::Kind;
use registry_flow_host::installation::{decode_export, Installation};
use registry_platform_config::sha256_uri;
use serde_json::{json, Value};

const READ: &[u8] =
    include_bytes!("../../../products/flow/examples/permit/contracts/providers/breg.events.json");
const OFFICE: &[u8] = include_bytes!(
    "../../../products/flow/examples/permit/contracts/providers/casework.municipal.json"
);
const PARTNER: &[u8] = include_bytes!(
    "../../../products/flow/examples/notify/contracts/providers/partner.local_office.json"
);

#[test]
fn export_is_bound_to_provider_identity_and_exact_installed_bytes() {
    let digest = sha256_uri(READ);
    let valid = decode_export(READ, "breg.events", &digest).unwrap();
    assert_eq!(valid.provider, "breg.events");
    assert!(decode_export(READ, "breg.forged", &digest).is_err());
    let mut changed = READ.to_vec();
    changed.push(b' ');
    assert!(decode_export(&changed, "breg.events", &digest).is_err());
    assert!(decode_export(OFFICE, "breg.events", &sha256_uri(OFFICE)).is_err());
}

fn install() -> Value {
    json!({
        "secretProviders":{"environment":{}},
        "providers":{"receiver":{
            "id":"partner.local_office", "contractRef":"secret:env/OFFICE",
            "expectedDigest":sha256_uri(PARTNER), "endpoint":"http://127.0.0.1:8809",
            "audience":"urn:example:office",
            "operations":{"notify":{"profile":"notify","role":"address-notifier",
                "tokenRef":"secret:env/OFFICE_TOKEN","attemptTimeoutMilliseconds":2000}}
        }},
        "hooks":{}
    })
}

#[test]
fn recovery_and_identity_come_from_the_installed_operation() {
    let config: Installation = serde_json::from_value(install()).unwrap();
    let binding = config.binding("receiver.notify", PARTNER).unwrap();
    assert_eq!(binding.maximum_attempts, 3);
    assert_eq!(binding.retry_delay_seconds, 5);
    assert_eq!(binding.recovery_seconds, 3600);
    assert_eq!(binding.receipt_seconds, 86400);
    assert!(binding.business_uniqueness && binding.kind == Kind::Notification);
    assert_eq!(binding.destination, "partner.local_office");
    assert_eq!(binding.role, "address-notifier");
    assert_eq!(binding.audience, "urn:example:office");
    assert!(config.binding("receiver.remind", PARTNER).is_err());
    assert!(config.binding("receiver.notify", READ).is_err());
    assert!(config.binding("alias.notify", PARTNER).is_err());
}

#[test]
fn inline_tokens_and_unknown_authority_are_not_an_installation() {
    for (field, value) in [
        ("tokenRef", json!("inline-bearer")),
        ("token", json!("inline-bearer")),
        ("requestedActor", json!("clerk")),
        ("attemptTimeoutMilliseconds", json!(0)),
        ("businessUniqueness", json!(true)),
    ] {
        let mut document = install();
        document["providers"]["receiver"]["operations"]["notify"][field] = value;
        assert!(serde_json::from_value::<Installation>(document).is_err());
    }
}

#[test]
fn signed_submission_has_a_checked_data_minimal_project() {
    let project =
        registry_flow_core::load("../../products/flow/installed/conditional-submission").unwrap();
    let input = json!({"revision":3,"proposalId":"p-1","submissionVersion":1});
    let run = |input: &Value| {
        project
            .plan
            .advance("conditional_submit", input, &Default::default())
    };
    let progress = run(&input).unwrap();
    assert_eq!(progress.end.as_deref(), Some("received"));
    assert_eq!(progress.output, json!({}));
    assert!(progress.calls.is_empty());
    let mut changed = input;
    changed["file"] = json!("foreign-file");
    assert!(run(&changed).is_err());
}
