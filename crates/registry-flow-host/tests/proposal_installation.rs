// SPDX-License-Identifier: Apache-2.0
use registry_flow_host::installation::Grant;
use registry_platform_config::sha256_uri;
use serde_json::{json, Value};

fn grant() -> Value {
    json!({
        "role":"observer","profile":"reader","tokenRef":"secret:env/OBSERVER",
        "attemptTimeoutMilliseconds":1000,
        "variants":[{"settings":{"action":"amend","version":"R2"},"commands":{
            "source":"records","registryRevision":sha256_uri(b"registry"),
            "action":"amend","definitionRevision":sha256_uri(b"action"),
            "version":"R2","operation":"wait","maximumBytes":1048576
        }}]
    })
}

#[test]
fn operator_must_select_one_pinned_proposal_binding_without_project_proof() {
    assert!(serde_json::from_value::<Grant>(grant()).is_ok());
    for (name, value) in [
        ("role", json!("staff")),
        ("approval", json!(true)),
        ("maximumBytes", json!(0)),
        ("definitionRevision", json!("latest")),
        ("actor", json!("owner")),
        ("lookupUrl", json!("https://example.test/")),
    ] {
        let mut candidate = grant();
        candidate["variants"][0]["commands"][name] = value;
        assert!(serde_json::from_value::<Grant>(candidate).is_err());
    }
}
