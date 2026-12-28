// SPDX-License-Identifier: Apache-2.0
#![cfg(feature = "schema")]

#[test]
fn contracts_match_the_served_routes_and_shared_blocks() {
    let docs = registry_flow::schema::documents().unwrap();
    let folder = std::path::Path::new("../../products/flow/generated");
    for (name, bytes) in &docs {
        assert_eq!(&std::fs::read(folder.join(name)).unwrap(), bytes, "{name}");
    }
    let api: serde_json::Value =
        serde_json::from_slice(&docs["registry-flow.openapi.json"]).unwrap();
    assert_eq!(
        api["paths"]["/v1/flows/{flow}/runs"]["post"]["responses"]["202"]["content"]
            ["application/json"]["schema"]["$ref"],
        "#/components/schemas/Admission"
    );
    let runtime: serde_json::Value =
        serde_json::from_slice(&docs["runtime/runtime.v1alpha1.schema.json"]).unwrap();
    assert!(runtime["properties"].get("issuer").is_none());
    for key in ["database", "authentication"] {
        assert_eq!(runtime["properties"][key]["unevaluatedProperties"], false);
    }
    let keys = &runtime["properties"]["authentication"]["allOf"][1]["properties"]["jwksSource"];
    assert_eq!(keys["additionalProperties"], false);
    assert_eq!(
        keys["properties"]["documentRef"]["$ref"],
        "#/$defs/SecretReference"
    );
    let shared: serde_json::Value =
        serde_json::from_str(&registry_platform_config::schema::shared_blocks_document().unwrap())
            .unwrap();
    for name in [
        "DatabaseConfig",
        "SecretProvidersConfig",
        "AuditKeyConfig",
        "PrivateListenerConfig",
        "PackageConfig",
        "OidcIssuerConfig",
    ] {
        assert_eq!(runtime["$defs"][name], shared["$defs"][name], "{name}");
    }
}

#[test]
fn start_declares_the_idempotency_key_bounds_and_refusal() {
    let docs = registry_flow::schema::documents().unwrap();
    let api: serde_json::Value =
        serde_json::from_slice(&docs["registry-flow.openapi.json"]).unwrap();
    let start = &api["paths"]["/v1/flows/{flow}/runs"]["post"];
    let key = start["parameters"]
        .as_array()
        .unwrap()
        .iter()
        .find(|param| param["name"] == "Idempotency-Key")
        .unwrap();
    assert_eq!(key["in"], "header");
    assert_eq!(key["required"], true);
    assert_eq!(key["schema"]["minLength"], 1);
    assert_eq!(key["schema"]["maxLength"], 256);
    assert_eq!(key["schema"]["pattern"], "^[!-~]+$");
    assert!(start["responses"]["400"]["description"]
        .as_str()
        .unwrap()
        .contains("idempotency.key-invalid"));
}

#[test]
fn installed_wire_hook_has_an_empty_ack_and_event_receipts_remain_available() {
    let docs = registry_flow::schema::documents().unwrap();
    let api: serde_json::Value =
        serde_json::from_slice(&docs["registry-flow.openapi.json"]).unwrap();
    let submit = &api["paths"]["/v1/triggers/{trigger}/events"]["post"];
    let hook = &api["paths"]["/v1/triggers/{trigger}/hooks"]["post"];
    assert_eq!(
        submit["responses"]["202"]["content"]["application/json"]["schema"]["$ref"],
        "#/components/schemas/Admission"
    );
    assert!(hook["responses"]["204"].is_object());
    assert!(hook["responses"]["204"].get("content").is_none());
    for name in ["parameters", "requestBody", "security"] {
        assert_eq!(hook[name], submit[name]);
    }
}
