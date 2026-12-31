// SPDX-License-Identifier: Apache-2.0
#![cfg(feature = "schema")]

use serde_json::{json, Value};

fn profile() -> Value {
    serde_json::from_slice(&registry_flow_host::installation::schema_v2().unwrap()).unwrap()
}

#[test]
fn only_the_legacy_installation_offers_fixed_handlers() {
    let legacy: Value =
        serde_json::from_slice(&registry_flow_host::installation::schema().unwrap()).unwrap();
    let current = profile();
    assert_eq!(current["additionalProperties"], false);
    for handler in ["permit", "documents", "publication"] {
        assert!(legacy["properties"].get(handler).is_some(), "{handler}");
        assert!(current["properties"].get(handler).is_none(), "{handler}");
    }
}

#[test]
fn both_installation_schemas_explain_the_bearer_transport_boundary() {
    let legacy: Value =
        serde_json::from_slice(&registry_flow_host::installation::schema().unwrap()).unwrap();
    for doc in [legacy, profile()] {
        let endpoint = &doc["$defs"]["Provider"]["properties"]["endpoint"];
        let description = endpoint["description"].as_str().unwrap();
        assert!(description.contains("HTTPS"));
        assert!(description.contains("numeric loopback"));
    }
}

#[test]
fn component_maps_preserve_the_readers_identifier_types() {
    let doc = profile();
    let defs = &doc["$defs"];
    for (owner, key, fields) in [
        ("HumanConfig", "LocalId", &["answers", "outcomes"][..]),
        (
            "HumanConfig",
            "ExternalId",
            &["display", "fileVersions", "results", "shownFiles"],
        ),
        ("RegisterAction", "LocalId", &["effects"]),
        ("RegisterAction", "ExternalId", &["inputs", "targets"]),
        ("RegisterApproval", "LocalId", &["answers"]),
        ("RegisterCollection", "ExternalId", &["fields"]),
        ("RegisterRead", "ExternalId", &["fields"]),
        ("EvidenceRead", "ExternalId", &["selectors"]),
        ("DirectHttp", "ExternalId", &["files"]),
        ("Variant", "ExternalId", &["settings"]),
    ] {
        for field in fields {
            assert_eq!(
                defs[owner]["properties"][*field]["propertyNames"]["$ref"],
                format!("#/$defs/{key}"),
                "{owner}.{field}"
            );
        }
    }
    for (owner, kind, field) in [
        ("DeliveryConfig", "render", "data"),
        ("DeliveryConfig", "message", "data"),
        ("RegisterCollectionRequest", "query", "equals"),
        ("RegisterProposalRequest", "current", "fields"),
    ] {
        let branch = defs[owner]["oneOf"]
            .as_array()
            .unwrap()
            .iter()
            .find(|b| b["properties"]["type"]["const"] == kind)
            .unwrap();
        assert_eq!(
            branch["properties"][field]["propertyNames"]["$ref"], "#/$defs/ExternalId",
            "{owner}.{kind}.{field}"
        );
    }
}

#[test]
fn nested_selectors_require_only_type_as_their_discriminator() {
    let doc = profile();
    for owner in [
        "DeliveryConfig",
        "RegisterCollectionRequest",
        "RegisterProposalRequest",
    ] {
        for choice in doc["$defs"][owner]["oneOf"].as_array().unwrap() {
            assert!(choice["properties"]["type"]["const"].is_string());
            assert!(choice["properties"].get("kind").is_none());
            assert_eq!(choice["additionalProperties"], false);
            let required = choice["required"].as_array().unwrap();
            assert!(required.iter().any(|key| key == "type"));
            assert!(required.iter().all(|key| key != "kind"));
        }
    }
}

#[test]
fn selecting_a_handler_or_register_operation_requires_its_closed_non_null_schema() {
    let doc = profile();
    let defs = &doc["$defs"];
    let variants = [
        ("register", "RegisterConfig"),
        ("human", "HumanConfig"),
        ("delivery", "DeliveryConfig"),
        ("notification", "Notification"),
        ("external", "ExternalRead"),
        ("function", "Function"),
        ("directHttp", "DirectHttp"),
        ("adapter", "AdapterConfig"),
        ("commands", "ProposalBinding"),
        ("evidence", "EvidenceConfig"),
    ];
    let operations = [
        ("read", "RegisterRead"),
        ("action", "RegisterAction"),
        ("collection", "RegisterCollection"),
        ("proposal", "RegisterProposal"),
    ];
    // Enforce the selected component on the property itself. The oneOf
    // branches only determine which single key must be present.
    for (owner, expected) in [
        ("Variant", &variants[..]),
        ("RegisterConfig", &operations[..]),
    ] {
        let choices = defs[owner]["oneOf"].as_array().unwrap();
        assert_eq!(choices.len(), expected.len());
        for &(key, target) in expected {
            assert!(
                choices.contains(&json!({"required":[key]})),
                "{owner}.{key}"
            );
            let property = &defs[owner]["properties"][key];
            assert_eq!(
                property["$ref"],
                format!("#/$defs/{target}"),
                "{owner}.{key}"
            );
            assert!(property.get("anyOf").is_none(), "{owner}.{key}");
            assert!(defs[target].is_object(), "{owner}.{key}");
        }
    }
}

#[test]
fn versioned_grants_require_variants_for_product_and_external_operations() {
    use registry_flow_host::installation::Installation;
    use registry_platform_config::sha256_uri;
    let profile = profile();
    let grant = &profile["$defs"]["Grant"];
    assert!(grant["required"]
        .as_array()
        .unwrap()
        .contains(&json!("variants")));
    assert_eq!(grant["properties"]["variants"]["minItems"], 1);
    assert_eq!(grant["properties"]["variants"]["maxItems"], 128);

    let register = include_bytes!(
        "../../../products/flow/examples/directory-check/contracts/providers/breg.branches.json"
    );
    let peer = include_bytes!(
        "../../../products/flow/examples/district-hours/contracts/providers/partner.hours.json"
    );
    let export: Value = serde_json::from_slice(register).unwrap();
    let revision = &export["operations"]["read"][0]["native"]["revision"];
    let doc = json!({
        "capabilityVersion":2, "secretProviders":{"environment":{}}, "hooks":{},
        "providers":{
            "branches":{"provider":"breg.branches","audience":"breg","contractRef":"secret:env/BRANCHES",
                "expectedDigest":sha256_uri(register),"endpoint":"http://127.0.0.1:8809",
                "operations":{"read":{"role":"reader","profile":"branches","tokenRef":"secret:env/READ",
                    "attemptTimeoutMilliseconds":12000,"variants":[{"settings":{"projection":"zone"},
                        "register":{"source":"branches","registryRevision":revision,"read":{
                            "recordType":"branch","route":"branches","dataset":"branches",
                            "recordId":"recordId","fields":{"zone":"district"}}}}]}}},
            "directory":{"provider":"partner.hours","audience":"partner","contractRef":"secret:env/HOURS",
                "expectedDigest":sha256_uri(peer),"endpoint":"http://10.2.3.4",
                "operations":{"hours":{"role":"reader","profile":"hours","attemptTimeoutMilliseconds":3000,
                    "variants":[{"settings":{"version":"1"},"external":{
                        "allowedPrivateCidrs":["10.2.3.4/32"],"maximumResponseBytes":4096}}]}}}
        }
    });
    for (provider, operation, bytes) in [
        ("branches", "read", register.as_slice()),
        ("directory", "hours", peer.as_slice()),
    ] {
        let operation_id = format!("{provider}.{operation}");
        let installed: Installation = serde_json::from_value(doc.clone()).unwrap();
        assert!(
            installed.binding(&operation_id, bytes).is_ok(),
            "{operation_id}"
        );
        let mut missing = doc.clone();
        missing["providers"][provider]["operations"][operation]
            .as_object_mut()
            .unwrap()
            .remove("variants");
        let missing: Installation = serde_json::from_value(missing).unwrap();
        assert!(
            missing.binding(&operation_id, bytes).is_err(),
            "{operation_id}"
        );
    }
}

#[test]
fn an_operation_names_one_credential_at_most() {
    let legacy: Value =
        serde_json::from_slice(&registry_flow_host::installation::schema().unwrap()).unwrap();
    let either = json!([{"required":["tokenRef"]},{"required":["privateKeyJwt"]}]);
    assert_eq!(legacy["$defs"]["Grant"]["oneOf"], either);
    let doc = profile();
    let grant = &doc["$defs"]["Grant"];
    assert_eq!(
        grant["not"]["required"],
        json!(["tokenRef", "privateKeyJwt"])
    );
    assert_eq!(grant["then"]["not"]["anyOf"], either);
    assert_eq!(grant["else"]["then"]["if"]["anyOf"], either);
    assert_eq!(grant["else"]["else"]["anyOf"], either);
    for doc in [&legacy, &doc] {
        let grant = &doc["$defs"]["Grant"];
        let required = grant["required"].as_array().unwrap();
        for (field, target) in [
            ("tokenRef", "SecretReference"),
            ("privateKeyJwt", "PrivateKeyJwtClient"),
        ] {
            assert!(!required.contains(&json!(field)));
            assert_eq!(
                grant["properties"][field],
                json!({"$ref":format!("#/$defs/{target}")})
            );
            assert!(doc["$defs"][target].is_object(), "{field}");
        }
        let client = &doc["$defs"]["PrivateKeyJwtClient"];
        assert_eq!(client["additionalProperties"], false);
        assert_eq!(
            client["required"],
            json!([
                "tokenEndpoint",
                "clientIdRef",
                "clientAssertionKeyRef",
                "clientAssertionAudience"
            ])
        );
        for key in ["clientIdRef", "clientAssertionKeyRef"] {
            assert_eq!(client["properties"][key]["$ref"], "#/$defs/SecretReference");
        }
    }
}
