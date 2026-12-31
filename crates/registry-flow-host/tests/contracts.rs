// SPDX-License-Identifier: Apache-2.0
#![cfg(feature = "schema")]

#[test]
fn installation_schema_tracks_the_loader_and_shared_secret_types() {
    let generated = registry_flow_host::installation::schema().unwrap();
    let checked = std::fs::read(
        "../../products/flow/generated/installation/installation.v1alpha1.schema.json",
    )
    .unwrap();
    assert_eq!(generated, checked);
    let doc: serde_json::Value = serde_json::from_slice(&generated).unwrap();
    let shared: serde_json::Value =
        serde_json::from_str(&registry_platform_config::schema::shared_blocks_document().unwrap())
            .unwrap();
    for field in ["SecretProvidersConfig", "SecretReference"] {
        assert_eq!(doc["$defs"][field], shared["$defs"][field], "{field}");
        assert!(doc["$defs"][field].is_object());
    }
    assert_eq!(doc["additionalProperties"], false);
    assert_eq!(
        doc["properties"]["hooks"]["propertyNames"]["$ref"],
        "#/$defs/LocalId"
    );
    assert_eq!(
        doc["$defs"]["Hook"]["properties"]["projection"]["propertyNames"]["$ref"],
        "#/$defs/ExternalId"
    );
    for (owner, mapping) in [
        ("Permit", "answers"),
        ("Publication", "readers"),
        ("RegisterAction", "effects"),
        ("RegisterApproval", "answers"),
        ("HumanConfig", "answers"),
        ("HumanConfig", "outcomes"),
    ] {
        assert_eq!(
            doc["$defs"][owner]["properties"][mapping]["propertyNames"]["$ref"],
            "#/$defs/LocalId"
        );
    }
    for (owner, mapping) in [
        ("Variant", "settings"),
        ("RegisterAction", "inputs"),
        ("RegisterAction", "targets"),
        ("RegisterCollection", "fields"),
        ("RegisterRead", "fields"),
        ("HumanConfig", "display"),
        ("HumanConfig", "fileVersions"),
        ("HumanConfig", "results"),
        ("HumanConfig", "shownFiles"),
    ] {
        assert_eq!(
            doc["$defs"][owner]["properties"][mapping]["propertyNames"]["$ref"],
            "#/$defs/ExternalId"
        );
    }
}

#[test]
fn selectors_count_present_keys_even_when_a_second_choice_is_null() {
    use serde_json::{json, Value};
    let doc: Value =
        serde_json::from_slice(&registry_flow_host::installation::schema().unwrap()).unwrap();
    for (name, choices) in [
        (
            "Variant",
            [
                ("register", "RegisterConfig"),
                ("human", "HumanConfig"),
                ("delivery", "DeliveryConfig"),
                ("notification", "Notification"),
            ],
        ),
        (
            "RegisterConfig",
            [
                ("read", "RegisterRead"),
                ("action", "RegisterAction"),
                ("collection", "RegisterCollection"),
                ("proposal", "RegisterProposal"),
            ],
        ),
    ] {
        let definition = &doc["$defs"][name];
        // A second key must count even in e.g. {notification: {}, register: null}.
        assert_eq!(
            definition["oneOf"],
            json!(choices.map(|(key, _)| json!({"required":[key]})))
        );
        for (key, target) in choices {
            let property = &definition["properties"][key];
            assert_eq!(property["$ref"], format!("#/$defs/{target}"));
            assert!(property.get("anyOf").is_none());
        }
    }
    assert!(doc["$defs"]["RegisterConfig"]["properties"]["read"]["description"].is_string());
}

#[test]
fn the_extended_read_installation_keeps_product_tokens_out_of_its_contract() {
    let v1: serde_json::Value =
        serde_json::from_slice(&registry_flow_host::installation::schema().unwrap()).unwrap();
    let v2 = registry_flow_host::installation::schema_v2().unwrap();
    let checked = std::fs::read(
        "../../products/flow/generated/installation/installation.v1alpha2.schema.json",
    )
    .unwrap();
    assert!(v2 == checked, "refresh the extended installation schema");
    let doc: serde_json::Value = serde_json::from_slice(&v2).unwrap();
    assert_eq!(
        doc["properties"]["apiVersion"]["const"],
        "id.registrystack.org/formats/flow/installation/v1alpha2"
    );
    let choices = doc["$defs"]["Variant"]["oneOf"].as_array().unwrap();
    assert_eq!(choices.len(), 10);
    for kind in [
        "external",
        "function",
        "directHttp",
        "adapter",
        "commands",
        "evidence",
    ] {
        assert!(v1["$defs"]["Variant"]["properties"].get(kind).is_none());
        assert!(choices.contains(&serde_json::json!({"required":[kind]})));
    }
    let grant = &doc["$defs"]["Grant"];
    let credentials = serde_json::json!({
        "anyOf": [{"required":["tokenRef"]}, {"required":["privateKeyJwt"]}]
    });
    assert_eq!(grant["else"]["else"], credentials);
    assert_eq!(
        grant["not"],
        serde_json::json!({"required":["tokenRef","privateKeyJwt"]})
    );
    assert_eq!(
        doc["$defs"]["Hook"]["properties"]["predecessorField"]["$ref"],
        "#/$defs/ExternalId"
    );
    let changes = serde_json::json!("changes-requested");
    assert!(doc["$defs"]["Settlement"]["enum"]
        .as_array()
        .unwrap()
        .contains(&changes));
    assert!(!v1["$defs"]["Settlement"]["enum"]
        .as_array()
        .unwrap()
        .contains(&changes));
    assert_eq!(doc["$defs"]["ExternalRead"]["additionalProperties"], false);
    assert_eq!(grant["then"]["not"], credentials);
}

#[test]
fn v2_publishes_operator_controls_without_extending_the_original_installer() {
    for (bytes, extended) in [
        (registry_flow_host::installation::schema().unwrap(), false),
        (registry_flow_host::installation::schema_v2().unwrap(), true),
    ] {
        let doc: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        for field in ["schedules", "allowLocalScripts"] {
            assert_eq!(doc["properties"].get(field).is_some(), extended, "{field}");
        }
        if extended {
            assert_eq!(
                doc["properties"]["schedules"]["propertyNames"]["$ref"],
                "#/$defs/LocalId"
            );
            assert_eq!(doc["properties"]["allowLocalScripts"]["default"], true);
        }
    }
}
