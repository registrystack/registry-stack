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
    let choices = &doc["$defs"]["RegisterConfig"]["oneOf"];
    assert_eq!(choices.as_array().unwrap().len(), 4);
    for operation in ["read", "action", "collection", "proposal"] {
        assert!(choices
            .as_array()
            .unwrap()
            .iter()
            .any(
                |branch| branch["required"] == serde_json::json!([operation])
                    && branch["properties"][operation]["type"] == "object"
            ));
    }
    assert_eq!(
        doc["properties"]["hooks"]["propertyNames"]["$ref"],
        "#/$defs/LocalId"
    );
    assert_eq!(
        doc["$defs"]["Hook"]["properties"]["projection"]["propertyNames"]["$ref"],
        "#/$defs/ExternalId"
    );
    for (owner, mapping) in [("Permit", "answers"), ("Publication", "readers")] {
        assert_eq!(
            doc["$defs"][owner]["properties"][mapping]["propertyNames"]["$ref"],
            "#/$defs/LocalId"
        );
    }
}
