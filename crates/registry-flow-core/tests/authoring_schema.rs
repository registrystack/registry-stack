// SPDX-License-Identifier: Apache-2.0
#![cfg(feature = "schema")]

use registry_flow_core::schema;
use serde_json::{json, Value};

fn definitions(format: &str) -> Value {
    let documents = schema::documents().unwrap();
    let bytes = &documents[&format!("{format}.v1alpha2.schema.json")];
    serde_json::from_slice::<Value>(bytes).unwrap()["$defs"].take()
}

#[test]
fn inspection_points_use_local_step_or_edge_ids() {
    let defs = definitions("report");
    let point = &defs["Point"];
    assert_eq!(point["properties"]["id"]["$ref"], "#/$defs/LocalId");
    assert!(point["required"].as_array().unwrap().contains(&json!("id")));
}

#[test]
fn a_discovered_choice_has_an_optional_typed_digest() {
    let defs = definitions("report");
    let choice = &defs["Choice"];
    assert_eq!(choice["properties"]["digest"]["$ref"], "#/$defs/Digest");
    assert!(!choice["required"]
        .as_array()
        .unwrap()
        .contains(&json!("digest")));
}

#[test]
fn fixed_read_protocol_keys_are_restricted_external_identifiers() {
    for format in ["mapping", "provider", "report"] {
        let defs = definitions(format);
        let fields = &defs["HttpRead"]["properties"];
        for key in ["headers", "responses"] {
            assert_eq!(
                fields[key]["propertyNames"]["$ref"], "#/$defs/ExternalId",
                "{format} {key}"
            );
        }
        assert_eq!(
            fields["headers"]["propertyNames"]["enum"],
            json!(["Accept"])
        );
        assert_eq!(
            fields["responses"]["propertyNames"]["pattern"],
            "^(2[0-9]{2}|404|410|default)$"
        );
        assert_eq!(defs["ReadMethod"]["enum"], json!(["GET"]));
    }
}
