// SPDX-License-Identifier: Apache-2.0
#![cfg(feature = "schema")]
use serde_json::Value;
use std::{fs, path::Path};

#[test]
fn report_uses_shared_digests_and_the_same_collection_keys_as_the_cli() {
    let docs = registry_flow_core::schema::documents().unwrap();
    let schema: Value = serde_json::from_slice(&docs["report.schema.json"]).unwrap();
    assert_eq!(
        schema["$defs"]["Comparison"]["properties"]["previousDigest"]["$ref"],
        "#/$defs/Digest"
    );
    let map = registry_flow_core::local::Local::Each {
        item: "row".into(),
        output: "rows".into(),
        maximum_items: 10,
        maximum_bytes: 4096,
        columns: Default::default(),
        projections: Default::default(),
    };
    let value = serde_json::to_value(map).unwrap();
    let each = schema["$defs"]["Local"]["oneOf"]
        .as_array()
        .unwrap()
        .iter()
        .find_map(|arm| arm["properties"].get("each"))
        .unwrap();
    for (field, limit) in [("maximumItems", 10), ("maximumBytes", 4096)] {
        assert_eq!(value["each"][field], limit);
        assert!(each["properties"].get(field).is_some());
    }
}

#[test]
fn checked_in_formats_are_closed_and_current() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../products/flow/generated/authoring");
    for (name, bytes) in registry_flow_core::schema::documents().unwrap() {
        let v: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(v["additionalProperties"], false);
        for k in ["apiVersion", "kind"] {
            assert!(v["properties"][k]["const"].is_string());
            assert!(v["required"].as_array().unwrap().iter().any(|a| a == k));
        }
        let expected = fs::read(dir.join(&name)).unwrap();
        assert!(bytes == expected, "regenerate {name}");
    }
}

#[test]
fn project_maps_enforce_the_same_local_ids_as_the_native_reader() {
    use registry_flow_core::FlowProject;
    use serde_json::json;
    let docs = registry_flow_core::schema::documents().unwrap();
    let schema: Value = serde_json::from_slice(&docs["project.schema.json"]).unwrap();
    let project = json!({
        "project":{"id":"example","version":"1"},
        "processes":{"permit_issue":{"file":"processes/issue.bpmn"}},
        "copies":{"approved_fee":{"source":"fee","version":"1"}},
        "connections":{"office":"casework.municipal"}
    });
    let local = schema["$defs"]["LocalId"]["pattern"].as_str().unwrap();
    for field in ["processes", "connections", "copies"] {
        let map = &schema["properties"][field];
        assert_eq!(
            map["propertyNames"],
            json!({"$ref":"#/$defs/LocalId"}),
            "{field}"
        );
        assert_eq!(map["additionalProperties"], false);
        assert!(map["patternProperties"].get(local).is_some());
        assert!(serde_json::from_value::<FlowProject>(project.clone()).is_ok());
        for invalid in ["", "UPPER", "not.local", "../path", "1start"] {
            let mut bad = project.clone();
            let value = bad[field]
                .as_object()
                .unwrap()
                .values()
                .next()
                .unwrap()
                .clone();
            bad[field] = json!({(invalid):value});
            assert!(
                serde_json::from_value::<FlowProject>(bad).is_err(),
                "{field}/{invalid}"
            );
        }
    }
}
