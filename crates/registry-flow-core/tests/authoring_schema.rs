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

#[test]
fn direct_http_preserves_protocol_keys_and_only_accepts_comparable_scalars() {
    for format in ["mapping", "provider", "project", "report"] {
        let defs = definitions(format);
        let owner = if format == "project" {
            "HttpRequest"
        } else {
            "HttpMapping"
        };
        let properties = &defs[owner]["properties"];
        for key in ["headers", "responses"] {
            assert_eq!(
                properties[key]["propertyNames"]["$ref"],
                "#/$defs/ExternalId"
            );
        }
        assert_eq!(properties["headers"]["propertyNames"]["maxLength"], 128);
        assert_eq!(
            properties["responses"]["propertyNames"]["pattern"],
            "^([1-5][0-9]{2}|default)$"
        );
        let literal = &defs["HttpWhen"]["properties"]["equals"];
        assert_eq!(
            *literal,
            defs["HttpSource"]["oneOf"][1]["properties"]["value"]
        );
        let choices = literal["anyOf"].as_array().unwrap();
        assert_eq!(
            choices
                .iter()
                .map(|c| c["type"].as_str().unwrap())
                .collect::<Vec<_>>(),
            ["boolean", "integer", "string"]
        );
        assert_eq!(choices[1]["minimum"], -9007199254740991i64);
        assert_eq!(choices[1]["maximum"], 9007199254740991i64);
        assert_eq!(choices[2]["maxLength"], 65536);
    }
}

#[test]
fn integer_steps_in_the_authoring_contract_are_positive_and_exact() {
    let defs = definitions("provider");
    let field = &defs["Field"]["properties"];
    assert_eq!(field["step"]["minimum"], 1);
    assert_eq!(field["step"]["maximum"], 9007199254740991i64);
    assert_eq!(field["origin"]["minimum"], -9007199254740991i64);
}

#[test]
fn a_mapping_diagnostic_preserves_the_numeric_origin_and_the_source() {
    let advice = registry_flow_core::authoring::ExpectedInput {
        field: serde_json::from_value(json!({
            "type":"integer","minimum":0,"maximum":95,"step":15,"origin":5
        }))
        .unwrap(),
        origin: Some(
            serde_json::from_value(json!({
                "field":"minutes","group":"timer","start":true
            }))
            .unwrap(),
        ),
    };
    let encoded = serde_json::to_string(&advice).unwrap();
    assert_eq!(encoded.matches("\"origin\":").count(), 1, "{encoded}");
    let report: Value = serde_json::from_str(&encoded).unwrap();
    assert_eq!(report["origin"]["field"], "minutes");
    assert_eq!(report["stepOffset"], 5);
    let defs = definitions("report");
    let expected = &defs["ExpectedInput"]["properties"];
    assert_eq!(expected["origin"]["$ref"], "#/$defs/Origin");
    assert_eq!(expected["stepOffset"]["minimum"], -9007199254740991i64);
}
