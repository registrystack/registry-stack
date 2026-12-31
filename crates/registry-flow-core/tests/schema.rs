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
    // The report leaves out empty notes.
    assert_eq!(
        schema["$defs"]["Comparison"]["required"],
        serde_json::json!(["provider", "changedOperations"])
    );
    let map = registry_flow_core::local::Local::Each {
        item: "row".into(),
        output: "rows".into(),
        maximum_items: 10,
        maximum_bytes: 4096,
        columns: Default::default(),
        projections: Default::default(),
        calculations: Default::default(),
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

#[test]
fn separate_flow_profiles_keep_their_own_envelopes_and_shapes() {
    let docs = registry_flow_core::schema::documents().unwrap();
    let schema = |name: &str, version: &str| {
        let path = if version == "v1alpha1" {
            format!("{name}.schema.json")
        } else {
            format!("{name}.{version}.schema.json")
        };
        let doc: Value = serde_json::from_slice(
            docs.get(&path)
                .unwrap_or_else(|| panic!("missing schema {path}")),
        )
        .unwrap();
        assert_eq!(
            doc["$id"],
            format!(
                "https://id.registrystack.org/schemas/flow/{name}/{name}.{version}.schema.json"
            )
        );
        assert_eq!(
            doc["properties"]["apiVersion"]["const"],
            format!("id.registrystack.org/formats/flow/{name}/{version}")
        );
        doc
    };
    for name in ["project", "example", "provider", "report"] {
        let v1 = schema(name, "v1alpha1");
        let v2 = schema(name, "v1alpha2");
        assert_eq!(v1["properties"]["kind"], v2["properties"]["kind"]);
    }
    let project = schema("project", "v1alpha2");
    assert_eq!(
        project["$defs"]["Callable"]["properties"]["returns"]["minProperties"],
        1
    );
    assert_eq!(
        project["$defs"]["ReturnField"]["additionalProperties"],
        false
    );
    assert_eq!(
        project["$defs"]["ProcessV2"]["properties"]["runDeadlineDays"]["maximum"],
        3650
    );
    assert!(schema("project", "v1alpha1")["properties"]
        .get("imports")
        .is_none());
    let example = schema("example", "v1alpha2");
    assert_eq!(example["properties"]["events"]["maxItems"], 10000);
    assert!(example["properties"].get("responses").is_none());
    let report = schema("report", "v1alpha2");
    let old = schema("report", "v1alpha1");
    assert!(report["properties"].get("trace").is_some());
    assert!(old["properties"].get("trace").is_none());
    assert!(report["$defs"]["Plan"]["properties"]
        .get("composition")
        .is_some());
    assert!(old["$defs"]["Plan"]["properties"]
        .get("composition")
        .is_none());
    assert!(report["$defs"]["Step"]["properties"].get("wait").is_some());
    assert!(old["$defs"]["Step"]["properties"].get("wait").is_none());
    for member in ["sources", "sourceNames", "localOutputs", "wait"] {
        assert!(
            report["$defs"]["Step"]["required"]
                .as_array()
                .unwrap()
                .iter()
                .all(|key| key != member),
            "{member} is omitted in some steps"
        );
    }
    for kind in ["provider", "report"] {
        let current = schema(kind, "v1alpha2");
        let earlier = schema(kind, "v1alpha1");
        let recovery = &current["$defs"]["Recovery"]["properties"];
        assert_eq!(
            recovery["settlement"]["enum"],
            serde_json::json!(["by-key", "manual"])
        );
        assert_eq!(
            recovery["reconciliationIntervalSeconds"]["maximum"],
            31_536_000
        );
        assert!(earlier["$defs"]["Recovery"]["properties"]
            .get("settlement")
            .is_none());
    }
    for name in ["wait", "call", "callable"] {
        assert!(report["$defs"]["Kind"]["enum"]
            .as_array()
            .unwrap()
            .iter()
            .any(|k| k == name));
        assert!(old["$defs"]["Kind"]["enum"]
            .as_array()
            .unwrap()
            .iter()
            .all(|k| k != name));
    }
}

#[test]
fn ordered_examples_accept_checked_occurrence_paths_and_require_payload_objects() {
    let docs = registry_flow_core::schema::documents().unwrap();
    let example: Value = serde_json::from_slice(&docs["example.v1alpha2.schema.json"]).unwrap();
    let defs = &example["$defs"];
    assert_eq!(example["properties"]["input"]["type"], "object");
    for name in ["Call", "ExampleEvent"] {
        assert_eq!(
            defs[name]["properties"]["step"]["$ref"],
            "#/$defs/OccurrencePath"
        );
    }
    let expect = &defs["Expectation"]["properties"];
    assert_eq!(expect["output"]["type"], "object");
    assert_eq!(expect["route"]["items"]["$ref"], "#/$defs/OccurrencePath");
    for name in ["rule", "disclosures"] {
        let keys = &expect[name]["propertyNames"];
        assert!(keys.to_string().contains("OccurrencePath"), "{keys}");
    }
    let v1: Value = serde_json::from_slice(&docs["example.schema.json"]).unwrap();
    assert_eq!(
        v1["$defs"]["Expectation"]["properties"]["rule"]["propertyNames"]["anyOf"][0]["$ref"],
        "#/$defs/LocalId"
    );
}

#[test]
fn new_report_accepts_composition_without_scripts_or_schedules() {
    let docs = registry_flow_core::schema::documents().unwrap();
    let schema: Value = serde_json::from_slice(&docs["report.v1alpha2.schema.json"]).unwrap();
    let empty = serde_json::to_value(registry_flow_core::Composition::default()).unwrap();
    for field in schema["$defs"]["Composition"]["required"]
        .as_array()
        .unwrap()
    {
        assert!(empty.get(field.as_str().unwrap()).is_some(), "{field}");
    }
}

#[test]
fn report_describes_authoring_and_synthetic_results_only_in_the_new_profile() {
    let docs = registry_flow_core::schema::documents().unwrap();
    let schema = |name: &str| serde_json::from_slice::<Value>(&docs[name]).unwrap();
    let current = schema("report.v1alpha2.schema.json");
    let stored = schema("report.schema.json");
    for key in [
        "projectStatus",
        "starter",
        "authoring",
        "simulation",
        "target",
    ] {
        assert!(current["properties"].get(key).is_some(), "{key}");
        assert!(stored["properties"].get(key).is_none());
    }
    assert!(current["$defs"]["Diagnostic"]["properties"]
        .get("mapping")
        .is_some());
    assert!(stored["$defs"]["Diagnostic"]["properties"]
        .get("mapping")
        .is_none());
    assert_eq!(
        current["$defs"]["Progress"]["properties"]["route"]["items"]["$ref"],
        "#/$defs/OccurrencePath"
    );
    for key in ["summary", "digest", "baselineDigest"] {
        assert!(
            current["$defs"]["Review"]["properties"].get(key).is_some(),
            "{key}"
        );
    }
}

#[test]
fn report_and_mapping_use_the_same_external_operation_as_the_checked_export() {
    let docs = registry_flow_core::schema::documents().unwrap();
    let schema = |name: &str| serde_json::from_slice::<Value>(&docs[name]).unwrap();
    let provider = schema("provider.v1alpha2.schema.json");
    for name in ["mapping", "report", "provider"] {
        let v2 = schema(&format!("{name}.v1alpha2.schema.json"));
        let current = &v2["$defs"];
        let mut operation = current["Operation"].clone();
        if name == "report" {
            // Only the checked plan has expanded project HTTP requests.
            assert_eq!(
                operation["else"],
                serde_json::json!({
                    "if":{"properties":{"activity":{"const":"http-request"}}},
                    "then":{
                        "required":["http"],
                        "properties":{"http":{"$ref":"#/$defs/HttpMapping"}},
                        "not":{"required":["function"]}
                    },
                    "else":provider["$defs"]["Operation"]["else"]
                })
            );
            operation["else"] = operation["else"]["else"].take();
        }
        assert_eq!(
            operation, provider["$defs"]["Operation"],
            "{name}.Operation"
        );
        assert_eq!(
            operation["then"]["required"],
            serde_json::json!(["settings"])
        );
        for binding in ["http", "function"] {
            let rule = serde_json::json!({"required":[binding]});
            assert!(operation["then"]["oneOf"]
                .as_array()
                .unwrap()
                .contains(&rule));
            assert!(operation["else"]["not"]["anyOf"]
                .as_array()
                .unwrap()
                .contains(&rule));
        }
        for key in [
            "Activity",
            "HttpRead",
            "HttpMapping",
            "Function",
            "Recovery",
        ] {
            assert_eq!(current[key], provider["$defs"][key], "{name}.{key}");
        }
        let v1 = schema(&format!("{name}.schema.json"));
        assert!(v1["$defs"]["Operation"]["properties"].get("http").is_none());
        assert!(!v1["$defs"]["Activity"]["enum"]
            .as_array()
            .unwrap()
            .iter()
            .any(|id| id == "call-external"));
    }
}

#[test]
fn rich_results_and_scheduled_starts_are_closed_and_v2_only() {
    let docs = registry_flow_core::schema::documents().unwrap();
    let schema = |name: &str| -> Value { serde_json::from_slice(&docs[name]).unwrap() };
    let report = schema("report.v1alpha2.schema.json");
    let prior = schema("report.schema.json");
    for pointer in [
        "/$defs/Decision/properties/table",
        "/$defs/Rule/properties/outputs",
        "/$defs/Progress/properties/matchedRules",
        "/properties/schedulePreviews",
        "/$defs/Flatten",
    ] {
        assert!(report.pointer(pointer).is_some(), "{pointer}");
        assert!(prior.pointer(pointer).is_none(), "{pointer}");
    }
    let matched = &report["$defs"]["Progress"]["properties"]["matchedRules"];
    assert_eq!(
        matched["propertyNames"],
        serde_json::json!({"anyOf":[{"$ref":"#/$defs/LocalId"},{"$ref":"#/$defs/OccurrencePath"}]})
    );
    assert_eq!(matched["additionalProperties"]["uniqueItems"], true);
    for (owner, field) in [
        ("Column", "codes"),
        ("Draft", "roles"),
        ("Draft", "machineRoles"),
        ("Impact", "effects"),
        ("Port", "on"),
    ] {
        assert_eq!(
            report["$defs"][owner]["properties"][field]["uniqueItems"], true,
            "{owner}.{field}"
        );
    }
    assert!(report["$defs"]["Transform"]["oneOf"]
        .as_array()
        .unwrap()
        .iter()
        .any(|arm| arm["properties"]["flatten"]["$ref"] == "#/$defs/Flatten"));
    let project = schema("project.v1alpha2.schema.json");
    let process = &project["$defs"]["ProcessV2"];
    assert_eq!(
        process["allOf"][0]["if"]["properties"]["callers"]["required"][0],
        "schedule"
    );
    assert_eq!(
        process["allOf"][0]["then"]["properties"]["callers"]["maxProperties"],
        1
    );
    assert_eq!(process["allOf"][0]["then"]["required"][0], "asService");
    assert_eq!(process["then"]["not"]["anyOf"][0]["required"][0], "callers");
}
