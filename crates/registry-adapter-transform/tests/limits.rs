// SPDX-License-Identifier: Apache-2.0

#![cfg(feature = "runtime")]

use std::time::Instant;

use registry_adapter_transform::{
    generate, AdapterMapping, Budget, MappingCode, MappingConstant, Refusal, TransformPlan,
    ADAPTER_MAPPING_API_VERSION, ADAPTER_MAPPING_KIND, MAXIMUM_DOCUMENT_BYTES, MAXIMUM_DURATION,
};
use serde_json::{json, Value};

fn document(assignments: Value) -> AdapterMapping {
    serde_json::from_value(json!({
        "apiVersion": ADAPTER_MAPPING_API_VERSION, "kind": ADAPTER_MAPPING_KIND,
        "mapping": {"id":"report", "target":"document", "targetSchema":"report.json"},
        "assignments": assignments
    }))
    .unwrap()
}

fn schema(properties: Value) -> Value {
    json!({
        "$id": "https://fiction.example/report/1/schema.json",
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "type":"object", "additionalProperties":false, "properties": properties
    })
}

fn rows_schema(properties: Value) -> Value {
    schema(json!({"rows":{"type":"array","maxItems":100,"items":{
        "type":"object","additionalProperties":false,"properties":properties
    }}}))
}

fn exhausted(result: Result<Value, Refusal>) {
    assert_eq!(
        result.unwrap_err(),
        Refusal {
            code: "mapping.budget",
            target: String::new()
        }
    );
}

#[test]
fn skewed_joins_count_each_use_of_a_shared_row_before_projection() {
    let mut model = document(
        json!([{"target":"rows", "each":{"from":"rows","assignments":[
            {"target":"name","from":"hub5.name"}, {"target":"id","from":"id"}
        ]}}]),
    );
    let mut joins: Vec<_> = (0..6)
        .map(|i| {
            json!({
                "from":"rows","with":"hubs","as":format!("hub{i}"),"type":"left",
                "cardinality":"many-to-one","on":[{"left":"group","right":"group"}]
            })
        })
        .collect();
    joins.push(json!({
        "from":"hub5","with":"details","as":"detail","type":"left",
        "cardinality":"one-to-many","on":[{"left":"group","right":"group"}]
    }));
    joins.push(json!({
        "from":"rows","with":"flags","as":"flag","type":"left",
        "cardinality":"one-to-one","on":[{"left":"id","right":"id"}]
    }));
    model.joins = serde_json::from_value(Value::Array(joins)).unwrap();
    let schema = rows_schema(json!({"name":{"type":"string"},"id":{"type":"string"}}));
    let plan = TransformPlan::compile(&model, &schema, &[]).unwrap();
    let rows: Vec<_> = (0..100)
        .map(|i| json!({"group":"shared","id":i.to_string()}))
        .collect();
    let flags: Vec<_> = (0..100)
        .map(|i| json!({"id":format!("unused{i}")}))
        .collect();
    let mut source = json!({"rows":rows,"flags":flags,"hubs":[{"group":"shared","name":"A"}],
        "details":vec![json!({"group":"shared"});4]});
    // Each root reaches six aliases and four details, even though the
    // projected document reads only one of those aliases.
    let expected: Vec<_> = (0..100)
        .map(|i| json!({"name":"A","id":i.to_string()}))
        .collect();
    assert_eq!(
        plan.apply(&source, Budget::default()).unwrap(),
        json!({"rows":expected})
    );
    source["flags"][99]["id"] = json!("99");
    exhausted(plan.apply(&source, Budget::default()));
    source["flags"][99]["id"] = Value::Null;
    let error = plan.apply(&source, Budget::default()).unwrap_err();
    assert_eq!(
        (error.code, error.target.as_str()),
        ("mapping.invalid-key", "flag")
    );
}

#[test]
fn each_converts_the_last_row_or_refuses_the_whole_document() {
    let selector = ["next"; 16].join(".");
    let mut model = document(
        json!([{"target":"rows","each":{"from":"rows","assignments":[
            {"target":"id","from":selector,"convert":"integer"}
        ]}}]),
    );
    let schema = rows_schema(json!({"id":{"type":"integer"}}));
    let plan = TransformPlan::compile(&model, &schema, &[]).unwrap();
    let row = |value: Value| (0..16).fold(value, |item, _| json!({"next":item}));
    let rows: Vec<_> = (0..100).map(|i| row(json!(i.to_string()))).collect();
    let mut source = json!({"rows":rows});
    let expected: Vec<_> = (0..100).map(|i| json!({"id":i})).collect();
    assert_eq!(
        plan.apply(&source, Budget::default()).unwrap(),
        json!({"rows":expected})
    );
    source["rows"][99] = row(json!("bad"));
    let error = plan.apply(&source, Budget::default()).unwrap_err();
    assert_eq!(
        (error.code, error.target.as_str()),
        ("mapping.conversion", "rows[].id")
    );
    source["rows"]
        .as_array_mut()
        .unwrap()
        .push(row(json!("100")));
    exhausted(plan.apply(&source, Budget::default()));

    model.assignments[0].each.as_mut().unwrap().assignments[0].from =
        Some(format!("{selector}.extra"));
    let errors = TransformPlan::compile(&model, &schema, &[]).unwrap_err();
    assert_eq!(errors[0].code, MappingCode::SelectorInvalid.code());
}

#[test]
fn document_byte_limits_include_json_framing_and_repeated_values() {
    let model = document(json!([
        {"target":"first","from":"data"}, {"target":"second","from":"data"},
        {"target":"tail","from":"tail"}
    ]));
    let schema = schema(
        json!({"first":{"type":"string"},"second":{"type":"string"},"tail":{"type":"string"}}),
    );
    let plan = TransformPlan::compile(&model, &schema, &[]).unwrap();
    let bytes = |value: &Value| serde_json::to_vec(value).unwrap().len();
    let mut input = json!({"data":"é","tail":"\n","other":""});
    input["other"] = json!("x".repeat(1_048_576 - bytes(&input)));
    assert_eq!(bytes(&input), 1_048_576);
    assert_eq!(
        plan.apply(&input, Budget::default()).unwrap(),
        json!({"first":"é","second":"é","tail":"\n"})
    );
    input["other"] = json!(format!("{}x", input["other"].as_str().unwrap()));
    exhausted(plan.apply(&input, Budget::default()));

    let available = 1_048_576 - bytes(&json!({"first":"","second":"","tail":""}));
    let data = "x".repeat(available / 2);
    let tail = "y".repeat(available % 2);
    let output = plan
        .apply(&json!({"data":data,"tail":tail}), Budget::default())
        .unwrap();
    assert_eq!(bytes(&output), 1_048_576);
    exhausted(plan.apply(
        &json!({"data":data,"tail":format!("{tail}z")}),
        Budget::default(),
    ));
}

#[test]
fn full_child_targets_fit_the_same_path_limits_as_refusal_expectations() {
    for (components, leaf_len, valid) in [
        (1, 249, true),
        (1, 250, false),
        (15, 1, true),
        (16, 1, false),
    ] {
        let mut field = json!({"type":"string"});
        let mut names = vec!["x".repeat(leaf_len)];
        for _ in 1..components {
            names.push("y".to_owned());
        }
        for name in names.iter().rev() {
            field =
                json!({"type":"object","additionalProperties":false,"properties":{(name):field}});
        }
        let s = rows_schema(field["properties"].take());
        let path = names.join(".");
        let m = document(
            json!([{"target":"rows","each":{"from":"rows","assignments":[{"target":path,"from":"id"}]}}]),
        );
        let findings = registry_adapter_transform::check_mapping(&m, &s);
        let tree = registry_adapter_transform::target_tree(&s).unwrap();
        let mut leaf = &tree[0];
        while let Some(children) = &leaf.children {
            leaf = &children[0];
        }
        assert_eq!(leaf.mappable, valid, "{components} {leaf_len}");
        assert_eq!(leaf.conversions.is_some(), valid);
        if valid {
            assert!(findings.is_empty(), "{findings:?}");
        } else {
            assert!(
                findings
                    .iter()
                    .any(|d| d.code == MappingCode::TargetInvalid.code()
                        && d.path == "/assignments/0/each/assignments/0/target"),
                "{components} {leaf_len} {findings:?}"
            );
        }
    }
}

#[test]
fn each_and_its_children_share_the_assignment_limit() {
    let mut fields = json!({});
    let mut children = vec![];
    for i in 0..256 {
        let name = format!("field{i}");
        fields[&name] = json!({"type":"string"});
        children.push(json!({"target":name,"from":"id"}));
    }
    let schema = rows_schema(fields);
    let mut model =
        document(json!([{"target":"rows","each":{"from":"rows","assignments":children}}]));
    let errors = TransformPlan::compile(&model, &schema, &[]).unwrap_err();
    assert_eq!(errors[0].code, MappingCode::AssignmentInvalid.code());
    assert_eq!(errors[0].path, "/assignments");
    model.assignments[0]
        .each
        .as_mut()
        .unwrap()
        .assignments
        .pop();
    let plan = TransformPlan::compile(&model, &schema, &[]).unwrap();
    let output = plan
        .apply(&json!({"rows":[{"id":"1"}]}), Budget::default())
        .unwrap();
    assert_eq!(output["rows"][0].as_object().unwrap().len(), 255);
    assert_eq!(output["rows"][0]["field254"], "1");
}

#[test]
fn generated_script_may_fill_the_entire_source_allowance() {
    let mut fields = json!({});
    let mut assignments = vec![];
    for i in 0..64 {
        let name = format!("field{i}");
        fields[&name] = json!({"type":"string"});
        assignments.push(json!({"target":name,"constant":""}));
    }
    let schema = schema(fields);
    let mut model = document(Value::Array(assignments));
    let digest = format!("sha256:{}", "0".repeat(64));
    let script = |model: &AdapterMapping| generate(model, &schema, "model.mapping.yaml", &digest);
    // Account for the header and generated code without freezing the formatting.
    let padding = 65_536 - script(&model).unwrap().len();
    for (i, field) in model.assignments.iter_mut().enumerate() {
        let length = padding / 64 + usize::from(i < padding % 64);
        field.constant = Some(MappingConstant::Text("x".repeat(length)));
    }
    assert_eq!(script(&model).unwrap().len(), 65_536);
    TransformPlan::compile(&model, &schema, &[]).unwrap();
    model.assignments[0].constant =
        Some(MappingConstant::Text("x".repeat(padding.div_ceil(64) + 1)));
    assert_eq!(
        script(&model).unwrap_err()[0].code,
        MappingCode::ScriptTooLarge.code()
    );
}

#[test]
fn native_scans_and_rhai_conversion_use_one_operation_allowance() {
    let model =
        document(json!([{"target":"id","from":r#"rows[key="selected"].id"#,"convert":"integer"}]));
    let schema = schema(json!({"id":{"type":"integer"}}));
    let plan = TransformPlan::compile(&model, &schema, &[]).unwrap();
    let run = |value: &Value, operations| {
        plan.apply(
            value,
            Budget::new(
                Instant::now() + MAXIMUM_DURATION,
                operations,
                MAXIMUM_DOCUMENT_BYTES,
            ),
        )
    };
    let mut source = json!({"rows":[{"key":"selected","id":"42"}]});
    // Measure the pinned interpreter's cost without depending on its instruction count.
    let minimum = (1..=256)
        .find(|&operations| match run(&source, operations) {
            Ok(output) => {
                assert_eq!(output, json!({"id":42}));
                true
            }
            Err(error) => {
                exhausted(Err(error));
                false
            }
        })
        .unwrap();
    assert!(
        minimum > 9,
        "the budget must include work beyond native projection"
    );
    // The same script gets the same prepared value. Only the native scan
    // changes, charging one operation for each extra candidate.
    source["rows"]
        .as_array_mut()
        .unwrap()
        .resize(100, json!({"key":"other"}));
    exhausted(run(&source, minimum + 98));
    assert_eq!(run(&source, minimum + 99).unwrap(), json!({"id":42}));
    source["rows"]
        .as_array_mut()
        .unwrap()
        .push(json!({"key":"other"}));
    exhausted(plan.apply(&source, Budget::default()));
}
