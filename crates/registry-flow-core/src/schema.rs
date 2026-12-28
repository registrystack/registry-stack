// SPDX-License-Identifier: Apache-2.0
//! Generate closed envelopes from the same reader and report types used by
//! the CLI. Dynamic payloads are checked against the selected contract.
use crate::{Diagnostic, FlowExample, FlowProject, FlowProvider, Index, Plan, Progress, Review};
use registry_platform_yaml::{Digest, ExternalId, LocalId};
use schemars::{schema_for, JsonSchema};
use serde_json::{json, Value};

#[derive(JsonSchema)]
#[allow(dead_code)]
#[serde(deny_unknown_fields)]
struct FlowReport {
    ok: bool,
    command: String,
    status: String,
    version: String,
    digest: Option<Digest>,
    export: Option<crate::export::Comparison>,
    simulated: Option<bool>,
    plan: Option<Plan>,
    examples: Option<Index<Progress>>,
    objects: Option<Index<Value>>,
    review: Option<Review>,
    diagnostics: Vec<Diagnostic>,
}

fn normalize(schema: &mut Value, key: &str) {
    let Value::Object(m) = schema else { return };
    if m.get("default").is_some_and(Value::is_null) {
        m.remove("default");
    }
    if let Some(Value::Array(types)) = m.get_mut("type") {
        types.retain(|v| v != "null");
        if let [only] = types.as_slice() {
            let v = only.clone();
            m.insert("type".into(), v);
        }
    }
    if let Some(Value::Array(types)) = m.get_mut("anyOf") {
        types.retain(|v| v.get("type") != Some(&json!("null")));
        if let [Value::Object(only)] = types.as_slice() {
            let v = only.clone();
            m.remove("anyOf");
            m.extend(v);
        }
    }
    if m.contains_key("properties") && !m.contains_key("additionalProperties") {
        m.insert("additionalProperties".into(), json!(false));
    }
    if m.get("type") == Some(&json!("integer")) && !m.contains_key("maximum") {
        let position = matches!(key, "line" | "column");
        m.insert(
            "minimum".into(),
            if position {
                json!(1)
            } else {
                json!(-9007199254740991i64)
            },
        );
        m.insert("maximum".into(), json!(9007199254740991i64));
    }
    if m.get("additionalProperties")
        .is_some_and(|v| v.is_object() || v == true)
        || m.get("patternProperties").is_some_and(Value::is_object)
    {
        let key_type = if matches!(
            key,
            "processes"
                | "copies"
                | "connections"
                | "operations"
                | "events"
                | "requests"
                | "responses"
                | "steps"
                | "routes"
                | "timers"
                | "decisions"
                | "contracts"
                | "providerDigests"
        ) {
            "LocalId"
        } else {
            "ExternalId"
        };
        m.insert(
            "propertyNames".into(),
            json!({"$ref":format!("#/$defs/{key_type}")}),
        );
        if key == "rule" {
            // Each evaluated row has a zero-based occurrence, e.g. classes[0].
            m["propertyNames"] = json!({"anyOf":[
                {"$ref":"#/$defs/LocalId"},
                {"type":"string","pattern":r"^[a-z][a-z0-9_-]{0,63}\[(0|[1-9][0-9]{0,3})\]$"}
            ]});
        }
        if m["additionalProperties"] == true {
            m.insert("additionalProperties".into(),json!({"x-registry-passthrough":"Projected values are checked against the referenced contract."}));
        }
    }
    for (name, sub) in m.iter_mut() {
        if matches!(name.as_str(), "properties" | "$defs") {
            for (field, child) in sub.as_object_mut().unwrap() {
                if child == true || child == &json!({}) {
                    *child = json!({"x-registry-passthrough":"The compiled input, operation or output contract checks this projection."});
                }
                normalize(child, field);
            }
        } else if matches!(name.as_str(), "items" | "additionalProperties") {
            normalize(sub, name)
        } else if let Value::Array(values) = sub {
            for v in values {
                normalize(v, key)
            }
        }
    }
}

fn document<T: JsonSchema>(name: &str, kind: &str) -> Result<Vec<u8>, serde_json::Error> {
    let mut v = serde_json::to_value(schema_for!(T))?;
    v["$id"] = json!(format!(
        "https://id.registrystack.org/schemas/flow/{name}/{name}.v1alpha1.schema.json"
    ));
    for (member, value) in [
        (
            "apiVersion",
            format!("id.registrystack.org/formats/flow/{name}/v1alpha1"),
        ),
        ("kind", kind.into()),
    ] {
        v["properties"][member] = json!({"type":"string","const":value});
        v["required"].as_array_mut().unwrap().push(json!(member));
    }
    let mut generator = schemars::SchemaGenerator::default();
    let _ = generator.subschema_for::<LocalId>();
    let _ = generator.subschema_for::<ExternalId>();
    v["$defs"]
        .as_object_mut()
        .unwrap()
        .extend(generator.take_definitions(false));
    normalize(&mut v, "");
    if name == "report" {
        v["properties"]["status"] = json!({"type":"string","enum":["complete","domain-refusal","usage-error","operational-failure"]});
        // A shared reader error can precede a compiled process. The CLI
        // supplies mapping and example context only for Flow findings.
        let diagnostic = &mut v["$defs"]["Diagnostic"];
        let context = ["objectId", "field", "file", "examples"];
        diagnostic["required"]
            .as_array_mut()
            .unwrap()
            .retain(|field| !context.iter().any(|key| field == key));
        diagnostic["if"] = json!({"properties":{"code":{"pattern":"^flow[.]"}}});
        diagnostic["then"] = json!({"required":context});
        diagnostic["else"] = json!({"properties":{
            "objectId":false, "field":false, "file":false, "examples":false,
            "affected":false, "counterexample":false
        }});
    }
    if name == "project" {
        v["properties"]["processes"]["minProperties"] = json!(1);
        v["properties"]["processes"]["maxProperties"] = json!(64);
        v["$defs"]["Machine"]["properties"]["roles"]["minItems"] = json!(1);
        v["$defs"]["Service"]["properties"]["products"]["minItems"] = json!(1);
    }
    let mut bytes = serde_json::to_vec_pretty(&v)?;
    bytes.push(b'\n');
    Ok(bytes)
}

pub fn documents() -> Result<Index<Vec<u8>>, serde_json::Error> {
    Ok(Index::from([
        (
            "project.schema.json".into(),
            document::<FlowProject>("project", "FlowProject")?,
        ),
        (
            "mapping.schema.json".into(),
            document::<crate::export::FlowMapping>("mapping", "FlowMapping")?,
        ),
        (
            "provider.schema.json".into(),
            document::<FlowProvider>("provider", "FlowProvider")?,
        ),
        (
            "example.schema.json".into(),
            document::<FlowExample>("example", "FlowExample")?,
        ),
        (
            "report.schema.json".into(),
            document::<FlowReport>("report", "FlowReport")?,
        ),
    ]))
}
