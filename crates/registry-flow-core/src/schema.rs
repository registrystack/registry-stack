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
    /// Whether `flow-host check` compared the package with the installation.
    /// The findings do not cover the package when this is false.
    #[serde(rename = "packageCompared")]
    package_compared: Option<bool>,
    diagnostics: Vec<Diagnostic>,
}

fn normalize(schema: &mut Value, key: &str, version: &str) {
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
        let positive = matches!(key, "line" | "column" | "step");
        m.insert(
            "minimum".into(),
            if positive {
                json!(1)
            } else if version == V2
                && m.get("format")
                    .and_then(Value::as_str)
                    .is_some_and(|f| f.starts_with("uint"))
            {
                json!(0)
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
        ) || version == V2
            && matches!(
                key,
                "interfaces"
                    | "answerRoles"
                    | "imports"
                    | "definitions"
                    | "products"
                    | "returns"
                    | "sources"
                    | "sourceNames"
                    | "bounds"
                    | "deadlinesDays"
                    | "scripts"
                    | "rechecks"
                    | "rounds"
                    | "exits"
                    | "scriptPins"
                    | "schedules"
                    | "schedulePreviews"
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
                normalize(child, field, version);
            }
        } else if matches!(name.as_str(), "items" | "additionalProperties") {
            normalize(sub, name, version)
        } else if let Value::Array(values) = sub {
            for v in values {
                normalize(v, key, version)
            }
        }
    }
}

const V1: &str = "v1alpha1";
const V2: &str = "v1alpha2";

// A single step name or a path through calls and qualified item/pass sites.
// Item keys use the percent encoding in Occurrence::example_path. A checked
// example must still resolve every path to an actual occurrence in order.
fn occurrence_paths(schema: &mut Value, result: &str) {
    let defs = &mut schema["$defs"];
    let local = defs["LocalId"]["pattern"]
        .as_str()
        .unwrap()
        .trim_start_matches('^')
        .trim_end_matches('$');
    let segment = format!(r"{local}(?:\[(?:[A-Za-z0-9._~-]|%[A-F0-9]{{2}})+\])?");
    defs["OccurrencePath"] = json!({
        "type":"string",
        "description":"The exact step path shown in an offline example trace.",
        "pattern":format!("^{segment}(?:/{segment})*$"),
    });
    let path = json!({"$ref":"#/$defs/OccurrencePath"});
    for kind in ["Call", "ExampleEvent"] {
        if let Some(step) = defs.pointer_mut(&format!("/{kind}/properties/step")) {
            *step = path.clone();
        }
    }
    let fields = &mut defs[result]["properties"];
    fields["route"]["items"] = path.clone();
    for field in ["rule", "disclosures"] {
        fields[field]["propertyNames"] = json!({"anyOf":[{"$ref":"#/$defs/LocalId"},path]});
    }
}

// A first proposal is meaningful without a baseline. Only a comparison
// carries the original resolved changes.
fn describe_analysis(v: &mut Value) {
    let review = &mut v["$defs"]["Review"];
    let earlier = review["required"].take();
    review["required"] = json!([
        "summary",
        "digest",
        "widenings",
        "otherChanges",
        "simulations"
    ]);
    let statements = json!({"type":"array","items":{"type":"string"}});
    for key in ["widenings", "otherChanges"] {
        review["properties"][key] = statements.clone();
    }
    review["properties"]["localTables"] = json!({"type":"object", "propertyNames":{"$ref":"#/$defs/LocalId"},"additionalProperties": statements});
    review["properties"]["summary"] = json!({"$ref":"#/$defs/OwnerSummary"});
    for key in ["digest", "baselineDigest"] {
        review["properties"][key] = json!({"$ref":"#/$defs/Digest"});
    }
    review["properties"]["baselineNote"] =
        json!({"type":"string","const":crate::review::BASELINE_NOTE});
    review["dependentRequired"] = json!({"baselineDigest":earlier});
    for name in ["Simulation", "ExampleResult"] {
        v["$defs"][name]["properties"]["mode"] = json!({"type":"string","const":"synthetic"});
    }
    // Unknown counts and coverage are explicit. A terminal choice has no
    // edge or routing code and must not disappear during normalization.
    for (definition, keys) in [
        ("Simulation", &["discovered", "skipped", "coverage"][..]),
        ("Alternative", &["edge", "code"][..]),
    ] {
        let d = &mut v["$defs"][definition];
        for &key in keys {
            let item = d["properties"][key].take();
            d["properties"][key] = json!({"anyOf":[item,{"type":"null"}]});
            let required = d["required"].as_array_mut().unwrap();
            if !required.iter().any(|k| k == key) {
                required.push(json!(key));
            }
        }
    }
}

fn document<T: JsonSchema>(
    name: &str,
    kind: &str,
    version: &str,
) -> Result<Vec<u8>, serde_json::Error> {
    let mut v = serde_json::to_value(schema_for!(T))?;
    v["$id"] = json!(format!(
        "https://id.registrystack.org/schemas/flow/{name}/{name}.{version}.schema.json"
    ));
    for (member, value) in [
        (
            "apiVersion",
            format!("id.registrystack.org/formats/flow/{name}/{version}"),
        ),
        ("kind", kind.into()),
    ] {
        v["properties"][member] = json!({"type":"string","const":value});
        v["required"].as_array_mut().unwrap().push(json!(member));
    }
    let mut generator = schemars::SchemaGenerator::default();
    let _ = generator.subschema_for::<LocalId>();
    let _ = generator.subschema_for::<ExternalId>();
    if name == "report" && version == V2 {
        // The serialized plan types omit these members from the original profile.
        // Use the reader's types for their definitions here as well.
        v["$defs"]["Plan"]["properties"]["composition"] =
            json!(generator.subschema_for::<crate::Composition>());
        // One sentence for each flow that names everything that can start it.
        v["properties"]["starts"] = json!(generator.subschema_for::<Index<String>>());
        v["properties"]["rolesCompared"] = json!({"type":"boolean",
            "description":"Whether flow check compared the role names with service.yaml."});
        v["properties"]["schedulePreviews"] =
            json!(generator.subschema_for::<Index<crate::schedule::Preview>>());
        v["$defs"]["Local"]["oneOf"]
            .as_array_mut()
            .unwrap()
            .push(json!({
                "type":"object","required":["script"],"additionalProperties":false,
                "properties":{"script":{"$ref":"#/$defs/LocalId"}}
            }));
        v["$defs"]["Decision"]["properties"]["table"] =
            json!(generator.subschema_for::<crate::decision::Table>());
        v["$defs"]["Rule"]["properties"]["outputs"] =
            json!(generator.subschema_for::<Index<Value>>());
        v["$defs"]["Progress"]["properties"]["matchedRules"] =
            json!(generator.subschema_for::<Index<Vec<LocalId>>>());
        v["$defs"]["Transform"]["oneOf"]
            .as_array_mut()
            .unwrap()
            .push(json!({
                "type":"object","required":["flatten"],"additionalProperties":false,
                "properties":{"flatten":generator.subschema_for::<crate::local::Flatten>()}
            }));
        v["$defs"]["Process"]["properties"]["rechecks"] =
            json!(generator.subschema_for::<Index<crate::Recheck>>());
        v["$defs"]["Process"]["properties"]["rounds"] =
            json!(generator.subschema_for::<Index<crate::Rounds>>());
        v["$defs"]["Step"]["properties"]["wait"] = json!(generator.subschema_for::<crate::Wait>());
        v["$defs"]["Step"]["properties"]["control"] =
            json!(generator.subschema_for::<crate::Control>());
        v["$defs"]["Step"]["properties"]["sourceNames"] =
            json!(generator.subschema_for::<Index<LocalId>>());
        v["$defs"]["Kind"]["enum"].as_array_mut().unwrap().extend(
            [
                crate::Kind::Callable,
                crate::Kind::Call,
                crate::Kind::Wait,
                crate::Kind::Fork,
                crate::Kind::Join,
                crate::Kind::Recheck,
            ]
            .map(|kind| json!(kind)),
        );
        v["$defs"]["Review"]["properties"]["simulations"] =
            json!(generator.subschema_for::<Index<crate::owner_review::ExampleOutcome>>());
        v["properties"]["trace"] = json!(generator.subschema_for::<Index<Vec<String>>>());
        v["properties"]["summary"] = json!(generator.subschema_for::<crate::OwnerSummary>());
        v["properties"]["simulation"] =
            json!(generator.subschema_for::<crate::simulation::Simulation>());
        v["properties"]["target"] = json!(generator.subschema_for::<crate::target::Comparison>());
        v["properties"]["templateContracts"] =
            json!(generator.subschema_for::<crate::templates::Coverage>());
        v["properties"]["authoring"] =
            json!(generator.subschema_for::<crate::authoring::Authoring>());
        v["$defs"]["Diagnostic"]["properties"]["mapping"] =
            json!(generator.subschema_for::<crate::authoring::MappingAdvice>());
        v["properties"]["projectStatus"] =
            json!({"type":"string","enum":["valid","invalid","unknown"]});
        v["properties"]["starter"] = json!({"type":"object","required":["template","ends","next"],"properties":{
            "examples":{"type":"array","items":{"type":"string"}},"template":{"type":"string"},"ends":{"type":"array","items":{"type":"string"}},"next":{"type":"string"}
        }});
    }
    if version == V2 && matches!(name, "mapping" | "provider" | "report") {
        v["$defs"]["Activity"]["enum"]
            .as_array_mut()
            .unwrap()
            .extend([
                json!(crate::Activity::CallExternal),
                json!(crate::Activity::HttpRequest),
                json!(crate::Activity::CheckEvidence),
                json!(crate::Activity::RequestPresentation),
                json!(crate::Activity::OfferCredential),
                json!(crate::Activity::CheckCredentialStatus),
                json!(crate::Activity::ProposalOperation),
                json!(crate::Activity::AwaitProposal),
            ]);
        v["$defs"]["Operation"]["properties"]["proposal"] =
            json!(generator.subschema_for::<crate::proposal::Command>());
        v["$defs"]["Operation"]["properties"]["wait"] =
            json!(generator.subschema_for::<crate::proposal::Wait>());
        v["$defs"]["Operation"]["properties"]["evidence"] =
            json!(generator.subschema_for::<crate::evidence::Evidence>());
        let mut roles = json!(generator.subschema_for::<Index<crate::export::AnswerRole>>());
        roles["minProperties"] = json!(1);
        roles["maxProperties"] = json!(16);
        v["$defs"]["Native"]["properties"]["answerRoles"] = roles;
        v["$defs"]["Operation"]["properties"]["function"] =
            json!(generator.subschema_for::<crate::external::Function>());
        v["$defs"]["Operation"]["properties"]["http"] = json!({"oneOf":[generator.subschema_for::<crate::external::HttpRead>(),generator.subschema_for::<crate::external::HttpMapping>()]});
        v["$defs"]["Operation"]["properties"]["perItem"] = json!({"const":true,"type":"boolean"});
    }
    // Authoring embeds the provider types too. Their generated defaults
    // must not replace the version-specific members already added above.
    let definitions = v["$defs"].as_object_mut().unwrap();
    for (key, definition) in generator.take_definitions(false) {
        definitions.entry(key).or_insert(definition);
    }
    normalize(&mut v, "", version);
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
        if version == V2 {
            // imports::resolve prefixes the local source once per imported
            // package, up to its depth limit. Authored paths stay local.
            let file = &mut v["$defs"]["ProcessFile"]["properties"]["file"];
            file["description"] = json!("BPMN source path, qualified by its imported packages.");
            file["pattern"] = json!(
                r"^(?:vendor/[a-z][a-z0-9_-]{0,63}\.flowpkg#){0,16}processes/[a-z][a-z0-9_-]{0,63}\.bpmn$"
            );
            occurrence_paths(&mut v, "Progress");
            // A trace uses the same step or qualified path for every rule.
            let progress = &mut v["$defs"]["Progress"]["properties"];
            progress["matchedRules"]["propertyNames"] = progress["rule"]["propertyNames"].clone();
            // XML rule IDs are unique. Equal projected values may still repeat.
            progress["matchedRules"]["additionalProperties"]["uniqueItems"] = json!(true);
            // The DMN reader, UniqueList inputs and role set already enforce
            // uniqueness before emitting these ordered report fields.
            for (owner, field) in [
                ("Column", "codes"),
                ("Draft", "roles"),
                ("Draft", "machineRoles"),
                ("Impact", "effects"),
                ("Port", "on"),
            ] {
                v["$defs"][owner]["properties"][field]["uniqueItems"] = json!(true);
            }
            describe_analysis(&mut v);
            // These maps are present only when nonempty in the serialized plan.
            v["$defs"]["Step"]["required"]
                .as_array_mut()
                .unwrap()
                .retain(|key| key != "sources" && key != "localOutputs");
            v["$defs"]["Comparison"]["properties"]["previousDigest"] =
                json!({"$ref":"#/$defs/Digest"});
        }
    }
    if version == V2 && name == "mapping" {
        v["properties"]
            .as_object_mut()
            .unwrap()
            .remove("capabilityVersion");
        v["required"]
            .as_array_mut()
            .unwrap()
            .retain(|k| k != "capabilityVersion");
    }
    if version == V2 && matches!(name, "mapping" | "provider" | "report") {
        for (name, tag) in [("HttpRead", "fixed-read"), ("HttpMapping", "direct")] {
            let shape = &mut v["$defs"][name];
            shape["properties"]["type"] = json!({"type":"string","const":tag});
            shape["required"]
                .as_array_mut()
                .unwrap()
                .push(json!("type"));
        }
        let http = &mut v["$defs"]["HttpRead"]["properties"];
        http["responses"]["propertyNames"] =
            json!({"$ref":"#/$defs/ExternalId","pattern":"^(2[0-9]{2}|404|410|default)$"});
        http["headers"]["propertyNames"] = json!({"$ref":"#/$defs/ExternalId","enum":["Accept"]});
        let direct = &mut v["$defs"]["HttpMapping"]["properties"];
        direct["responses"]["propertyNames"] =
            json!({"$ref":"#/$defs/ExternalId","pattern":"^([1-5][0-9]{2}|default)$"});
        direct["headers"]["propertyNames"] = json!({"$ref":"#/$defs/ExternalId","maxLength":128});
        let operation = &mut v["$defs"]["Operation"];
        operation["if"] = json!({"properties":{"activity":{"const":"call-external"}}});
        let bindings = json!([{"required":["http"]},{"required":["function"]},{"required":["settings"],"properties":{"settings":{"required":["operationName"]}}}]);
        operation["then"] = json!({"required":["settings"], "properties":{"settings":{"required":["version"]}},
            "oneOf":bindings});
        // Provider signatures have no project binding. A checked plan expands
        // httpRequests into direct mappings after matching the signature.
        let unbound = json!({"not":{"anyOf":bindings}});
        operation["else"] = if name == "report" {
            json!({
                "if":{"properties":{"activity":{"const":"http-request"}}},
                "then":{
                    "required":["http"],
                    "properties":{"http":{"$ref":"#/$defs/HttpMapping"}},
                    "not":{"required":["function"]}
                },
                "else":unbound
            })
        } else {
            unbound
        };
        operation["allOf"] = json!([
            {"if":{"properties":{"activity":{"const":"http-request"}}},"then":{"required":["settings"],"properties":{"settings":{"required":["request","version"],"maxProperties":2}}},"else":{"properties":{"settings":{"not":{"required":["request"]}}}}},
            {"if":{"properties":{"activity":{"const":"proposal-operation"}}},"then":{"required":["proposal"]},"else":{"not":{"required":["proposal"]}}},
            {"if":{"properties":{"activity":{"const":"await-proposal"}}},"then":{"required":["wait"]},"else":{"not":{"required":["wait"]}}},
            {"if":{"properties":{"activity":{"enum":["check-evidence","request-presentation","offer-credential","check-credential-status"]}}},"then":{"required":["evidence"]},"else":{"not":{"required":["evidence"]}}}
        ]);
        let recovery = &mut v["$defs"]["Recovery"]["properties"];
        recovery["settlement"] = json!({"type":"string","enum":["by-key","manual"]});
        recovery["reconciliationIntervalSeconds"] =
            json!(generator.subschema_for::<registry_platform_yaml::BoundedU32<1, 31536000>>());
        recovery["keepsEveryKey"] = json!({"type":"boolean"});
    }
    if name == "project" && version == V2 {
        let direct = &mut v["$defs"]["HttpRequest"]["properties"];
        direct["responses"]["propertyNames"] =
            json!({"$ref":"#/$defs/ExternalId","pattern":"^([1-5][0-9]{2}|default)$"});
        direct["headers"]["propertyNames"] = json!({"$ref":"#/$defs/ExternalId","maxLength":128});
        let recovery = &mut v["$defs"]["Recovery"]["properties"];
        recovery["settlement"] = json!({"type":"string","enum":["by-key","manual"]});
        recovery["reconciliationIntervalSeconds"] =
            json!(generator.subschema_for::<registry_platform_yaml::BoundedU32<1, 31536000>>());
        recovery["keepsEveryKey"] = json!({"type":"boolean"});
    }
    if name == "project" {
        v["properties"]["processes"]["minProperties"] = json!(1);
        v["properties"]["processes"]["maxProperties"] = json!(64);
        for caller in ["Machine", "Page"] {
            v["$defs"][caller]["properties"]["roles"]["minItems"] = json!(1);
        }
        let callers = if version == V2 {
            "CallersV2"
        } else {
            "Callers"
        };
        v["$defs"][callers]["minProperties"] = json!(1);
        v["$defs"]["Service"]["properties"]["products"]["minItems"] = json!(1);
    }
    if version == V2 && matches!(name, "project" | "report") {
        let callable = &mut v["$defs"]["Callable"]["properties"];
        callable["inputs"]["maxProperties"] = json!(128);
        callable["returns"]["minProperties"] = json!(1);
        callable["returns"]["maxProperties"] = json!(128);
        for field in ["fields", "sources"] {
            v["$defs"]["Return"]["properties"][field]["maxProperties"] = json!(128);
        }
    }
    if version == V2 && name == "project" {
        let process = &mut v["$defs"]["ProcessV2"];
        process["allOf"] = json!([{
            "if":{"required":["callers"],"properties":{"callers":{"required":["schedule"]}}},
            "then":{"required":["asService"],"properties":{"callers":{"maxProperties":1}}}
        }]);
        process["if"] = json!({"required":["callable"]});
        process["then"] = json!({"not":{"anyOf":[{"required":["callers"]},{"required":["asService"]},{"required":["runDeadlineDays"]}]}});
    }
    if version == V2 && name == "example" {
        occurrence_paths(&mut v, "Expectation");
        v["properties"]["input"]["type"] = json!("object");
        v["$defs"]["Expectation"]["properties"]["output"]["type"] = json!("object");
        v["$defs"]["Call"]["properties"]["values"]["type"] = json!("object");
        v["properties"]["events"]["maxItems"] = json!(10000);
        v["properties"]["startAt"]["format"] = json!("date-time");
        let event = &mut v["$defs"]["ExampleEvent"];
        event["properties"]["response"]["type"] = json!("object");
        event["if"] = json!({"required":["advanceSeconds"]});
        event["then"] = json!({"not":{"anyOf":[{"required":["step"]},{"required":["response"]}]}});
        event["else"] = json!({"required":["step","response"]});
    }
    let mut bytes = serde_json::to_vec_pretty(&v)?;
    bytes.push(b'\n');
    Ok(bytes)
}

pub fn documents() -> Result<Index<Vec<u8>>, serde_json::Error> {
    Ok(Index::from([
        (
            "project.schema.json".into(),
            document::<FlowProject>("project", "FlowProject", V1)?,
        ),
        (
            "mapping.schema.json".into(),
            document::<crate::export::FlowMapping>("mapping", "FlowMapping", V1)?,
        ),
        (
            "provider.schema.json".into(),
            document::<FlowProvider>("provider", "FlowProvider", V1)?,
        ),
        (
            "example.schema.json".into(),
            document::<FlowExample>("example", "FlowExample", V1)?,
        ),
        (
            "report.schema.json".into(),
            document::<FlowReport>("report", "FlowReport", V1)?,
        ),
        ("target.schema.json".into(), crate::target::schema()?),
        (
            format!("project.{V2}.schema.json"),
            document::<crate::ProjectV2>("project", "FlowProject", V2)?,
        ),
        (
            format!("mapping.{V2}.schema.json"),
            document::<crate::export::FlowMapping>("mapping", "FlowMapping", V2)?,
        ),
        (
            format!("provider.{V2}.schema.json"),
            document::<FlowProvider>("provider", "FlowProvider", V2)?,
        ),
        (
            format!("example.{V2}.schema.json"),
            document::<crate::ExampleV2>("example", "FlowExample", V2)?,
        ),
        (
            format!("report.{V2}.schema.json"),
            document::<FlowReport>("report", "FlowReport", V2)?,
        ),
    ]))
}
