// SPDX-License-Identifier: Apache-2.0
//! Example answers read from a product's OpenAPI document, to try a client's
//! decoder on every response the server can send.
//!
//! The examples come from the schemas, so nobody keeps a copy of an answer
//! beside a test: a member, a value or an operation added to the document is
//! in the next run.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};

use jsonschema::{Draft, JSONSchema};
use serde_json::{json, Map, Value};

/// One of these fits every text pattern the products publish.
const TEXTS: [&str; 9] = [
    "example",
    "2026-01-02",
    "6f1c2f4e-3a7b-4c1d-9e2f-0a1b2c3d4e5f",
    "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
    "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
    "https://service.example/path",
    "text/plain",
    "/path",
    "GET",
];

/// How often the examples of a schema are made, each time with the values of
/// its members in another combination.
const SHIFTS: u32 = 6;

/// The example answers of every JSON success response in `document`, by the
/// name of the response's schema component. A schema written in place goes by
/// its operation, such as `GET /health`.
///
/// The first example of a schema has its required members only. The others
/// have every member, and between them each value of each `enum` and each
/// branch of each `oneOf` and `anyOf`. Every example is valid under the schema.
///
/// # Panics
///
/// When no example of a response is valid.
#[must_use]
pub fn openapi_response_examples(document: &Value) -> BTreeMap<String, Vec<Value>> {
    let mut examples = BTreeMap::new();
    for (name, schema) in response_schemas(document) {
        let mut values = Vec::new();
        for shift in 0..SHIFTS {
            let generator = Generator {
                document,
                shift,
                open: RefCell::default(),
                seconds: Cell::new(0),
            };
            for value in generator.examples(schema) {
                if !values.contains(&value) {
                    values.push(value);
                }
            }
        }
        let mut whole = schema.clone();
        whole["components"] = document["components"].clone();
        let schema = compile(&whole);
        values.retain(|value| schema.is_valid(value));
        assert!(
            !values.is_empty(),
            "no example of {name} is valid; teach openapi_examples.rs the keyword it uses"
        );
        examples.insert(name, values);
    }
    assert!(!examples.is_empty(), "the document has no JSON response");
    examples
}

/// The value a client makes of a body, as JSON, or `None` when it refuses it.
pub type ClientDecoder = fn(&[u8]) -> Option<Value>;

/// How a client reads one response component.
#[derive(Clone, Copy)]
pub enum ClientReads {
    /// The client ignores a member it does not know.
    Open(ClientDecoder),
    /// The client refuses a member it does not know, because a digest or a
    /// signature covers the contents.
    Closed(ClientDecoder),
    /// This client has no method for the operation.
    Never,
}

/// Requires `reads` to name every response component of `document`, and the
/// client to accept each example of each component it reads, to keep every
/// member of it, and to accept it also with a member it does not know.
///
/// # Panics
///
/// When a component is not named, or a decoder answers otherwise.
#[track_caller]
pub fn assert_client_decodes_openapi(document: &Value, reads: &[(&str, ClientReads)]) {
    let examples = openapi_response_examples(document);
    let reads: BTreeMap<&str, ClientReads> = reads.iter().copied().collect();
    let mut constants = BTreeSet::new();
    collect_constants(document, &mut constants);
    let mut findings = Vec::new();
    for name in reads.keys().filter(|name| !examples.contains_key(**name)) {
        findings.push(format!("  {name}: no operation answers this component"));
    }
    for (name, values) in &examples {
        let (decode, closed) = match reads.get(name.as_str()) {
            Some(ClientReads::Open(decode)) => (*decode, false),
            Some(ClientReads::Closed(decode)) => (*decode, true),
            Some(ClientReads::Never) => continue,
            None => {
                findings.push(format!(
                    "  {name}: the test does not say how the client reads it"
                ));
                continue;
            }
        };
        let mut sent = BTreeMap::new();
        let mut kept = BTreeMap::new();
        let refused = values.iter().find(|value| match read(decode, value) {
            Some(answer) => {
                members(value, "", &mut sent);
                members(&answer, "", &mut kept);
                false
            }
            None => true,
        });
        if let Some(refused) = refused {
            findings.push(format!("  {name}: the client refuses {refused}"));
            continue;
        }
        // Over all examples, because a client may leave out a default value.
        for (path, values) in sent {
            // A member with one possible value tells the caller nothing.
            if !kept.contains_key(&path) && !values.is_subset(&constants) {
                findings.push(format!("  {name}: the client drops {path}"));
            }
        }
        let mut later = values.iter().filter_map(with_a_later_member);
        if later.any(|value| read(decode, &value).is_some() == closed) {
            findings.push(format!(
                "  {name}: the client {} a member it does not know",
                if closed { "accepts" } else { "refuses" }
            ));
        }
    }
    assert!(
        findings.is_empty(),
        "the client does not read what the server sends:\n{}",
        findings.join("\n")
    );
}

/// The answer with one more member at its top level, in each item of a list.
/// `None` when the answer holds no object.
fn with_a_later_member(value: &Value) -> Option<Value> {
    match value {
        Value::Object(members) => {
            let mut members = members.clone();
            members.insert("memberOfALaterRelease".to_owned(), json!(true));
            Some(Value::Object(members))
        }
        Value::Array(items) if !items.is_empty() => items.iter().map(with_a_later_member).collect(),
        _ => None,
    }
}

fn read(decode: ClientDecoder, value: &Value) -> Option<Value> {
    decode(&serde_json::to_vec(value).expect("JSON serializes"))
}

/// Adds each value of each member of `value` that is not null, by its path.
fn members(value: &Value, path: &str, found: &mut BTreeMap<String, BTreeSet<String>>) {
    match value {
        Value::Object(object) => {
            for (name, member) in object.iter().filter(|(_, member)| !member.is_null()) {
                let path = format!("{path}/{name}");
                members(member, &path, found);
                found.entry(path).or_default().insert(member.to_string());
            }
        }
        Value::Array(items) => items.iter().for_each(|item| members(item, path, found)),
        _ => {}
    }
}

/// Adds each value that is the only one its schema allows.
fn collect_constants(schema: &Value, found: &mut BTreeSet<String>) {
    match schema {
        Value::Object(object) => {
            found.extend(object.get("const").map(Value::to_string));
            if let Some([only]) = schema["enum"].as_array().map(Vec::as_slice) {
                found.insert(only.to_string());
            }
            object
                .values()
                .for_each(|value| collect_constants(value, found));
        }
        Value::Array(items) => items.iter().for_each(|item| collect_constants(item, found)),
        _ => {}
    }
}

fn compile(schema: &Value) -> JSONSchema {
    JSONSchema::options()
        .with_draft(Draft::Draft202012)
        .should_validate_formats(true)
        .compile(schema)
        .unwrap_or_else(|error| panic!("the schema does not compile: {error}"))
}

fn response_schemas(document: &Value) -> BTreeMap<String, &Value> {
    let mut schemas = BTreeMap::new();
    let paths = document["paths"].as_object();
    for (path, item) in paths.expect("the OpenAPI document has paths") {
        for (method, operation) in item.as_object().into_iter().flatten() {
            for (status, response) in operation["responses"].as_object().into_iter().flatten() {
                let Some(schema) = response["content"]["application/json"].get("schema") else {
                    continue;
                };
                if status.starts_with('2') {
                    let component = schema["$ref"]
                        .as_str()
                        .and_then(|reference| reference.strip_prefix("#/components/schemas/"));
                    let name = component.map_or_else(
                        || format!("{} {path}", method.to_ascii_uppercase()),
                        str::to_owned,
                    );
                    schemas.insert(name, schema);
                }
            }
        }
    }
    schemas
}

struct Generator<'a> {
    document: &'a Value,
    shift: u32,
    /// The references being followed.
    open: RefCell<Vec<String>>,
    /// The seconds of the next example time.
    seconds: Cell<u32>,
}

impl Generator<'_> {
    /// The examples of `schema`, the one with the fewest members first.
    fn examples(&self, schema: &Value) -> Vec<Value> {
        if let Some(reference) = schema["$ref"].as_str() {
            let target = reference
                .strip_prefix('#')
                .and_then(|pointer| self.document.pointer(pointer))
                .unwrap_or_else(|| panic!("the reference {reference} does not resolve"));
            if self.open.borrow().iter().any(|open| open == reference) {
                return Vec::new(); // The schema contains itself: stop here.
            }
            self.open.borrow_mut().push(reference.to_owned());
            let examples = self.examples(target);
            self.open.borrow_mut().pop();
            return examples;
        }
        if let Some(constant) = schema.get("const") {
            return vec![constant.clone()];
        }
        if let Some(values) = schema["enum"].as_array() {
            return values.clone();
        }
        if schema["allOf"].is_array() || schema["oneOf"].is_array() || schema["anyOf"].is_array() {
            return self.composed(schema);
        }
        let types = match &schema["type"] {
            Value::Array(types) => types.iter().filter_map(Value::as_str).collect(),
            Value::String(one) => vec![one.as_str()],
            _ if schema["properties"].is_object() => vec!["object"],
            _ => vec!["any"],
        };
        types
            .into_iter()
            .flat_map(|kind| self.of_type(kind, schema))
            .collect()
    }

    /// One schema for each choice of branch, with the keywords that stand
    /// beside the composition merged into it.
    fn composed(&self, schema: &Value) -> Vec<Value> {
        let mut base = schema.as_object().expect("a schema is an object").clone();
        let all = base.remove("allOf");
        let one = base.remove("oneOf");
        let any = base.remove("anyOf");
        for member in all.iter().filter_map(Value::as_array).flatten() {
            self.merge(&mut base, member);
        }
        let mut choices = vec![base];
        for branches in [one, any].iter().flatten().filter_map(Value::as_array) {
            choices = choices
                .iter()
                .flat_map(|choice| {
                    branches.iter().map(|branch| {
                        let mut merged = choice.clone();
                        self.merge(&mut merged, branch);
                        merged
                    })
                })
                .collect();
        }
        choices
            .into_iter()
            .flat_map(|choice| self.examples(&Value::Object(choice)))
            .collect()
    }

    fn merge(&self, into: &mut Map<String, Value>, from: &Value) {
        let mut from = from;
        while let Some(reference) = from["$ref"].as_str() {
            from = self
                .document
                .pointer(&reference[1..])
                .expect("the reference resolves");
        }
        for (keyword, value) in from.as_object().into_iter().flatten() {
            match (into.get_mut(keyword), value) {
                (Some(Value::Object(members)), Value::Object(added)) => {
                    for (name, member) in added {
                        match members.get_mut(name) {
                            Some(Value::Object(existing)) => self.merge(existing, member),
                            _ => {
                                members.insert(name.clone(), member.clone());
                            }
                        }
                    }
                }
                (Some(Value::Array(items)), Value::Array(added)) if keyword == "required" => {
                    items.extend(added.iter().cloned());
                }
                _ => {
                    into.insert(keyword.clone(), value.clone());
                }
            }
        }
    }

    fn of_type(&self, kind: &str, schema: &Value) -> Vec<Value> {
        match kind {
            "object" => self.objects(schema),
            "array" => self.arrays(schema),
            "boolean" => vec![json!(true), json!(false)],
            "null" => vec![Value::Null],
            "integer" | "number" => {
                let least = schema["minimum"].as_i64().unwrap_or(0);
                let most = schema["maximum"].as_i64().unwrap_or(i64::MAX);
                vec![json!(least.max(1).min(most))]
            }
            "string" if schema["format"] == "date-time" => {
                // Each time is later than the one before, in member order.
                let second = self.seconds.get();
                self.seconds.set((second + 1) % 86_400);
                let (hour, minute, second) = (second / 3600, second / 60 % 60, second % 60);
                vec![json!(format!(
                    "2026-01-02T{hour:02}:{minute:02}:{second:02}Z"
                ))]
            }
            "string" => vec![json!(example_text(schema))],
            _ => vec![json!("example")],
        }
    }

    fn arrays(&self, schema: &Value) -> Vec<Value> {
        let least = schema["minItems"].as_u64().unwrap_or(0);
        let mut arrays: Vec<Value> = match schema.get("items") {
            Some(items) => self
                .examples(items)
                .into_iter()
                .map(|item| json!([item]))
                .collect(),
            None => Vec::new(),
        };
        if least == 0 {
            arrays.insert(0, json!([]));
        }
        arrays
    }

    fn objects(&self, schema: &Value) -> Vec<Value> {
        let required: BTreeSet<&str> = schema["required"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect();
        let mut members: Vec<(&str, Vec<Value>)> = Vec::new();
        for (name, member) in schema["properties"].as_object().into_iter().flatten() {
            if *member == json!(false) {
                continue;
            }
            let values = self.examples(member);
            if !values.is_empty() {
                members.push((name, values));
            } else if required.contains(name.as_str()) {
                return Vec::new();
            }
        }
        if schema["additionalProperties"].is_object() {
            members.push(("example", self.examples(&schema["additionalProperties"])));
        } else if members.is_empty()
            && (schema["minProperties"].is_u64() || schema["additionalProperties"] == true)
        {
            // A free-form map needs a populated example as well as the empty
            // one so omission of an empty default cannot mask a dropped map.
            members.push(("example", vec![json!("example")]));
        }
        for (pattern, member) in schema["patternProperties"]
            .as_object()
            .into_iter()
            .flatten()
        {
            let name = example_text(&json!({"pattern": pattern}));
            members.push((name, self.examples(member)));
        }
        members.retain(|(_, values)| !values.is_empty());
        let least = members
            .iter()
            .filter(|(name, _)| required.contains(name))
            .map(|(name, values)| ((*name).to_owned(), values[0].clone()))
            .collect();
        let mut objects = vec![Value::Object(least)];
        let count = members.iter().map(|(_, values)| values.len()).max();
        for index in 0..count.unwrap_or(0) {
            let full = members
                .iter()
                .enumerate()
                .map(|(position, (name, values))| {
                    // Bit by bit of its position, a member moves on by one, so
                    // that any two members meet in more than one combination.
                    let moved = (position << 1 >> self.shift) & 1;
                    let value = &values[(index + moved) % values.len()];
                    ((*name).to_owned(), value.clone())
                })
                .collect();
            objects.push(Value::Object(full));
        }
        objects
    }
}

/// The first of `TEXTS` that is valid under `schema`.
fn example_text(schema: &Value) -> &'static str {
    let mut leaf = schema.clone();
    leaf["type"] = json!("string");
    let leaf = compile(&leaf);
    TEXTS
        .into_iter()
        .find(|text| leaf.is_valid(&json!(text)) && fits_format(schema, text))
        .unwrap_or_else(|| panic!("no example text fits {schema}; add one to TEXTS"))
}

/// The formats the validator does not know or checks loosely.
fn fits_format(schema: &Value, text: &str) -> bool {
    match schema["format"].as_str() {
        Some("uuid") => text.len() == 36,
        Some("uri") => text.starts_with("https://"),
        Some("date") => text.len() == 10 && text.starts_with("2026-"),
        _ => true,
    }
}

#[cfg(test)]
mod tests {
    use serde::{de::DeserializeOwned, Deserialize, Serialize};

    use super::*;

    fn document() -> Value {
        json!({
            "paths": {"/things": {"get": {"responses": {
                "200": {"content": {"application/json": {
                    "schema": {"$ref": "#/components/schemas/Thing"},
                }}},
                "400": {"content": {"application/json": {"schema": {}}}},
            }}}},
            "components": {"schemas": {
                "Thing": {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["id", "state"],
                    "properties": {
                        "id": {"type": "string", "format": "uuid"},
                        "state": {"enum": ["open", "closed"]},
                        "digest": {"type": ["string", "null"], "pattern": "^sha256:[0-9a-f]{64}$"},
                        "part": {"oneOf": [
                            {"$ref": "#/components/schemas/Part"}, {"type": "null"},
                        ]},
                    },
                },
                "Part": {
                    "type": "object",
                    "required": ["count"],
                    "properties": {"count": {"type": "integer", "minimum": 3}},
                },
            }},
        })
    }

    #[derive(Deserialize, Serialize)]
    struct Thing {
        id: String,
        state: State,
        digest: Option<String>,
        part: Option<Value>,
    }

    #[derive(Deserialize, Serialize)]
    #[serde(rename_all = "lowercase")]
    enum State {
        Open,
        Closed,
    }

    fn decodes<T: DeserializeOwned + Serialize>(body: &[u8]) -> Option<Value> {
        serde_json::to_value(serde_json::from_slice::<T>(body).ok()?).ok()
    }

    #[test]
    fn examples_hold_the_least_answer_and_every_value() {
        let examples = &openapi_response_examples(&document())["Thing"];
        assert_eq!(examples[0].as_object().unwrap().len(), 2);
        let has = |pointer: &str, value: Value| {
            examples
                .iter()
                .any(|example| example.pointer(pointer) == Some(&value))
        };
        assert!(has("/state", json!("open")) && has("/state", json!("closed")));
        assert!(has("/part/count", json!(3)) && has("/part", Value::Null));
        assert!(has("/digest", Value::Null) && has("/digest", json!(TEXTS[3])));
    }

    #[test]
    fn free_form_maps_include_an_entry_to_round_trip() {
        let mut api = document();
        api["components"]["schemas"]["Thing"]["properties"]["result"] =
            json!({"type": "object", "additionalProperties": true});
        let examples = &openapi_response_examples(&api)["Thing"];
        assert!(examples.iter().any(|answer| answer["result"] == json!({})));
        assert!(examples
            .iter()
            .any(|answer| answer["result"]["example"] == "example"));
    }

    const OPEN: [(&str, ClientReads); 1] = [("Thing", ClientReads::Open(decodes::<Thing>))];

    #[test]
    fn a_client_that_reads_every_answer_passes() {
        assert_client_decodes_openapi(&document(), &OPEN);
        assert_client_decodes_openapi(&document(), &[("Thing", ClientReads::Never)]);
    }

    #[test]
    #[should_panic(expected = "Thing: the test does not say how the client reads it")]
    fn a_response_the_test_does_not_name_fails() {
        assert_client_decodes_openapi(&document(), &[]);
    }

    #[test]
    #[should_panic(expected = "Thing: the client refuses {")]
    fn a_value_the_client_does_not_know_fails() {
        let mut changed = document();
        changed["components"]["schemas"]["Thing"]["properties"]["state"]["enum"]
            .as_array_mut()
            .unwrap()
            .push(json!("lost"));
        assert_client_decodes_openapi(&changed, &OPEN);
    }

    #[derive(Deserialize, Serialize)]
    struct ForgetfulThing {
        id: String,
        state: State,
        part: Option<Value>,
    }

    #[test]
    #[should_panic(expected = "Thing: the client drops /digest")]
    fn a_member_the_client_does_not_keep_fails() {
        let reads = [("Thing", ClientReads::Open(decodes::<ForgetfulThing>))];
        assert_client_decodes_openapi(&document(), &reads);
    }

    #[derive(Deserialize, Serialize)]
    #[serde(deny_unknown_fields)]
    struct ClosedThing {
        id: String,
        state: State,
        digest: Option<String>,
        part: Option<Value>,
    }

    #[test]
    #[should_panic(expected = "Thing: the client refuses a member it does not know")]
    fn a_client_that_refuses_a_later_member_fails() {
        let reads = [("Thing", ClientReads::Open(decodes::<ClosedThing>))];
        assert_client_decodes_openapi(&document(), &reads);
    }

    #[test]
    #[should_panic(expected = "Thing: the client accepts a member it does not know")]
    fn a_closed_answer_must_refuse_a_later_member() {
        let closed = [("Thing", ClientReads::Closed(decodes::<ClosedThing>))];
        assert_client_decodes_openapi(&document(), &closed);
        let closed = [("Thing", ClientReads::Closed(decodes::<Thing>))];
        assert_client_decodes_openapi(&document(), &closed);
    }
}
