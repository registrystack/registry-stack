// SPDX-License-Identifier: Apache-2.0
//! A flat JSON Schema contributes one class. Never follow references or
//! discard constraints the generated project cannot express.

use std::collections::{BTreeMap, BTreeSet};

use registry_linkml::{ClassDef, EnumDef, Model, PermissibleValue, Range, SlotDef};
use registry_platform_canonical_json::parse_json_strict;
use serde_json::Value;

use super::resolve::{kebab_case, INLINE_VOCABULARY_THRESHOLD};

pub(super) fn read(bytes: &[u8]) -> Result<Model, String> {
    let root = parse_json_strict(bytes)
        .map_err(|_| "write one JSON Schema document without duplicate keys")?;
    check_keys(
        &root,
        "root",
        &[
            "$schema",
            "$id",
            "title",
            "description",
            "type",
            "properties",
            "required",
            "additionalProperties",
        ],
    )?;
    // The file digest identifies the input. Never dereference or publish
    // the supplied schema identifier as a class or property URI.
    if let Some(id) = text(&root, "$id")? {
        if !url::Url::parse(&id).is_ok_and(|uri| uri.fragment().is_none()) {
            return Err("use an absolute $id without a fragment".into());
        }
    }
    if root.get("$schema").is_some_and(|dialect| {
        dialect != "https://json-schema.org/draft/2020-12/schema"
            && dialect != "http://json-schema.org/draft-07/schema#"
    }) {
        return Err("use JSON Schema draft-07 or 2020-12".into());
    }
    if root["type"] != "object"
        || !matches!(
            root.get("additionalProperties"),
            None | Some(Value::Bool(false))
        )
    {
        return Err(
            "set the root type to object and omit additionalProperties or set it to false".into(),
        );
    }
    let properties = root["properties"]
        .as_object()
        .filter(|values| (1..=256).contains(&values.len()))
        .ok_or("declare 1 to 256 properties on the JSON Schema object")?;
    let mut required = BTreeSet::new();
    if let Some(list) = root.get("required") {
        for value in list
            .as_array()
            .ok_or("write required as a list of property names")?
        {
            let name = value
                .as_str()
                .ok_or("use only property names in required")?;
            if !properties.contains_key(name) || !required.insert(name) {
                return Err("list only declared properties in required, each once".into());
            }
        }
    }
    let name = text(&root, "title")?.unwrap_or_else(|| "Record".into());
    let id = format!(
        "https://example.invalid/json-schema/{}",
        name_segment(&name)?
    );
    let mut model = Model {
        id,
        name: name.clone(),
        version: None,
        license: None,
        prefixes: BTreeMap::new(),
        classes: BTreeMap::new(),
        slots: BTreeMap::new(),
        enums: BTreeMap::new(),
    };
    for (key, property) in properties {
        let slot = read_slot(&mut model, key, property, required.contains(key.as_str()))?;
        model.slots.insert(key.clone(), slot);
    }
    let class = ClassDef {
        name: name.clone(),
        uri: format!("{}/record", model.id),
        title: Some(name.clone()),
        description: text(&root, "description")?,
        is_a: None,
        mixins: Vec::new(),
        is_abstract: false,
        slots: model.slots.keys().cloned().collect(),
        slot_sensitivity: BTreeMap::new(),
        annotations: BTreeMap::new(),
        schema: name.clone(),
    };
    model.classes.insert(name, class);
    Ok(model)
}

fn read_slot(
    model: &mut Model,
    key: &str,
    property: &Value,
    required: bool,
) -> Result<SlotDef, String> {
    let uri = format!("{}/properties/{}", model.id, name_segment(key)?);
    let multivalued = property["type"] == "array";
    let scalar = if multivalued {
        check_keys(
            property,
            "array",
            &["type", "title", "description", "items"],
        )?;
        check_keys(&property["items"], "items", &["type", "format", "enum"])?;
        &property["items"]
    } else {
        check_keys(
            property,
            "property",
            &["type", "title", "description", "format", "enum"],
        )?;
        property
    };
    let range = if let Some(choices) = scalar.get("enum") {
        if scalar["type"] != "string" || scalar.get("format").is_some() {
            return Err("use enum only on an unformatted string".into());
        }
        let enum_name = format!("{key}Values");
        model.enums.insert(
            enum_name.clone(),
            EnumDef {
                name: enum_name.clone(),
                uri: format!("{uri}/enum"),
                title: Some(enum_name.clone()),
                description: None,
                values: enum_values(choices)?,
                annotations: BTreeMap::new(),
                schema: model.name.clone(),
            },
        );
        Range::Enum(enum_name)
    } else {
        Range::Type(scalar_type(scalar)?.into())
    };
    Ok(SlotDef {
        name: key.to_owned(),
        uri,
        title: Some(text(property, "title")?.unwrap_or_else(|| key.to_owned())),
        description: text(property, "description")?,
        range,
        multivalued,
        required,
        identifier: false,
        annotations: BTreeMap::new(),
        schema: model.name.clone(),
    })
}

fn check_keys(value: &Value, scope: &str, allowed: &[&str]) -> Result<(), String> {
    if !value
        .as_object()
        .is_some_and(|map| map.keys().all(|key| allowed.contains(&key.as_str())))
    {
        return Err(format!(
            "write the JSON Schema {scope} as an object using only {}",
            allowed.join(", ")
        ));
    }
    Ok(())
}

fn text(value: &Value, key: &str) -> Result<Option<String>, String> {
    value
        .get(key)
        .map(|item| {
            item.as_str()
                .filter(|s| !s.trim().is_empty())
                .map(str::to_owned)
                .ok_or_else(|| format!("write {key} as a nonempty string"))
        })
        .transpose()
}

fn name_segment(name: &str) -> Result<String, String> {
    if name.len() > 128
        || !name.bytes().any(|c| c.is_ascii_alphanumeric())
        || !name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b' ' | b'_' | b'-'))
    {
        return Err("use 1 to 128 ASCII letters, digits, spaces, hyphens or underscores for the root title and property names".into());
    }
    Ok(kebab_case(name))
}

fn scalar_type(value: &Value) -> Result<&'static str, String> {
    match (value["type"].as_str(), value.get("format")) {
        (Some("string"), None) => Ok("string"),
        (Some("string"), Some(format)) if format == "date" => Ok("date"),
        (Some("string"), Some(format)) if format == "date-time" => Ok("datetime"),
        (Some("integer"), None) => Ok("integer"),
        (Some("number"), None) => Ok("decimal"),
        (Some("boolean"), None) => Ok("boolean"),
        _ => Err("use string, integer, number or boolean, with date or date-time formats only on strings".into()),
    }
}

fn enum_values(choices: &Value) -> Result<Vec<PermissibleValue>, String> {
    // Beyond this threshold the resolver would generate an open code.
    let codes = choices
        .as_array()
        .filter(|items| (1..=INLINE_VOCABULARY_THRESHOLD).contains(&items.len()))
        .ok_or_else(|| format!("declare 1 to {INLINE_VOCABULARY_THRESHOLD} string enum values"))?;
    let mut seen = BTreeSet::new();
    let mut values = Vec::new();
    for item in codes {
        let code = item
            .as_str()
            .filter(|s| (1..=128).contains(&s.len()) && !s.chars().any(char::is_control))
            .ok_or("use string enum codes of 1 to 128 bytes without control characters")?;
        if !seen.insert(code) {
            return Err("list each string enum code only once".into());
        }
        values.push(PermissibleValue {
            text: code.into(),
            title: Some(code.into()),
            meaning: None,
            description: None,
            annotations: BTreeMap::new(),
        });
    }
    Ok(values)
}

#[cfg(test)]
mod tests {
    use super::read;
    use registry_linkml::Range;
    use serde_json::json;

    #[test]
    fn imports_one_object_with_scalar_fields_and_closed_choices() {
        let schema = json!({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "title": "Sample Record", "type": "object", "additionalProperties": false,
            "description": "One entry", "required": ["enabled", "tags"],
            "properties": {
                "enabled": {"type": "boolean", "title": "Enabled", "description": "Current flag"},
                "count": {"type": "integer"},
                "amount": {"type": "number"},
                "day": {"type": "string", "format": "date"},
                "instant": {"type": "string", "format": "date-time"},
                "tags": {"type": "array", "items": {"type": "string", "enum": ["z", "a"]}}
            }
        });
        let model = read(schema.to_string().as_bytes()).unwrap();
        let class = &model.classes["Sample Record"];
        assert_eq!(class.description.as_deref(), Some("One entry"));
        assert_eq!(model.induced_slots(&class.name).unwrap().len(), 6);
        assert!(url::Url::parse(&class.uri).is_ok());
        for (name, kind) in [
            ("enabled", "boolean"),
            ("count", "integer"),
            ("amount", "decimal"),
            ("day", "date"),
            ("instant", "datetime"),
        ] {
            let slot = &model.slots[name];
            assert_eq!(slot.range, Range::Type(kind.into()));
            assert_eq!(slot.required, name == "enabled");
            assert!(!slot.multivalued && !slot.identifier);
            assert!(url::Url::parse(&slot.uri).is_ok());
        }
        assert_eq!(model.slots["enabled"].title.as_deref(), Some("Enabled"));
        assert_eq!(
            model.slots["enabled"].description.as_deref(),
            Some("Current flag")
        );
        let tags = &model.slots["tags"];
        assert!(tags.required && tags.multivalued);
        let Range::Enum(name) = &tags.range else {
            panic!("expected a closed enumeration");
        };
        let choices = &model.enums[name];
        assert!(url::Url::parse(&choices.uri).is_ok());
        assert_eq!(choices.values[0].text, "z");
        assert_eq!(choices.values[1].text, "a");
    }

    #[test]
    fn untitled_object_has_one_default_class() {
        let model = read(
            br#"{
                "$schema": "http://json-schema.org/draft-07/schema#",
                "type": "object", "properties": {"id":{"type":"string"}}
            }"#,
        )
        .unwrap();
        assert_eq!(model.classes["Record"].slots, ["id"]);
        assert_eq!(model.slots["id"].title.as_deref(), Some("id"));
        assert!(!model.slots["id"].identifier);
    }

    #[test]
    fn bounds_names_and_the_number_of_fields_before_derivation() {
        let mut fields = serde_json::Map::new();
        for i in 0..256 {
            fields.insert(format!("field_{i}"), json!({"type":"string"}));
        }
        let mut schema = json!({"type":"object", "properties":fields});
        assert_eq!(
            read(schema.to_string().as_bytes()).unwrap().slots.len(),
            256
        );
        schema["title"] = json!("x".repeat(129));
        assert!(read(schema.to_string().as_bytes()).is_err());
        schema["title"] = json!("Example");
        schema["properties"]["extra"] = json!({"type":"boolean"});
        assert!(read(schema.to_string().as_bytes()).is_err());
    }

    #[test]
    fn refuses_ambiguous_or_unsupported_schemas_without_echoing_input() {
        for schema in [
            r#"{"type":"object","properties":{"x":{"type":"integer","type":"string"}}}"#,
            r#"{"type":"object","properties":{"x":{"type":"string"},"x":{"type":"string"}}}"#,
            r#"{"type":"object","properties":{}}"#,
            r#"{"type":"object","properties":{"x":{"type":"string"}},"required":["private"]}"#,
            r#"{"type":"object","properties":{"x":{"type":"string"}},"required":["x","x"]}"#,
            r#"{"type":"object","properties":{"x":{"type":"string"}},"additionalProperties":true}"#,
            r#"{"type":"object","properties":{"x":{"type":"string"}},"allOf":[]}"#,
            r#"{"type":"object","properties":{"x":{"type":"string"}},"title":null}"#,
            r#"{"type":"object","properties":{"x":{"type":"string"}},"$schema":"private"}"#,
            r#"{"type":"object","properties":{"private\n":{"type":"string"}}}"#,
        ] {
            let error = read(schema.as_bytes()).unwrap_err();
            assert!(!error.contains("private"));
        }
        for property in [
            json!({"$ref": "https://private.invalid"}),
            json!({"type": "object", "properties": {}}),
            json!({"type": "array", "items": {"type": "array"}}),
            json!({"type": "array", "items": {"type": "string"}, "enum": [["x"]]}),
            json!({"type": "array", "items": {"type": "integer", "minimum": 1}}),
            json!({"type": ["string", "null"]}),
            json!({"type": "string", "format": "private"}),
            json!({"type": "string", "enum": ["private", "private"]}),
            json!({"type": "string", "enum": ["a"], "format": "date"}),
            json!({"type": "integer", "enum": ["a"]}),
            json!({"type": "string", "enum": []}),
            json!({"type": "string", "enum": [1]}),
            json!({"type": "string", "enum": ["a".repeat(129)]}),
            json!({"type": "string", "enum": (0..301).map(|n| n.to_string()).collect::<Vec<_>>()}),
            json!({"type": "string", "private": true}),
        ] {
            let schema = json!({"type": "object", "properties": {"private": property}});
            let error = read(schema.to_string().as_bytes()).unwrap_err();
            assert!(!error.contains("private"));
        }
    }
}
