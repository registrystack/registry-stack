// SPDX-License-Identifier: Apache-2.0
//! Accept only the local LinkML subset we can project without dropping constraints.
//! The bundle reader resolves references but deliberately ignores arbitrary extension keys.

use std::collections::BTreeSet;

use registry_linkml::reader::LINKML_TYPES;
use registry_linkml::{read_bundle, Model, ReadError};
use registry_platform_yaml::{Node, NodeValue, Reader};
use serde_norway::{Mapping, Value};

use super::resolve::INLINE_VOCABULARY_THRESHOLD;

const INVALID: &str = "Use one LinkML YAML mapping with unique text keys, without anchors or tags.";
const LOCAL: &str = "https://example.invalid/linkml/";

pub(super) fn read(bytes: &[u8]) -> Result<Model, String> {
    let node = Reader::new("LinkML")
        .scan(bytes)
        .map_err(|_| INVALID)?
        .ok_or(INVALID)?;
    let mut schema = ordered_value(node)?;
    let root = checked(
        &mut schema,
        "schema",
        &[
            "name",
            "id",
            "license",
            "version",
            "imports",
            "prefixes",
            "default_prefix",
            "default_range",
            "classes",
            "slots",
            "enums",
        ],
    )?;
    if !root.get("name").is_some_and(valid_name) {
        return Err("Give the LinkML schema a name of 1 to 128 bytes.".into());
    }
    if let Some(imports) = root.get("imports") {
        let allowed = imports.as_sequence().is_some_and(|list| {
            list.is_empty() || list.len() == 1 && list[0].as_str() == Some("linkml:types")
        });
        if !allowed {
            return Err("Supply one self-contained LinkML schema. Only imports: [linkml:types] is supported.".into());
        }
    }
    if !root.contains_key("default_prefix") {
        let prefixes = section(root, "prefixes")?;
        if prefixes.contains_key("_local") {
            return Err("Set default_prefix explicitly when the schema declares _local.".into());
        }
        prefixes.insert("_local".into(), LOCAL.into());
        root.insert("default_prefix".into(), "_local".into());
    }
    check_classes(section(root, "classes")?)?;
    let slots = section(root, "slots")?;
    if slots.len() > 512 {
        return Err("Use at most 512 slot definitions in one LinkML schema.".into());
    }
    for (name, slot) in slots {
        definition(
            name,
            slot,
            "slot",
            &["slot_uri", "range", "required", "identifier", "multivalued"],
        )?;
    }
    check_enums(section(root, "enums")?)?;

    let yaml = serde_norway::to_string(&schema).map_err(|_| INVALID)?;
    let model = read_bundle(&[(LOCAL, &yaml)]).map_err(|error| match error {
        ReadError::UnknownRange { .. } => {
            "Use a built-in LinkML range or a class or enum declared in this file."
        }
        ReadError::UnknownReference { .. } => {
            "Check that each LinkML class and slot reference has a local definition."
        }
        ReadError::UnknownPrefix { .. } => {
            "Declare each LinkML prefix used by a definition in this file."
        }
        _ => "Check the LinkML definitions, ranges, and boolean flags.",
    })?;
    if model
        .classes
        .keys()
        .any(|name| model.enums.contains_key(name))
        || model
            .classes
            .keys()
            .chain(model.enums.keys())
            .any(|name| LINKML_TYPES.contains(&name.as_str()))
    {
        return Err(
            "Avoid ambiguous LinkML ranges. Give classes, enums and built-in types distinct names."
                .into(),
        );
    }
    for name in model.classes.keys() {
        model
            .induced_slots(name)
            .map_err(|_| "Remove the LinkML inheritance cycle.")?;
    }
    Ok(model)
}

// Limit the graph before read_bundle walks induced slots for every class.
// Single inheritance keeps the number of ancestor visits linear per class.
fn check_classes(classes: &mut Mapping) -> Result<(), String> {
    if classes.len() > 128 {
        return Err("Use at most 128 classes in one LinkML schema.".into());
    }
    let mut count = 0;
    for (name, class) in classes {
        if ["mixins", "attributes", "slot_usage"]
            .iter()
            .any(|key| class.get(*key).is_some())
        {
            return Err("Use class slots and a single is_a parent. LinkML mixins, attributes and slot_usage are unsupported.".into());
        }
        let class = definition(
            name,
            class,
            "class",
            &["abstract", "class_uri", "is_a", "slots"],
        )?;
        if let Some(slots) = class.get("slots") {
            let slots = slots
                .as_sequence()
                .ok_or("List each class's slots by name.")?;
            count += slots.len();
            if count > 4096 {
                return Err("Use at most 4096 slot references across all LinkML classes.".into());
            }
            let mut names = BTreeSet::new();
            if !slots
                .iter()
                .all(|slot| valid_name(slot) && names.insert(slot.as_str()))
            {
                return Err(
                    "Use text slot names with no duplicate entries in a LinkML class.".into(),
                );
            }
        }
    }
    Ok(())
}

fn check_enums(enums: &mut Mapping) -> Result<(), String> {
    let mut count = 0;
    for (name, item) in enums {
        let item = definition(name, item, "enum", &["enum_uri", "permissible_values"])?;
        let values = section(item, "permissible_values")?;
        count += values.len();
        if values.is_empty() || values.len() > INLINE_VOCABULARY_THRESHOLD || count > 4096 {
            return Err(format!("Use 1 to {INLINE_VOCABULARY_THRESHOLD} permissible_values per LinkML enum and at most 4096 in total."));
        }
        for (code, value) in values {
            if value.is_null() {
                *value = Mapping::new().into();
            }
            definition(code, value, "enum value", &["meaning"])?;
        }
    }
    Ok(())
}

fn valid_name(name: &Value) -> bool {
    name.as_str()
        .is_some_and(|s| !s.trim().is_empty() && s.len() <= 128 && !s.chars().any(char::is_control))
}

fn section<'a>(root: &'a mut Mapping, key: &str) -> Result<&'a mut Mapping, String> {
    root.entry(key.into())
        .or_insert_with(|| Mapping::new().into())
        .as_mapping_mut()
        .ok_or_else(|| format!("Use a mapping for LinkML {key}."))
}

fn definition<'a>(
    name: &Value,
    value: &'a mut Value,
    kind: &str,
    keys: &[&str],
) -> Result<&'a mut Mapping, String> {
    if !valid_name(name) {
        return Err(format!(
            "Use a LinkML {kind} name of 1 to 128 bytes without control characters."
        ));
    }
    let body = checked(value, kind, keys)?;
    body.entry("title".into()).or_insert_with(|| name.clone());
    Ok(body)
}

fn checked<'a>(node: &'a mut Value, kind: &str, keys: &[&str]) -> Result<&'a mut Mapping, String> {
    let body = node
        .as_mapping_mut()
        .ok_or_else(|| format!("Use a mapping for each LinkML {kind}."))?;
    for (key, value) in body.iter() {
        let key = key.as_str().ok_or(INVALID)?;
        // The bundle reader accepts any scalar where it expects text. Keep
        // a boolean or number from silently naming a range or parent class.
        let text = value.as_str().is_some_and(|s| !s.trim().is_empty());
        let supported = match key {
            "title" | "description" => text,
            _ if !keys.contains(&key) => false,
            "imports" | "classes" | "slots" | "enums" | "prefixes" | "permissible_values" => {
                !value.is_null()
            }
            "abstract" | "required" | "multivalued" | "identifier" => value.is_bool(),
            "version" => text || value.is_number(),
            _ => text,
        };
        if !supported {
            return Err(format!(
                "Unsupported or empty LinkML {kind} property. Use title, description or {}.",
                keys.join(", ")
            ));
        }
    }
    Ok(body)
}

// Keep permissible_values in source order across the handoff to the bundle reader.
// The platform scanner already refused aliases, tags, duplicate keys and extra documents.
fn ordered_value(node: Node) -> Result<Value, String> {
    match node.value {
        NodeValue::Mapping(entries) => {
            let mut map = Mapping::new();
            for entry in entries {
                map.insert(entry.key.into(), ordered_value(entry.value)?);
            }
            Ok(map.into())
        }
        NodeValue::String(text) if text.text.len() > 2048 => {
            Err("Keep each LinkML text value within 2048 bytes.".into())
        }
        NodeValue::String(text) => Ok(text.text.into()),
        _ => serde_norway::to_value(node.to_json_value()).map_err(|_| INVALID.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use registry_linkml::Range;

    #[test]
    fn reads_local_slots_inheritance_and_enums_without_a_prefix() {
        let model = read(
            br#"name: sample
imports: [linkml:types]
classes:
  Base: {abstract: true, slots: [code]}
  Item: {is_a: Base, slots: [kind]}
slots:
  code: {identifier: true}
  kind: {range: Kind, required: true}
enums:
  Kind:
    permissible_values:
      second:
      first: {description: A kind}
"#,
        )
        .unwrap();
        let slots = model.induced_slots("Item").unwrap();
        assert_eq!(
            model.classes["Item"].uri,
            "https://example.invalid/linkml/Item"
        );
        assert_eq!(model.classes["Item"].title.as_deref(), Some("Item"));
        assert_eq!(slots[0].title.as_deref(), Some("code"));
        assert_eq!(slots.len(), 2);
        assert!(slots[0].identifier);
        assert_eq!(slots[0].range, Range::Type("string".into()));
        assert!(slots[1].required);
        assert_eq!(slots[1].range, Range::Enum("Kind".into()));
        assert_eq!(model.enums["Kind"].values[0].text, "second");
    }

    #[test]
    fn keeps_explicit_prefixes_and_default_range() {
        let model = read(
            b"name: sample\nprefixes: {ex: 'https://example.org/'}\ndefault_prefix: ex\n\
              default_range: integer\nclasses: {Item: {slots: [count]}}\nslots: {count: {}}\n",
        )
        .unwrap();
        assert_eq!(model.slots["count"].uri, "https://example.org/count");
        assert_eq!(model.slots["count"].range, Range::Type("integer".into()));
    }

    #[test]
    fn refuses_ambiguous_or_unmodelled_features_without_printing_source_values() {
        for (body, hint) in [
            (
                "imports: ['https://example.org/private-value']",
                "linkml:types",
            ),
            ("imports: [linkml:types, private-value]", "linkml:types"),
            ("classes: {Item: {attributes: {code: {}}}}", "attributes"),
            ("classes: {Item: {mixins: [Base, Base]}}", "mixins"),
            (
                "classes: {Item: {slot_usage: {code: {required: true}}}}",
                "slot_usage",
            ),
            ("classes: {Item: {slots: [code, code]}}", "duplicate"),
            ("slots: {code: {pattern: private-value}}", "slot"),
            ("slots: {code: {range: private-value}}", "range"),
            ("slots: {code: {}, code: {}}", "YAML"),
            ("types: {private-value: {typeof: string}}", "schema"),
            (
                "classes: {Item: {}}\nenums: {Item: {permissible_values: {one: {}}}}",
                "ambiguous",
            ),
            ("classes: {string: {}}", "ambiguous"),
            (
                "enums: {integer: {permissible_values: {one: {}}}}",
                "ambiguous",
            ),
            ("classes: {A: {is_a: B}, B: {is_a: A}}", "inheritance"),
            (
                "enums: {Kind: {permissible_values: {}}}",
                "permissible_values",
            ),
            ("slots: {code: {range: null}}", "slot"),
            (
                "classes: {'false': {}}\nslots: {code: {range: false}}",
                "slot",
            ),
            ("slots: {code: {title: '   '}}", "slot"),
            ("classes: {Item: {slots: [private-value]}}", "reference"),
            (
                "classes: {Item: {slots: &fields [a]}, Other: {slots: *fields}}",
                "YAML",
            ),
            (
                "classes: {Item: {slots: [code]}}\nslots: {code: {title: false}}",
                "slot",
            ),
            (
                "classes: {Item: {}}\nslots: {code: {annotations: {inline_only: true}}}",
                "slot",
            ),
            (
                "enums: {Kind: {permissible_values: {one: {is_a: private-value}}}}",
                "enum value",
            ),
        ] {
            let error = read(format!("name: sample\n{body}\n").as_bytes()).unwrap_err();
            assert!(error.contains(hint), "{body}: {error}");
            assert!(!error.contains("private-value"));
        }
    }

    #[test]
    fn limits_the_graph_before_the_bundle_reader_walks_inheritance() {
        let mut schema = String::from("name: sample\nclasses:\n  Base: {}\n");
        for i in 0..128 {
            schema.push_str(&format!("  Child{i}: {{is_a: Base}}\n"));
        }
        assert!(read(schema.as_bytes()).unwrap_err().contains("128 classes"));
    }

    #[test]
    fn refuses_too_many_enum_values_instead_of_weakening_the_field() {
        let mut schema = String::from("name: sample\nenums:\n  Kind:\n    permissible_values:\n");
        for i in 0..301 {
            schema.push_str(&format!("      value{i}: {{}}\n"));
        }
        assert!(read(schema.as_bytes()).unwrap_err().contains("300"));
    }
}
