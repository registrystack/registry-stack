// SPDX-License-Identifier: Apache-2.0
//! A `$ref` of a JSON Schema that leads back to itself, or to no known place.

use std::borrow::Cow;
use std::collections::{HashSet, VecDeque};

use serde_json::Value;
use url::form_urlencoded;

use crate::node::escape_pointer_segment;

/// The values of these words are data.
const DATA: [&str; 4] = ["const", "enum", "default", "examples"];
/// The members of these are schemas under free names, `const` among them.
const NAMED: [&str; 6] = [
    "properties",
    "patternProperties",
    "$defs",
    "definitions",
    "dependentSchemas",
    "dependencies",
];

/// The JSON Pointer of a `$ref` in `schema` that leads back to itself with the
/// same value. Neither a field nor an entry of a list lies between, so a tree,
/// whose `$ref` is below `properties` or `items`, has none.
///
/// A `$ref` is followed when it is `#`, or `#` and a JSON Pointer to a place in
/// `schema`. Any other one can lead anywhere, so its place is returned as well.
/// An `$id` gives each `$ref` another meaning, so beside one no `$ref` is
/// followed. `unevaluatedProperties` looks through fields and entries, so beside
/// it a tree is returned as well.
pub fn circular_reference(schema: &Value) -> Option<String> {
    let has_id = has(schema, |name, value| name == "$id" && value.is_string());
    let through_fields = has(schema, |name, value| {
        name == "unevaluatedProperties" && *value != Value::Bool(true)
    });
    let mut open = VecDeque::from([(String::new(), schema, false)]);
    let mut done = HashSet::new();
    while let Some((place, value, named)) = open.pop_front() {
        if !done.insert((std::ptr::from_ref(value), named)) {
            continue;
        }
        match value {
            Value::Object(members) => {
                if !named && value.get("$ref").is_some_and(Value::is_string) {
                    let next = target(schema, value).filter(|_| !has_id);
                    match next.filter(|(_, next)| !leads_to(schema, next, value, through_fields)) {
                        Some((pointer, next)) => {
                            open.push_back((pointer.into_owned(), next, false))
                        }
                        None => return Some(place),
                    }
                }
                for (name, member) in members {
                    if named || !DATA.contains(&name.as_str()) {
                        let below = format!("{place}/{}", escape_pointer_segment(name));
                        let named = !named && NAMED.contains(&name.as_str());
                        open.push_back((below, member, named));
                    }
                }
            }
            Value::Array(items) => {
                for (index, item) in items.iter().enumerate() {
                    open.push_back((format!("{place}/{index}"), item, false));
                }
            }
            _ => {}
        }
    }
    None
}

/// Whether a member at any place in `value`, also in data, is `wanted`.
fn has(value: &Value, wanted: fn(&str, &Value) -> bool) -> bool {
    let mut open = vec![value];
    while let Some(value) = open.pop() {
        match value {
            Value::Object(members) => {
                if members.iter().any(|(name, member)| wanted(name, member)) {
                    return true;
                }
                open.extend(members.values());
            }
            Value::Array(items) => open.extend(items),
            _ => {}
        }
    }
    false
}

/// Whether the check of a value with `from` also checks the same value with `to`,
/// or a part of it when `through_fields`.
fn leads_to(root: &Value, from: &Value, to: &Value, through_fields: bool) -> bool {
    let mut open = vec![from];
    let mut done = HashSet::new();
    while let Some(schema) = open.pop() {
        if std::ptr::eq(schema, to) {
            return true;
        }
        if !done.insert(std::ptr::from_ref(schema)) {
            continue;
        }
        open.extend(target(root, schema).map(|(_, next)| next));
        if through_fields {
            match schema {
                Value::Object(members) => open.extend(members.values()),
                Value::Array(items) => open.extend(items),
                _ => {}
            }
            continue;
        }
        for word in ["allOf", "anyOf", "oneOf"] {
            let schemas = schema.get(word).and_then(Value::as_array);
            open.extend(schemas.into_iter().flatten());
        }
        for word in ["dependentSchemas", "dependencies"] {
            let schemas = schema.get(word).and_then(Value::as_object);
            open.extend(schemas.into_iter().flat_map(|schemas| schemas.values()));
        }
        for word in ["not", "if", "then", "else"] {
            open.extend(schema.get(word));
        }
    }
    false
}

/// The pointer from `root` and the schema it names. A space at the end and a
/// control character are no part of an address, so what they mean is not certain.
fn target<'a, 'b>(root: &'a Value, schema: &'b Value) -> Option<(Cow<'b, str>, &'a Value)> {
    let fragment = schema.get("$ref")?.as_str()?.strip_prefix('#')?;
    if fragment.ends_with(' ') || fragment.contains(char::is_control) {
        return None;
    }
    if !fragment.contains('%') {
        return Some((Cow::Borrowed(fragment), root.pointer(fragment)?));
    }
    // A fragment can be percent-encoded. In a form these three have a meaning.
    let fragment = fragment
        .replace('+', "%2B")
        .replace('&', "%26")
        .replace('=', "%3D");
    let (pointer, _) = form_urlencoded::parse(fragment.as_bytes()).next()?;
    let value = root.pointer(&pointer)?;
    Some((Cow::Owned(pointer.into_owned()), value))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn found(schema: Value) -> Option<String> {
        circular_reference(&schema)
    }

    #[test]
    fn a_reference_to_itself_with_the_same_value_is_found() {
        let back = json!({"$ref": "#"});
        assert_eq!(found(back.clone()), Some(String::new()));
        for word in ["allOf", "anyOf", "oneOf"] {
            let schema = json!({word: [{"type": "string"}, back]});
            assert_eq!(found(schema), Some(format!("/{word}/1")));
        }
        for word in ["not", "if", "then", "else"] {
            assert_eq!(found(json!({word: back})), Some(format!("/{word}")));
        }
        for word in ["dependentSchemas", "dependencies"] {
            let schema = json!({word: {"a": back}});
            assert_eq!(found(schema), Some(format!("/{word}/a")));
        }
    }

    #[test]
    fn two_types_that_name_each_other_are_found() {
        let two = |one: &str| {
            json!({
                "properties": {"a": {"$ref": one}},
                "$defs": {
                    "o/n+e": {"anyOf": [{"type": "string"}, {"$ref": "#/$defs/two"}]},
                    "two": {"$ref": one}
                }
            })
        };
        for one in ["#/$defs/o~1n+e", "#/%24defs/o~1n+e"] {
            assert_eq!(found(two(one)), Some("/$defs/two".into()), "{one}");
        }
    }

    #[test]
    fn a_bad_reference_in_a_target_is_located_from_the_root() {
        for reference in ["#/more~1info", "#/more%7E1info"] {
            let schema = json!({
                "$ref": reference,
                "more/info": {"anyOf": [true, {"$ref": "#/absent"}]}
            });
            let place = circular_reference(&schema).unwrap();
            assert_eq!(place, "/more~1info/anyOf/1");
            assert_eq!(schema.pointer(&place), Some(&json!({"$ref": "#/absent"})));
        }
    }

    #[test]
    fn a_path_into_data_makes_a_schema_of_it() {
        let schema = json!({"const": [{"$ref": "#/const/0"}], "not": {"$ref": "#/const/0"}});
        assert_eq!(found(schema), Some("/const/0".into()));
    }

    #[test]
    fn a_field_or_an_entry_between_ends_it() {
        let back = json!({"$ref": "#"});
        for schema in [
            json!({"type": "object", "properties": {
                "leaf": {"type": "string"},
                "left": {"anyOf": [{"type": "null"}, back]},
                "right": back
            }}),
            json!({"items": back, "prefixItems": [back], "contains": back}),
            json!({"additionalProperties": back, "patternProperties": {"^a": back}}),
            json!({"properties": {"$ref": {"type": "string"}, "not": back}}),
        ] {
            assert_eq!(circular_reference(&schema), None, "{schema}");
        }
        // Three levels, each with its own name.
        let levels = json!({
            "$ref": "#/$defs/a",
            "$defs": {
                "a": {"properties": {"b": {"$ref": "#/$defs/b"}}},
                "b": {"properties": {"c": {"$ref": "#/$defs/c"}}},
                "c": {"properties": {"a": {"$ref": "#/$defs/a"}}}
            }
        });
        assert_eq!(found(levels), None);
    }

    #[test]
    fn data_is_not_followed() {
        let back = json!({"$ref": "#"});
        for schema in [
            json!({"const": back, "enum": [back], "default": back, "examples": [back]}),
            json!({"allOf": [{"$ref": "#/$defs/a"}, {"$ref": "#/$defs/a"}], "$defs": {"a": {}}}),
            json!({"$id": "https://example.test/type", "type": "string"}),
            json!({"properties": {"$id": {"type": "string"}, "a": {"$ref": "#/$defs/a b"}},
                "$defs": {"a b": {}}}),
            json!(true),
        ] {
            assert_eq!(circular_reference(&schema), None, "{schema}");
        }
    }

    #[test]
    fn a_reference_that_cannot_be_followed_is_found() {
        for reference in [
            "",
            " #",
            "# ",
            "#/$defs/a ",
            "#/$de\tfs/a",
            "#a",
            "#/$defs/absent",
            "other.json#/$defs/a",
        ] {
            // Below a word that JSON Schema does not know, and with a name that
            // ends with a space.
            let schema = json!({"x": {"not": {"$ref": reference}}, "$defs": {"a": {}, "a ": {}}});
            assert_eq!(found(schema), Some("/x/not".into()), "{reference:?}");
        }
        // The `$id` names the place of the example.
        let schema = json!({
            "$ref": "#/$defs/a",
            "$defs": {"a": {}},
            "examples": [{"$id": "#/$defs/a"}]
        });
        assert_eq!(found(schema), Some(String::new()));
    }

    #[test]
    fn a_tree_beside_unevaluated_properties_is_found() {
        let tree = |node: Value| json!({"$ref": "#/$defs/node", "$defs": {"node": node}});
        let next = json!({"$ref": "#/$defs/node"});
        assert_eq!(found(tree(json!({"properties": {"next": next}}))), None);
        let next = json!({"$ref": "#/$defs/node", "unevaluatedProperties": false});
        assert_eq!(
            found(tree(json!({"properties": {"next": next}}))),
            Some("/$defs/node/properties/next".into())
        );
    }
}
