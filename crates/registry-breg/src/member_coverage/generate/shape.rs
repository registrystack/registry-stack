// SPDX-License-Identifier: Apache-2.0
//! Reads the shape of the effective model from its Rust types.
//!
//! The types already derive their JSON Schema. This module reduces that schema
//! to a [`Shape`], and refuses a schema that it cannot read exactly, so a type
//! of another kind stops the generator until somebody decides about it.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};

use schemars::generate::SchemaSettings;
use schemars::{JsonSchema, Schema, SchemaGenerator};
use serde_json::{json, Map, Value};

use crate::artifacts::EffectiveModel;
use crate::member_coverage::{ModelShape, Shape};

const NOT_DESCRIBED: &str = "x-registry-not-described";
/// How `registry_platform_yaml::ForeignValue` marks a value of any form.
const FOREIGN: &str = "x-registry-foreign";

/// Stands for a type of another product, whose members this crate does not
/// know. A model that uses it is never proven.
pub struct NotDescribed;

impl JsonSchema for NotDescribed {
    fn schema_name() -> Cow<'static, str> {
        Cow::Borrowed("NotDescribed")
    }

    fn json_schema(_: &mut SchemaGenerator) -> Schema {
        Schema::try_from(json!({ NOT_DESCRIBED: true })).expect("the schema is an object")
    }
}

/// Keywords that bound or explain a value and do not change its form. A member
/// that only a condition declares stays unknown.
const IGNORED: &[&str] = &[
    "$comment",
    "default",
    "dependentRequired",
    "deprecated",
    "description",
    "else",
    "examples",
    "format",
    "if",
    "maxItems",
    "maxLength",
    "maxProperties",
    "maximum",
    "minItems",
    "minLength",
    "minProperties",
    "minimum",
    "not",
    "pattern",
    "propertyNames",
    "required",
    "then",
    "title",
    "uniqueItems",
    "x-registry-member-names",
];

const FORM: &[&str] = &[
    "$ref",
    "additionalProperties",
    "allOf",
    "anyOf",
    "const",
    "enum",
    "items",
    "oneOf",
    "patternProperties",
    "properties",
    "type",
    "unevaluatedProperties",
];

impl ModelShape {
    /// The shape of the effective model that this release writes.
    pub(crate) fn from_types() -> Result<Self, String> {
        let root = "EffectiveModel";
        let mut schema = SchemaSettings::draft2020_12()
            .for_serialize()
            .with(|settings| settings.meta_schema = None)
            .into_generator()
            .into_root_schema_for::<EffectiveModel<'_>>()
            .to_value();
        let definitions = match schema.as_object_mut().and_then(|root| root.remove("$defs")) {
            Some(Value::Object(definitions)) => definitions,
            _ => return Err("the model types define no named type".to_owned()),
        };
        let reader = Reader {
            definitions: &definitions,
        };
        let mut types = BTreeMap::new();
        types.insert(root.to_owned(), reader.shape(root, &schema)?);
        for (name, definition) in &definitions {
            if types
                .insert(name.clone(), reader.shape(name, definition)?)
                .is_some()
            {
                return Err(format!("two types have the name {name}"));
            }
        }
        Ok(Self {
            root: root.to_owned(),
            types,
        })
    }
}

struct Reader<'a> {
    definitions: &'a Map<String, Value>,
}

impl Reader<'_> {
    fn shape(&self, at: &str, schema: &Value) -> Result<Shape, String> {
        let schema = match schema {
            Value::Bool(true) => return Ok(Shape::Any),
            Value::Object(schema) => schema,
            _ => return Err(format!("{at}: the schema allows nothing")),
        };
        if schema.contains_key(NOT_DESCRIBED) {
            return Ok(Shape::NotDescribed);
        }
        if schema.contains_key(FOREIGN) {
            return Ok(Shape::Any);
        }
        if let Some(keyword) = schema
            .keys()
            .find(|key| !IGNORED.contains(&key.as_str()) && !FORM.contains(&key.as_str()))
        {
            return Err(format!("{at}: decide what the keyword {keyword} means"));
        }
        let mut parts = Vec::new();
        if let Some(reference) = schema.get("$ref") {
            let name = reference
                .as_str()
                .and_then(|reference| reference.strip_prefix("#/$defs/"))
                .filter(|name| self.definitions.contains_key(*name))
                .ok_or_else(|| format!("{at}: {reference} names no type"))?;
            parts.push(Shape::Type(name.to_owned()));
        }
        if let Some(value) = schema.get("const") {
            parts.push(constants(at, std::slice::from_ref(value))?);
        } else if let Some(values) = schema.get("enum") {
            let values = values
                .as_array()
                .ok_or_else(|| format!("{at}: enum is not a list"))?;
            parts.push(constants(at, values)?);
        } else if let Some(shape) = self.typed(at, schema)? {
            parts.push(shape);
        }
        for keyword in ["oneOf", "anyOf"] {
            let alternatives = self.alternatives(at, schema, keyword)?;
            if !alternatives.is_empty() {
                parts.push(one_of(alternatives));
            }
        }
        parts.extend(self.alternatives(at, schema, "allOf")?);
        let mut parts = parts.into_iter();
        let Some(first) = parts.next() else {
            return Ok(Shape::Any);
        };
        parts.try_fold(first, |all, part| self.both(at, &all, &part))
    }

    /// The members of `oneOf`, `anyOf` or `allOf` that give a form. A member
    /// that only says which properties must be present gives none.
    fn alternatives(
        &self,
        at: &str,
        schema: &Map<String, Value>,
        keyword: &str,
    ) -> Result<Vec<Shape>, String> {
        let Some(alternatives) = schema.get(keyword) else {
            return Ok(Vec::new());
        };
        alternatives
            .as_array()
            .ok_or_else(|| format!("{at}: {keyword} is not a list"))?
            .iter()
            .filter(|alternative| !only_constrains(alternative))
            .map(|alternative| self.shape(at, alternative))
            .collect()
    }

    fn typed(&self, at: &str, schema: &Map<String, Value>) -> Result<Option<Shape>, String> {
        let names = match schema.get("type") {
            Some(Value::String(name)) => vec![name.as_str()],
            Some(Value::Array(names)) => names.iter().filter_map(Value::as_str).collect(),
            Some(_) => return Err(format!("{at}: type is not a name")),
            None if schema.contains_key("properties") => vec!["object"],
            None => return Ok(None),
        };
        let shapes = names
            .into_iter()
            .map(|name| match name {
                "null" => Ok(Shape::Null),
                "boolean" => Ok(Shape::Boolean),
                "integer" | "number" => Ok(Shape::Number),
                "string" => Ok(Shape::Text),
                "array" => {
                    let item = schema
                        .get("items")
                        .ok_or_else(|| format!("{at}: a list has no item type"))?;
                    Ok(Shape::List(Box::new(self.shape(at, item)?)))
                }
                "object" => self.object(at, schema),
                _ => Err(format!("{at}: decide what the type {name} means")),
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Some(one_of(shapes)))
    }

    fn object(&self, at: &str, schema: &Map<String, Value>) -> Result<Shape, String> {
        let mut entries = Vec::new();
        for keyword in ["additionalProperties", "unevaluatedProperties"] {
            match schema.get(keyword) {
                None | Some(Value::Bool(false)) => {}
                Some(entry) => entries.push(entry),
            }
        }
        if let Some(patterns) = schema.get("patternProperties") {
            let patterns = patterns
                .as_object()
                .ok_or_else(|| format!("{at}: patternProperties is not an object"))?;
            entries.extend(patterns.values());
        }
        let properties = schema.get("properties").and_then(Value::as_object);
        match (properties, entries.as_slice()) {
            (None, [entry]) => Ok(Shape::Map(Box::new(self.shape(at, entry)?))),
            (properties, []) => properties
                .into_iter()
                .flatten()
                .map(|(name, member)| {
                    Ok((name.clone(), self.shape(&format!("{at}.{name}"), member)?))
                })
                .collect::<Result<_, String>>()
                .map(Shape::Members),
            _ => Err(format!(
                "{at}: an object with both members and author-chosen keys cannot be told apart"
            )),
        }
    }

    /// The shape of a value that must have both shapes, such as a tag beside
    /// the members of the tagged type.
    fn both(&self, at: &str, left: &Shape, right: &Shape) -> Result<Shape, String> {
        match (left, right) {
            (same, other) if same == other => Ok(same.clone()),
            // A part that only bounds the value, such as a pattern.
            (Shape::Any, form) | (form, Shape::Any) => Ok(form.clone()),
            (Shape::OneOf(shapes), other) => shapes
                .iter()
                .map(|shape| self.both(at, shape, other))
                .collect::<Result<_, _>>()
                .map(one_of),
            (Shape::Type(name), other) => {
                self.both(at, &self.shape(name, &self.definitions[name])?, other)
            }
            (_, Shape::OneOf(_) | Shape::Type(_)) => self.both(at, right, left),
            (Shape::Members(left), Shape::Members(right)) => {
                let mut members = left.clone();
                for (name, shape) in right {
                    if members.insert(name.clone(), shape.clone()).is_some() {
                        return Err(format!("{at}: the member {name} is declared twice"));
                    }
                }
                Ok(Shape::Members(members))
            }
            _ => Err(format!("{at}: decide what this combination of forms means")),
        }
    }
}

fn only_constrains(schema: &Value) -> bool {
    schema.as_object().is_some_and(|schema| {
        !schema.is_empty()
            && schema
                .keys()
                .all(|keyword| matches!(keyword.as_str(), "not" | "required"))
    })
}

fn constants(at: &str, values: &[Value]) -> Result<Shape, String> {
    let mut words = BTreeSet::new();
    let mut shapes = Vec::new();
    for value in values {
        match value {
            Value::String(word) => {
                words.insert(word.clone());
            }
            Value::Null => shapes.push(Shape::Null),
            Value::Bool(_) => shapes.push(Shape::Boolean),
            Value::Number(_) => shapes.push(Shape::Number),
            _ => return Err(format!("{at}: decide what a constant list or object means")),
        }
    }
    if !words.is_empty() {
        shapes.push(Shape::Words(words));
    }
    Ok(one_of(shapes))
}

/// One shape for several alternatives, with all closed words in one list.
fn one_of(shapes: Vec<Shape>) -> Shape {
    let mut words = BTreeSet::new();
    let mut alternatives = Vec::new();
    for shape in shapes {
        match shape {
            Shape::OneOf(shapes) => alternatives.extend(shapes),
            shape => alternatives.push(shape),
        }
    }
    let mut kept = Vec::new();
    for shape in alternatives {
        match shape {
            Shape::Words(more) => words.extend(more),
            shape if kept.contains(&shape) => {}
            shape => kept.push(shape),
        }
    }
    if !words.is_empty() {
        kept.push(Shape::Words(words));
    }
    if kept.len() == 1 {
        kept.remove(0)
    } else {
        Shape::OneOf(kept)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schema_comments_leave_the_shape_and_unknown_keywords_are_refused() {
        let reader = Reader {
            definitions: &Map::new(),
        };
        let plain = reader.shape("id", &json!({"type":"string"})).unwrap();
        let explained = reader
            .shape("id", &json!({"type":"string","$comment":"An identifier."}))
            .unwrap();
        assert_eq!(plain, explained);
        assert!(reader
            .shape("id", &json!({"type":"string","unrecognised":true}))
            .is_err());
    }
}
