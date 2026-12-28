// SPDX-License-Identifier: Apache-2.0
//! Bounded projections of complete owner collections.
//!
//! The caller verifies the source, version, authorization, snapshot and page
//! completeness before using a list. Bind those facts and the source field to
//! each key path. No projection or key confers permission to read or write.
use crate::{
    fields::field_name, problem, Basis, Bounds, Checked, Diagnostic, Field, Fields, Index, Type,
};
use registry_platform_canonical_json::canonicalize_json;
use registry_platform_yaml::BoundedU32;
use serde_json::{Map, Value};
use std::collections::BTreeSet;

#[cfg(test)]
mod tests;

/// Ordered (relationship, stable sibling key) pairs. The root relationship
/// is empty because its identity is supplied by the caller's frozen source.
pub type KeyPath = Vec<(String, String)>;

/// Only `value` is suitable for the recipient. Keep both path sets private.
/// Deliberately neither serializable nor printable.
pub struct Projection {
    pub value: Value,
    /// One full path per returned row, in owner order.
    pub paths: Vec<KeyPath>,
    /// Descendant paths in owner order by relative declared field path.
    pub descendants: Index<Vec<KeyPath>>,
}

impl Projection {
    /// Check every level, including descendants whose identity was projected out.
    pub fn verify_paths(
        &self,
        frozen: &[KeyPath],
        descendants: &Index<Vec<KeyPath>>,
        at: &str,
    ) -> Checked<()> {
        if self.paths != frozen || &self.descendants != descendants {
            return Err(problem(
                "collection.membership",
                at,
                "The ordered collection no longer has the same complete key paths.",
                "Check the original snapshot and the key at every ancestor before proceeding.",
            ));
        }
        Ok(())
    }
}

fn invalid(at: &str) -> Diagnostic {
    problem(
        "collection.shape", at,
        "Expected a bounded collection of objects with 1 to 128 declared fields.",
        "Check each field type and basis. Specify maximumItems from 1 to 10000 and maximumBytes from 2 to 1048576.",
    )
}

fn limit(at: &str, dimension: &str, maximum: u64) -> Diagnostic {
    problem(
        "collection.limit", at,
        &format!("The collection exceeds the {dimension} limit of {maximum}."),
        "Reduce the declared bounds or request a smaller complete selection. Never truncate a result.",
    )
}

fn key_error(at: &str) -> Diagnostic {
    problem(
        "collection.identity", at,
        "Expected a unique, required, confirmed reference key among siblings.",
        "Use the owner's stable identity field at every relationship and check the complete snapshot.",
    )
}

/// Upper bounds for one owner selection, including all possible descendants.
/// Every child limit applies separately to each parent, even for optional lists.
pub fn shape(source: &Field, at: &str) -> Checked<Bounds> {
    measure(source, at, true, 1)
}

/// A recipient can omit the owner's identity fields. They remain private.
pub fn recipient_shape(recipient: &Field, at: &str) -> Checked<Bounds> {
    measure(recipient, at, false, 1)
}

fn measure(field: &Field, at: &str, keyed: bool, depth: u64) -> Checked<Bounds> {
    if depth > Bounds::LIMITS.depth {
        return Err(limit(at, "depth", Bounds::LIMITS.depth));
    }
    let (Some(row), Some(count), Some(bytes)) =
        (&field.items, field.maximum_items, field.maximum_bytes)
    else {
        return Err(invalid(at));
    };
    if !field.valid_constraints() || !(1..=128).contains(&row.len()) {
        return Err(invalid(at));
    }
    if keyed || field.identity.is_some() {
        let key = field.identity.as_ref().and_then(|k| row.get(k));
        if !key.is_some_and(|id| {
            id.kind == Type::Reference && !id.optional && id.basis == Basis::Confirmed
        }) {
            return Err(key_error(&format!("{at}.identity")));
        }
    }
    let parents = u64::from(count.get());
    let mut bounds = Bounds {
        depth,
        items: parents,
        bytes: bytes.get().into(),
        ..Bounds::default()
    };
    for (name, member) in row {
        if !field_name(name) {
            return Err(invalid(at));
        }
        let path = format!("{at}.{name}");
        if !member.on.is_empty()
            || member.publish
            || member.constant
            || member.basis == Basis::Proposed && field.basis != Basis::Proposed
        {
            return Err(problem(
                "collection.field", &path,
                "The row field has incompatible flags or a proposed basis in a stronger collection.",
                "Remove on, publish and constant from row fields. Keep collections of proposed fields proposed.",
            ));
        }
        if member.kind != Type::Collection {
            if !member.well_formed() {
                return Err(problem(
                    "collection.field", &path,
                    &format!("The {:?} field is missing a required constraint or has an incompatible one.", member.kind),
                    "Check length, numeric bounds, scale, code choices and resource against the field type.",
                ));
            }
            continue;
        }
        let child = measure(member, &path, keyed, depth + 1)?;
        let add = |total: u64, per_parent: u64, dimension, maximum| {
            per_parent
                .checked_mul(parents)
                .and_then(|cost| total.checked_add(cost))
                .filter(|sum| *sum <= maximum)
                .ok_or_else(|| limit(&path, dimension, maximum))
        };
        bounds.depth = bounds.depth.max(child.depth);
        bounds.items = add(
            bounds.items,
            child.items,
            "total rows",
            Bounds::LIMITS.items,
        )?;
        bounds.bytes = add(
            bounds.bytes,
            child.bytes,
            "total canonical bytes",
            Bounds::LIMITS.bytes,
        )?;
    }
    Ok(bounds)
}

fn bad_value(at: &str, field: &Field) -> Diagnostic {
    problem(
        "collection.value",
        at,
        &format!(
            "A required field is missing or a value is outside its declared {:?} type.",
            field.kind
        ),
        "Use the complete declared object. Omit only optional fields and never supply null.",
    )
}

/// Validate values even for fields which will be omitted by projection.
pub(crate) fn validate(field: &Field, value: &Value, at: &str) -> Checked<()> {
    recipient_shape(field, at)?;
    validate_rows(field, value, at)
}

// Shape validation has bounded recursion and established all collection limits.
// Check structure before canonicalizing so undeclared data is never traversed.
fn validate_rows(field: &Field, value: &Value, at: &str) -> Checked<()> {
    let rows = value.as_array().ok_or_else(|| bad_value(at, field))?;
    let max = field.maximum_items.unwrap().get();
    if rows.len() > max as usize {
        return Err(limit(at, "rows per parent", max.into()));
    }
    let fields = field.items.as_ref().unwrap();
    let mut siblings = BTreeSet::new();
    for row in rows {
        let object = row.as_object().ok_or_else(|| bad_value(at, field))?;
        if object.keys().any(|k| !fields.contains_key(k)) {
            return Err(problem(
                "collection.field",
                at,
                "A row contains an undeclared field.",
                "Check the owner's projection against the exact approved field list.",
            ));
        }
        for (name, member) in fields {
            match object.get(name) {
                None if member.optional => {}
                Some(v) if member.kind == Type::Collection => {
                    validate_rows(member, v, &format!("{at}.{name}"))?;
                }
                Some(v) if member.accepts(v) => {}
                _ => return Err(bad_value(&format!("{at}.{name}"), member)),
            }
        }
        if let Some(key) = &field.identity {
            if !siblings.insert(row[key].as_str().unwrap()) {
                return Err(key_error(&format!("{at}.{key}")));
            }
        }
    }
    let maximum = field.maximum_bytes.unwrap().get();
    if !canonicalize_json(value).is_ok_and(|bytes| bytes.len() <= maximum as usize) {
        return Err(limit(at, "canonical bytes per parent", maximum.into()));
    }
    Ok(())
}

fn incompatible(at: &str) -> Diagnostic {
    problem(
        "collection.projection", at,
        "The requested field is absent or incompatible with the source.",
        "Select same-name fields with matching resources. Keep optionality, bounds and the weakest basis.",
    )
}

/// Check before looking at any values, including when a list is empty.
pub fn projection_shape(source: &Field, recipient: &Field, at: &str) -> Checked<()> {
    shape(source, at)?;
    recipient_shape(recipient, at)?;
    compatible(source, recipient, at)
}

fn compatible(source: &Field, recipient: &Field, at: &str) -> Checked<()> {
    if source.kind != Type::Collection
        || recipient.maximum_items < source.maximum_items
        || recipient.maximum_bytes < source.maximum_bytes
        || recipient.identity.is_some() && recipient.identity != source.identity
        || !recipient.optional && source.optional
        || recipient.basis.weakest(source.basis) != recipient.basis
    {
        return Err(incompatible(at));
    }
    let from = source.items.as_ref().unwrap();
    for (name, requested) in recipient.items.as_ref().unwrap() {
        let path = format!("{at}.{name}");
        let provided = from.get(name).ok_or_else(|| incompatible(&path))?;
        if requested.kind == Type::Collection {
            compatible(provided, requested, &path)?;
        } else if !requested.accepts_type(provided) {
            return Err(incompatible(&path));
        }
    }
    Ok(())
}

fn key(field: &Field, row: &Value, edge: &str) -> (String, String) {
    let identity = field.identity.as_deref().unwrap();
    (edge.to_owned(), row[identity].as_str().unwrap().to_owned())
}

/// Project a complete observation. `None` means the owner omitted an optional
/// field in that observation. Reject missing or unknown pages before calling.
pub fn project(
    source: &Field,
    value: Option<&Value>,
    recipient: &Field,
    at: &str,
) -> Checked<Option<Projection>> {
    projection_shape(source, recipient, at)?;
    let Some(value) = value else {
        return if source.optional {
            Ok(None)
        } else {
            Err(bad_value(at, source))
        };
    };
    validate_rows(source, value, at)?;
    let mut descendants = Index::new();
    let value = select(source, value, recipient, &[], "", &mut descendants);
    let paths = descendants.remove("").unwrap_or_default();
    Ok(Some(Projection {
        value,
        paths,
        descendants,
    }))
}

fn select(
    source: &Field,
    value: &Value,
    recipient: &Field,
    ancestors: &[(String, String)],
    path: &str,
    paths: &mut Index<Vec<KeyPath>>,
) -> Value {
    let mut selected = Vec::new();
    let edge = path.rsplit('.').next().unwrap();
    for row in value.as_array().unwrap() {
        let mut keys = ancestors.to_vec();
        keys.push(key(source, row, edge));
        let mut output = Map::new();
        for (name, member) in recipient.items.as_ref().unwrap() {
            let Some(v) = row.get(name) else { continue };
            let projected = if member.kind == Type::Collection {
                let child = &source.items.as_ref().unwrap()[name];
                let trail = if path.is_empty() {
                    name.clone()
                } else {
                    format!("{path}.{name}")
                };
                select(child, v, member, &keys, &trail, paths)
            } else {
                v.clone()
            };
            output.insert(name.clone(), projected);
        }
        paths.entry(path.into()).or_default().push(keys);
        selected.push(Value::Object(output));
    }
    Value::Array(selected)
}

fn bad_column(at: &str) -> Diagnostic {
    problem(
        "collection.flatten",
        at,
        "Expected one direct child collection and 1 to 128 named scalar outputs.",
        "Select one relationship. Map each output from parent.field or child.field.",
    )
}

/// Infer the output of one explicit relationship edge. The key stays private
/// even when an output column happens to copy one of its components.
pub fn flatten_shape(
    source: &Field,
    child: &str,
    columns: &Index<String>,
    max_items: u32,
    max_bytes: u32,
    at: &str,
) -> Checked<Field> {
    shape(source, at)?;
    if !field_name(child) || !(1..=128).contains(&columns.len()) {
        return Err(bad_column(at));
    }
    let parents = source.items.as_ref().unwrap();
    let relationship = parents
        .get(child)
        .filter(|c| c.kind == Type::Collection)
        .ok_or_else(|| bad_column(&format!("{at}.{child}")))?;
    let children = relationship.items.as_ref().unwrap();
    let ceiling =
        BoundedU32::<1, 10000>::new(max_items).map_err(|_item_limit_out_of_range| invalid(at))?;
    let count = source
        .maximum_items
        .unwrap()
        .get()
        .checked_mul(relationship.maximum_items.unwrap().get())
        .filter(|n| *n <= ceiling.get())
        .ok_or_else(|| limit(at, "flattened rows", max_items.into()))?;
    let ancestry = source.basis.weakest(relationship.basis);
    let mut basis = ancestry.weakest(Basis::Derived);
    let mut items = Fields::new();
    for (name, path) in columns {
        if !field_name(name) {
            return Err(bad_column(at));
        }
        let mut field = match path.split_once('.') {
            Some(("parent", k)) => parents.get(k),
            Some(("child", k)) => children.get(k),
            _ => None,
        }
        .filter(|f| f.kind != Type::Collection)
        .ok_or_else(|| bad_column(&format!("{at}.{name}")))?
        .clone();
        field.basis = ancestry.weakest(field.basis);
        basis = basis.weakest(field.basis);
        items.insert(name.clone(), field);
    }
    Ok(Field {
        kind: Type::Collection,
        maximum_items: Some(BoundedU32::new(count).map_err(|_row_count_out_of_range| invalid(at))?),
        maximum_bytes: Some(
            BoundedU32::new(max_bytes).map_err(|_byte_limit_out_of_range| invalid(at))?,
        ),
        items: Some(items),
        basis,
        ..Field::default()
    })
}

/// Emit one row per child in parent then child order. No join or positional
/// lookup. An absent optional relationship cannot be flattened as an empty list.
pub fn flatten(
    source: &Field,
    value: &Value,
    child: &str,
    columns: &Index<String>,
    max_items: u32,
    max_bytes: u32,
    at: &str,
) -> Checked<Projection> {
    flatten_shape(source, child, columns, max_items, max_bytes, at)?;
    validate_rows(source, value, at)?;
    let relation = &source.items.as_ref().unwrap()[child];
    let mut rows = vec![];
    let mut paths = vec![];
    let mut remaining = max_bytes as usize - 2; // opening and closing brackets
    let too_large = || limit(at, "flattened canonical bytes", max_bytes.into());
    for parent in value.as_array().unwrap() {
        let children = parent
            .get(child)
            .and_then(Value::as_array)
            .ok_or_else(|| bad_value(&format!("{at}.{child}"), relation))?;
        for member in children {
            let mut row = Map::new();
            remaining = remaining
                .checked_sub(2 + usize::from(!rows.is_empty()))
                .ok_or_else(too_large)?;
            for (name, path) in columns {
                let (scope, k) = path.split_once('.').unwrap();
                let input = if scope == "parent" { parent } else { member };
                let Some(v) = input.get(k) else { continue };
                // Names are checked ASCII identifiers. Reserve quotes, colon
                // and any comma before copying even a repeated source field.
                let bytes =
                    canonicalize_json(v).map_err(|_may_quote_column_value| bad_column(at))?;
                let cost = name.len() + 3 + usize::from(!row.is_empty()) + bytes.len();
                remaining = remaining.checked_sub(cost).ok_or_else(too_large)?;
                row.insert(name.clone(), v.clone());
            }
            rows.push(Value::Object(row));
            paths.push(vec![key(source, parent, ""), key(relation, member, child)]);
        }
    }
    Ok(Projection {
        value: Value::Array(rows),
        paths,
        descendants: Index::new(),
    })
}
