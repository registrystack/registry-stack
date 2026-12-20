// SPDX-License-Identifier: Apache-2.0

//! The pass-time projection and the plain digest. The item value is the
//! route's projection of the destination's fields, and the job declares
//! the dotted fields the destination needs; the pass enforces that list,
//! picking exactly those fields from each item value at hand-off time, so
//! the destination never sees a field the job did not declare. The item
//! row's digest covers what [`ProjectionDecl::digest_of`] declares: the
//! projected fields by default, or the item value as the route shaped
//! it together with the declared field list. The digest is plain, with no keyed construction and no secret:
//! the item table holds identity, not confidential material, and a dump
//! of it exposes no answers.

use registry_adapter_core::{ProjectionDecl, ProjectionDigestOf};
use serde_json::{json, Value};
use sha2::{Digest as _, Sha256};
use std::collections::BTreeMap;

/// One field the projection could not resolve in the item value. A
/// missing field projects as `null` and never aborts the pass: the
/// destination sees the null and answers for itself.
const MISSING_FIELD: serde_json::Value = serde_json::Value::Null;

/// The projected form of one item value: one object member per declared
/// field, in declaration order, with a missing field carried as `null`.
/// A path walks objects only; a segment that lands on an array, a
/// scalar, or nothing projects as `null`, because the declared paths are
/// dotted identifiers and name no array element.
#[must_use]
pub fn project(declaration: &ProjectionDecl, value: &serde_json::Value) -> serde_json::Value {
    let mut projected = serde_json::Map::new();
    for field in &declaration.fields {
        projected.insert(field.clone(), lookup(value, field));
    }
    serde_json::Value::Object(projected)
}

/// Select only declared scalar leaves for a reviewed ingestion mapping.
/// Scalar dotted names keep their literal job spelling. Array paths rebuild
/// fresh objects in source order, keeping missing leaves as null so the
/// mapping can apply its declared missing-value policy.
///
/// # Errors
/// Refuses missing or malformed list containers, whole-object or whole-array
/// leaves, or selection beyond the bounded mapping profile. An empty list
/// must be supplied as an explicit array.
pub fn reviewed(declaration: &ProjectionDecl, value: &Value) -> Result<Value, ProjectionRefused> {
    let mut projected = json!({});
    select_reviewed(declaration, value, Some(&mut projected))?;
    Ok(projected)
}

/// Walk the same bounded paths before staging, without allocating a second
/// page of projected rows or copying any source values.
pub(crate) fn check_reviewed(
    declaration: &ProjectionDecl,
    value: &Value,
) -> Result<(), ProjectionRefused> {
    select_reviewed(declaration, value, None)
}

fn select_reviewed(
    declaration: &ProjectionDecl,
    value: &Value,
    mut projected: Option<&mut Value>,
) -> Result<(), ProjectionRefused> {
    let mut remaining = 100_000_usize;
    for field in &declaration.fields {
        if field.contains("[]") {
            select_children(value, field, projected.as_deref_mut(), &mut remaining)?;
        } else {
            let mut current = value;
            for part in field.split('.') {
                current = member(current, part)?;
            }
            select_scalar(current, field, projected.as_deref_mut())?;
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Copy)]
pub struct ProjectionRefused;

fn member<'a>(value: &'a Value, name: &str) -> Result<&'a Value, ProjectionRefused> {
    if !value.is_null() && !value.is_object() {
        return Err(ProjectionRefused);
    }
    Ok(value.get(name).unwrap_or(&MISSING_FIELD))
}

fn select_scalar(
    value: &Value,
    field: &str,
    selected: Option<&mut Value>,
) -> Result<(), ProjectionRefused> {
    if value.is_object() || value.is_array() {
        return Err(ProjectionRefused);
    }
    if let Some(selected) = selected {
        selected[field] = value.clone();
    }
    Ok(())
}

fn projected_rows<'a>(value: &'a Value, name: &str) -> Option<&'a [Value]> {
    value
        .get(name)?
        .as_array()
        .filter(|rows| rows.len() <= 100)
        .map(Vec::as_slice)
}

fn select_children(
    value: &Value,
    path: &str,
    selected: Option<&mut Value>,
    remaining: &mut usize,
) -> Result<(), ProjectionRefused> {
    *remaining = remaining.checked_sub(1).ok_or(ProjectionRefused)?;
    if selected
        .as_ref()
        .is_some_and(|out| !out.is_null() && !out.is_object())
    {
        return Err(ProjectionRefused);
    }
    let Some((segment, rest)) = path.split_once('.') else {
        return select_scalar(member(value, path)?, path, selected);
    };
    // Apply the same flat-column check inside array rows as at the root.
    if is_flat_member(value, path) {
        return Err(ProjectionRefused);
    }
    if let Some(name) = segment.strip_suffix("[]") {
        let rows = projected_rows(value, name).ok_or(ProjectionRefused)?;
        let mut output = if let Some(selected) = selected {
            if selected[name].is_null() {
                selected[name] = Value::Array(vec![json!({}); rows.len()]);
            }
            Some(
                selected[name]
                    .as_array_mut()
                    .ok_or(ProjectionRefused)?
                    .iter_mut(),
            )
        } else {
            None
        };
        for row in rows {
            if !row.is_object() {
                return Err(ProjectionRefused);
            }
            select_children(
                row,
                rest,
                output.as_mut().and_then(Iterator::next),
                remaining,
            )?;
        }
    } else {
        select_children(
            member(value, segment)?,
            rest,
            selected.map(|out| &mut out[segment]),
            remaining,
        )?;
    }
    Ok(())
}

/// Walk one dotted path through an object value, `null` on every miss.
fn lookup(value: &serde_json::Value, path: &str) -> serde_json::Value {
    walk(value, path).cloned().unwrap_or(MISSING_FIELD)
}

fn walk<'a>(value: &'a serde_json::Value, path: &str) -> Option<&'a serde_json::Value> {
    path.split('.')
        .try_fold(value, |current, segment| current.get(segment))
}

fn is_flat_member(value: &Value, path: &str) -> bool {
    value.get(path).is_some() && walk(value, path).is_none()
}

/// Inspect the same row-local names as select_children before the pass
/// stages any item. Only walk the declared branches, without copying rows.
fn flat_child(value: &Value, path: &str) -> bool {
    let Some((segment, rest)) = path.split_once('.') else {
        return false;
    };
    if is_flat_member(value, path) {
        return true;
    }
    if !rest.contains('.') {
        return false;
    }
    if let Some(name) = segment.strip_suffix("[]") {
        projected_rows(value, name).is_some_and(|rows| rows.iter().any(|row| flat_child(row, rest)))
    } else {
        value
            .get(segment)
            .is_some_and(|child| flat_child(child, rest))
    }
}

/// The first declared dotted field the item value misses as a path but
/// carries as one flat member of that exact name, as a flat-row source
/// (CSV, a SQL row) does when its columns are named `household.size`.
/// The projection would carry `null` for it, silently, so the pass
/// refuses instead and names the fix: group the columns in the route, or
/// read a nested object.
#[must_use]
pub fn flat_dotted_member<'a>(
    declaration: &'a ProjectionDecl,
    value: &serde_json::Value,
) -> Option<&'a str> {
    declaration
        .fields
        .iter()
        .find(|field| {
            if field.contains("[]") {
                flat_child(value, field)
            } else {
                field.contains('.') && is_flat_member(value, field)
            }
        })
        .map(String::as_str)
}

/// The bytes the item digest covers, per the job's `digestOf`
/// declaration: the canonical serialization of the projected fields by
/// default, or of the item value as the route shaped it together with the
/// sorted declared field list. A projection digest changes only when the
/// projected object changes. A value digest also tracks field-list edits
/// when an array is empty. Canonical means compact, UTF-8, and every object's
/// members sorted by key, so the same logical value always digests to the
/// same bytes across runs and processes.
#[must_use]
pub fn digest_input(
    declaration: &ProjectionDecl,
    value: &serde_json::Value,
    projected: &serde_json::Value,
) -> Vec<u8> {
    match declaration.digest_of {
        ProjectionDigestOf::Projection => canonical_bytes(projected),
        ProjectionDigestOf::Value => {
            let mut fields: Vec<&str> = declaration.fields.iter().map(String::as_str).collect();
            fields.sort_unstable();
            canonical_bytes(&serde_json::json!({"projection": fields, "value": value}))
        }
    }
}

/// The plain item digest, stored and handed off as `sha256:` followed by
/// 64 lowercase hex digits. No keyed construction and no digest secret:
/// the digest says only whether the bytes the job covers changed.
///
/// # Errors
/// A checked declaration with child paths requires a reviewed projection.
/// Refuse a malformed item instead of digesting missing children as null.
pub fn item_digest(
    declaration: &ProjectionDecl,
    value: &Value,
) -> Result<String, ProjectionRefused> {
    let projected = if declaration.fields.iter().any(|field| field.contains("[]")) {
        if flat_dotted_member(declaration, value).is_some() {
            return Err(ProjectionRefused);
        }
        reviewed(declaration, value)?
    } else {
        project(declaration, value)
    };
    Ok(projected_digest(declaration, value, &projected))
}

pub(crate) fn projected_digest(
    declaration: &ProjectionDecl,
    value: &Value,
    projected: &Value,
) -> String {
    let digest = Sha256::digest(digest_input(declaration, value, projected).as_slice());
    format!("sha256:{}", hex_lower(&digest))
}

/// The canonical serialization of one JSON value: compact, and every
/// object's members sorted by key at every depth. The projection
/// functions build their own members in a fixed order, but an item value
/// digested under `digestOf: value` arrives with the source's own member
/// order, so the canonical form, not the arriving form, defines the
/// digest.
#[must_use]
pub fn canonical_bytes(value: &serde_json::Value) -> Vec<u8> {
    canonicalize(value).to_string().into_bytes()
}

fn canonicalize(value: &serde_json::Value) -> String {
    match value {
        serde_json::Value::Object(members) => {
            let sorted: BTreeMap<&str, &serde_json::Value> = members
                .iter()
                .map(|(key, value)| (key.as_str(), value))
                .collect();
            let members = sorted
                .into_iter()
                .map(|(key, value)| {
                    format!(
                        "{}:{}",
                        serde_json::to_string(key).expect("a string key renders"),
                        canonicalize(value)
                    )
                })
                .collect::<Vec<_>>()
                .join(",");
            format!("{{{members}}}")
        }
        serde_json::Value::Array(items) => {
            let items = items.iter().map(canonicalize).collect::<Vec<_>>().join(",");
            format!("[{items}]")
        }
        other => other.to_string(),
    }
}

fn hex_lower(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use registry_adapter_core::ProjectionDecl;

    fn declaration(fields: &[&str]) -> ProjectionDecl {
        ProjectionDecl {
            fields: fields.iter().map(|field| (*field).to_string()).collect(),
            digest_of: ProjectionDigestOf::default(),
        }
    }

    #[test]
    fn flat_dotted_members_are_found_inside_projected_rows_without_matching_nested_objects() {
        let fields = declaration(&["household.contacts[].office.name"]);
        let mut input =
            json!({"household":{"contacts":[{"office":{"name":"a"}},{"office.name":"b"}]}});
        assert_eq!(
            flat_dotted_member(&fields, &input),
            Some("household.contacts[].office.name")
        );
        input["household"]["contacts"][1]["office"] = json!({"name":"c"});
        assert_eq!(flat_dotted_member(&fields, &input), None);
        assert_eq!(
            reviewed(&fields, &input).unwrap()["household"]["contacts"][1]["office"]["name"],
            "c"
        );
    }

    #[test]
    fn reviewed_projection_keeps_row_alignment_and_excludes_undeclared_children() {
        use serde_json::json;
        let declared = declaration(&[
            "id",
            "household.size",
            "contacts[].id",
            "contacts[].office.name",
        ]);
        let mut input = json!({"id":"a","household":{"size":3,"secret":"omit"},
            "contacts":[{"id":"2","office":{"name":"x","extra":123}},{"id":"1","office":{"name":null},"other":"omit"}]});
        let expected = json!({"id":"a","household.size":3,
            "contacts":[{"id":"2","office":{"name":"x"}},{"id":"1","office":{"name":null}}]});
        assert_eq!(reviewed(&declared, &input).unwrap(), expected);
        input["contacts"][0]["office"]["extra"] = json!("changed");
        assert_eq!(reviewed(&declared, &input).unwrap(), expected);
        assert!(reviewed(&declaration(&["contacts"]), &input).is_err());
        assert!(reviewed(&declaration(&["contacts[].office"]), &input).is_err());
        for malformed in [
            json!(true),
            json!({}),
            json!([1]),
            json!([{"id":"x","office":0}]),
            json!([{"id":"x","office.name":"flat"}]),
            json!([{"id":"x","office":{"name":[]}}]),
            json!(vec![json!({"id":"x"}); 101]),
        ] {
            input["contacts"] = malformed;
            assert!(reviewed(&declared, &input).is_err());
        }
        input["contacts"] = json!([{"id":"x"}]);
        assert_eq!(
            reviewed(&declared, &input).unwrap()["contacts"],
            json!([{"id":"x","office":{"name":null}}])
        );
        input["contacts"] = json!([]);
        assert_eq!(reviewed(&declared, &input).unwrap()["contacts"], json!([]));
    }

    #[test]
    fn a_projection_carries_declared_fields_and_null_for_missing_ones() {
        let declaration = declaration(&["id", "answers.age", "answers.name"]);
        let value = serde_json::json!({"id": "a", "answers": {"age": "045"}});
        let projected = project(&declaration, &value);
        assert_eq!(
            projected,
            serde_json::json!({"id": "a", "answers.age": "045", "answers.name": null}),
            "a missing field projects as null, never aborts"
        );
    }

    #[test]
    fn a_path_that_leaves_the_objects_projects_as_null() {
        let declaration = declaration(&["answers.age.years", "answers"]);
        let value = serde_json::json!({"answers": {"age": "045"}});
        let projected = project(&declaration, &value);
        assert_eq!(
            projected,
            serde_json::json!({"answers.age.years": null, "answers": {"age": "045"}}),
            "a segment landing on a scalar projects as null"
        );
    }

    #[test]
    fn a_dotted_path_reads_a_nested_member_never_a_flat_dotted_name() {
        // The path walks objects and names the projected member as
        // written, so a source with flat rows groups the member in its
        // route before the projection can read it. A flat member whose
        // name is the dotted path refuses rather than project a null.
        let declaration = declaration(&["id", "household.household_size"]);
        let nested = serde_json::json!({"id": "a", "household": {"household_size": 4}});
        assert_eq!(
            project(&declaration, &nested),
            serde_json::json!({"id": "a", "household.household_size": 4})
        );
        assert_eq!(flat_dotted_member(&declaration, &nested), None);
        let flat = serde_json::json!({"id": "a", "household.household_size": 4});
        assert_eq!(
            flat_dotted_member(&declaration, &flat),
            Some("household.household_size"),
            "a flat member whose name holds a dot is not the dotted path"
        );
        // A plain miss, or a nested null, is not a flat dotted name.
        for value in [
            serde_json::json!({"id": "a"}),
            serde_json::json!({"id": "a", "household": {"household_size": null}}),
        ] {
            assert_eq!(flat_dotted_member(&declaration, &value), None, "{value}");
        }
    }

    #[test]
    fn child_digest_matches_the_pass_and_tracks_only_selected_children_in_order() {
        let fields = declaration(&["contacts[].id", "contacts[].office.name"]);
        let mut input = json!({"contacts":[{"id":1,"extra":"a"},{"id":2,"office":{"name":"b"}}]});
        let expected = projected_digest(&fields, &input, &reviewed(&fields, &input).unwrap());
        assert_eq!(item_digest(&fields, &input).unwrap(), expected);
        input["contacts"][0]["extra"] = json!("changed");
        assert_eq!(item_digest(&fields, &input).unwrap(), expected);
        input["contacts"].as_array_mut().unwrap().reverse();
        assert_ne!(item_digest(&fields, &input).unwrap(), expected);
        input["contacts"].as_array_mut().unwrap().reverse();
        input["contacts"][1]["office"]["name"] = json!("changed");
        assert_ne!(item_digest(&fields, &input).unwrap(), expected);
    }

    #[test]
    fn malformed_children_have_no_item_digest_in_either_mode() {
        let mut fields = declaration(&["contacts[].id", "office.name"]);
        for mode in [ProjectionDigestOf::Projection, ProjectionDigestOf::Value] {
            fields.digest_of = mode;
            for invalid in [
                json!({}),
                json!({"contacts":[1]}),
                json!({"contacts":[{"id":[]}]}),
                json!({"contacts":[],"office.name":"flat"}),
            ] {
                assert!(item_digest(&fields, &invalid).is_err());
            }
        }
    }

    #[test]
    fn a_value_digest_includes_the_sorted_child_paths_even_for_empty_arrays() {
        let input = json!({"contacts":[]});
        let digest = |paths: &[&str]| {
            let mut fields = declaration(paths);
            fields.digest_of = ProjectionDigestOf::Value;
            item_digest(&fields, &input).unwrap()
        };
        let original = digest(&["contacts[].id", "contacts[].name"]);
        assert_eq!(original, digest(&["contacts[].name", "contacts[].id"]));
        assert_ne!(original, digest(&["contacts[].id"]));
    }

    #[test]
    fn child_rows_keep_the_same_digest_as_identical_legacy_projections() {
        let legacy = declaration(&["contacts"]);
        let children = declaration(&["contacts[].id"]);
        for item in [
            json!({"contacts":[]}),
            json!({"contacts":[{"id":2},{"id":1}]}),
        ] {
            assert_eq!(
                item_digest(&legacy, &item).unwrap(),
                item_digest(&children, &item).unwrap()
            );
            assert_eq!(
                digest_input(&children, &item, &item),
                canonical_bytes(&item)
            );
        }
    }

    #[test]
    fn the_digest_is_plain_sha256_over_the_canonical_projection() {
        let declaration = declaration(&["id", "answers.age"]);
        let value = serde_json::json!({"answers": {"age": "045"}, "id": "a"});
        let digest = item_digest(&declaration, &value).unwrap();
        assert!(
            digest.starts_with("sha256:"),
            "the digest carries the sha256 label"
        );
        let hex = digest.trim_start_matches("sha256:");
        assert_eq!(hex.len(), 64, "the digest carries 64 hex digits");
        assert!(
            hex.bytes()
                .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase()),
            "the hex is lowercase"
        );
        // The digest covers the canonical projection, so member order in
        // the source value cannot move it.
        let reordered = serde_json::json!({"id": "a", "answers": {"age": "045"}});
        assert_eq!(item_digest(&declaration, &reordered).unwrap(), digest);
        // A changed projected field changes the digest.
        let changed = serde_json::json!({"id": "a", "answers": {"age": "046"}});
        assert_ne!(item_digest(&declaration, &changed).unwrap(), digest);
    }

    #[test]
    fn a_value_digest_covers_the_item_and_the_declared_fields_and_ignores_key_order() {
        let mut decl = declaration(&["id"]);
        decl.digest_of = ProjectionDigestOf::Value;
        let value = serde_json::json!({"id": "a", "nested": {"b": 1, "a": 2}});
        let digest = item_digest(&decl, &value).unwrap();
        let reordered = serde_json::json!({"nested": {"a": 2, "b": 1}, "id": "a"});
        assert_eq!(
            item_digest(&decl, &reordered).unwrap(),
            digest,
            "the canonical form, not the arriving member order, defines the digest"
        );
        // The declared fields decide what the destination receives, so a
        // field-list edit re-flags every item even when the value is
        // unchanged; the order the fields are listed in does not.
        let mut other_projection = declaration(&["answers.age"]);
        other_projection.digest_of = ProjectionDigestOf::Value;
        assert_ne!(
            item_digest(&other_projection, &value).unwrap(),
            digest,
            "a changed field list changes a value digest"
        );
        let mut two = declaration(&["id", "nested.a"]);
        two.digest_of = ProjectionDigestOf::Value;
        let mut swapped = declaration(&["nested.a", "id"]);
        swapped.digest_of = ProjectionDigestOf::Value;
        assert_eq!(
            item_digest(&two, &value).unwrap(),
            item_digest(&swapped, &value).unwrap(),
            "the field list's order plays no part"
        );
    }

    #[test]
    fn canonical_bytes_are_compact_sorted_json() {
        let value = serde_json::json!({"b": [1, {"y": 2, "x": 3}], "a": "s"});
        let bytes = canonical_bytes(&value);
        assert_eq!(
            String::from_utf8(bytes).as_deref(),
            Ok(r#"{"a":"s","b":[1,{"x":3,"y":2}]}"#)
        );
    }
}
