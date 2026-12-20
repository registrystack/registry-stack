// SPDX-License-Identifier: Apache-2.0

use registry_platform_yaml::{ExternalId, LocalId};
use serde::{Deserialize, Serialize};
#[cfg(feature = "validation")]
use {
    crate::{
        generate,
        mapping::{json_equal, projection::target_node},
        model_reference_from, parse_target_path,
        public_schema::compile_validator,
        AdapterMapping, Assignment,
    },
    registry_platform_config::sha256_uri,
    registry_platform_yaml::Diagnostic,
    serde_json::Value,
    std::collections::BTreeMap,
};

/// The same byte-for-byte generation and table checks used by the runtime,
/// available to an offline authoring tool without compiling or running Rhai.
/// The host verifies the target role, artifact paths, digests and schema.
#[cfg(feature = "validation")]
pub fn verify_mapping_source(
    model: &AdapterMapping,
    schema: &Value,
    model_file_name: &str,
    script: &[u8],
    tables: &[CodeMap],
) -> Result<(), Vec<Diagnostic>> {
    prepare(model, schema, tables, Some((model_file_name, script))).map(|_| ())
}

#[cfg(feature = "validation")]
pub(crate) fn prepare(
    model: &AdapterMapping,
    schema: &Value,
    tables: &[CodeMap],
    reviewed: Option<(&str, &[u8])>,
) -> Result<(String, BTreeMap<String, CodeMap>), Vec<Diagnostic>> {
    let digest = sha256_uri(&serde_json::to_vec(model).expect("mapping is serializable"));
    let reference = model_reference_from(
        &model.mapping.script,
        reviewed.map_or("model.mapping.yaml", |(f, _)| f),
    );
    let script = generate(model, schema, &reference, &digest)?;
    if reviewed.is_some_and(|(_, bytes)| script.as_bytes() != bytes) {
        return Err(invalid(
            "/mapping/script",
            "the approved script differs from the generated script",
        ));
    }
    let mut resolved = BTreeMap::new();
    for id in model.code_map_ids() {
        let mut matching = tables.iter().filter(|table| table.id.as_str() == id);
        let Some(table) = matching.next().filter(|_| matching.next().is_none()) else {
            return Err(invalid(
                "/assignments",
                "each referenced codeMap needs exactly one table from the selected pack",
            ));
        };
        resolved.insert(id.to_owned(), table.clone());
    }

    if !resolved.is_empty() {
        check_entries(&model.assignments, schema, &resolved, "", false)?;
    }
    Ok((script, resolved))
}

#[cfg(feature = "validation")]
fn check_entries(
    assignments: &[Assignment],
    schema: &Value,
    tables: &BTreeMap<String, CodeMap>,
    pointer: &str,
    parent_patterns: bool,
) -> Result<(), Vec<Diagnostic>> {
    for (i, a) in assignments.iter().enumerate() {
        if a.code_map.is_none() && a.each.is_none() {
            continue;
        }
        let at = format!("{pointer}/assignments/{i}");
        let path = parse_target_path(&a.target).map_err(|_| invalid(&at, "invalid target path"))?;
        // A pattern can constrain the same field as properties, or its
        // enclosing list. A single field validator cannot prove that case.
        let mut patterns = parent_patterns;
        let mut target = schema;
        for name in &path {
            patterns |= target
                .get("patternProperties")
                .and_then(Value::as_object)
                .is_some_and(|patterns| !patterns.is_empty());
            target = target_node(target, std::slice::from_ref(name))
                .ok_or_else(|| invalid(&at, "invalid target path"))?;
        }
        if let Some(each) = &a.each {
            check_entries(
                &each.assignments,
                &target["items"],
                tables,
                &format!("{at}/each"),
                patterns,
            )?;
        }
        if let Some(id) = &a.code_map {
            if patterns {
                return Err(vec![Diagnostic::error(
                    "adapter.mapping.invalid-plan",
                    format!("{at}/codeMap"),
                    "the codeMap target is inside an object with patternProperties",
                    "Declare the target's constraints directly under properties.",
                )]);
            }
            // A table can feed several fields, each with its own constraints.
            let validator = compile_validator(target)
                .map_err(|_| invalid(&format!("{at}/target"), "invalid codeMap target schema"))?;
            if tables[id.as_str()]
                .entries
                .values()
                .any(|v| !accepts(target, v) || !validator.is_valid(v))
            {
                return Err(invalid(
                    &format!("{at}/codeMap"),
                    "a codeMap result is incompatible with its target",
                ));
            }
        }
    }
    Ok(())
}

// Preserve the engine's scalar and integer limits and exact enum/const
// comparisons even where JSON Schema permits numeric coercion.
#[cfg(feature = "validation")]
fn accepts(schema: &Value, value: &Value) -> bool {
    let fits = |name: &str| match name {
        "string" => value.is_string(),
        "number" => value.is_number(),
        "integer" => value.is_i64() || value.is_u64(),
        "boolean" => value.is_boolean(),
        "null" => value.is_null(),
        _ => false,
    };
    let scalar = !value.is_object() && !value.is_array() && (!value.is_u64() || value.is_i64());
    scalar
        && match &schema["type"] {
            Value::String(name) => fits(name),
            Value::Array(types) => types.iter().filter_map(Value::as_str).any(fits),
            Value::Null => true,
            _ => false,
        }
        && schema.get("const").is_none_or(|v| json_equal(value, v))
        && schema
            .get("enum")
            .and_then(Value::as_array)
            .is_none_or(|vs| vs.iter().any(|v| json_equal(value, v)))
}

#[cfg(feature = "validation")]
pub(crate) fn invalid(path: &str, reason: &'static str) -> Vec<Diagnostic> {
    vec![Diagnostic::error(
        "adapter.mapping.invalid-plan",
        path,
        reason,
        "Check the mapping, selected code tables and closed target schema before generating again.",
    )]
}

/// One code map: an explicit conversion table, the port of Camel's type
/// converter. A missing key raises `conversion.unmapped` on a route or
/// `mapping.unmapped` in a checked assignment. Converters cannot be chained.
/// The member stays small enough for CFG-YAML-6 so its content can move to
/// a digest-pinned data file without a format change.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CodeMap {
    /// The map identifier.
    pub id: LocalId,
    /// The conversion entries; each key is the upstream's own code value,
    /// the wire name the source system documents (CFG-ID-2).
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "external_id_map_schema::<serde_json::Value>")
    )]
    pub entries: std::collections::BTreeMap<ExternalId, serde_json::Value>,
}

impl registry_platform_yaml::Identified for CodeMap {
    fn id(&self) -> &str {
        self.id.as_str()
    }
}

impl CodeMap {
    /// The entry one conversion looks up: exact and case-sensitive over
    /// a string key. An invalid external id matches no entry.
    #[must_use]
    pub fn lookup(&self, key: &str) -> Option<&serde_json::Value> {
        let key = ExternalId::new(key).ok()?;
        self.entries.get(&key)
    }
}

/// The schema of a map whose keys are the upstream's wire names
/// (`ExternalId`, CFG-ID-1): an object whose property names are
/// `ExternalId` and whose values are `V`.
#[cfg(feature = "schema")]
pub fn external_id_map_schema<V: schemars::JsonSchema>(
    generator: &mut schemars::SchemaGenerator,
) -> schemars::Schema {
    let names = generator.subschema_for::<registry_platform_yaml::ExternalId>();
    schemars::json_schema!({
        "type": "object",
        "propertyNames": names,
        "additionalProperties": generator.subschema_for::<V>(),
    })
}
