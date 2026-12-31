// SPDX-License-Identifier: Apache-2.0
use super::*;

/// Schema for the generated JSON read-back document. No v1 schema is changed.
pub fn schema() -> serde_json::Result<Vec<u8>> {
    let mut doc = serde_json::to_value(schemars::schema_for!(Target))?;
    doc["title"] = json!(KIND);
    doc["x-registry-maximum-bytes"] = json!(MAXIMUM_BYTES);
    doc["$id"] =
        json!("https://id.registrystack.org/schemas/flow/target/target.v1alpha1.schema.json");
    for (key, value) in [("apiVersion", API_VERSION), ("kind", KIND)] {
        doc["properties"][key] = json!({"type":"string","const":value});
        let required = doc["required"].as_array_mut().expect("required fields");
        if !required.contains(&json!(key)) {
            required.push(json!(key));
        }
    }
    doc["properties"]["build"] =
        json!({"type":"string","maxLength":64,"pattern":"^[0-9]+[.][0-9]+[.][0-9]+$"});
    doc["properties"]["projectVersions"]["minItems"] = json!(1);
    doc["properties"]["callerRoles"]["maxItems"] = json!(MAXIMUM_ROLES);
    doc["properties"]["unresolved"]["maxItems"] = json!(MAXIMUM_UNRESOLVED);
    for (path, count) in [
        ("/properties/providers", MAXIMUM_PROVIDERS),
        ("/properties/hooks", MAXIMUM_HOOKS),
        ("/properties/schedules", MAXIMUM_HOOKS),
        ("/$defs/Provider/properties/operations", MAXIMUM_OPERATIONS),
    ] {
        let map = doc.pointer_mut(path).expect("target map");
        map["propertyNames"] = json!({"$ref":"#/$defs/LocalId"});
        map["maxProperties"] = json!(count);
    }
    let defs = &mut doc["$defs"];
    defs["Activity"]["enum"]
        .as_array_mut()
        .expect("activity list")
        .push(json!(crate::Activity::CallExternal));
    defs["Capabilities"]["properties"]["controls"]["maxItems"] =
        json!(Control::installed(true, true).len());
    // A scalar target cannot offer scripts, even when it lists other controls.
    defs["Capabilities"]["if"] = json!({"properties":{"capabilityVersion":{"const":1}}});
    defs["Capabilities"]["then"] =
        json!({"properties":{"controls":{"items":{"not":{"const":Control::LocalScript}}}}});
    defs["Provider"]["properties"]["provider"] =
        json!({"type":"string","pattern":"^[a-z][a-z0-9_-]{0,63}[.][a-z][a-z0-9_-]{0,63}$"});
    let variants = &mut defs["Grant"]["properties"]["variants"];
    variants["minItems"] = json!(1);
    variants["maxItems"] = json!(MAXIMUM_VARIANTS);
    variants["uniqueItems"] = json!(true);
    let selection = json!({"type":"string","pattern":"^[a-zA-Z0-9_.-]{1,64}$"});
    // A settings tuple retains the original native attribute spellings.
    // These are exact strings, including owner-defined numeric identifiers.
    defs["Variant"]["properties"]["settings"] = json!({
        "type":"object",
        "propertyNames":{"$ref":"#/$defs/ExternalId", "enum": crate::CALL_SETTINGS,
                         "x-registry-member-names": true},
        "additionalProperties":selection,
        "maxProperties": crate::CALL_SETTINGS.len()
    });
    defs["Hook"]["properties"]["fields"] = json!({"type":"array","items":{"type":"string","pattern":"^[a-z][a-zA-Z0-9_-]{0,63}$"},"uniqueItems":true,"maxItems":MAXIMUM_FIELDS});
    defs["Hook"]["properties"]["version"] = selection;
    // Optional properties are omitted. The platform reader rejects explicit null.
    for (definition, key) in [
        ("Capabilities", "work"),
        ("Capabilities", "execution"),
        ("Variant", "permittedDeadlineSeconds"),
        ("Unresolved", "provider"),
        ("Unresolved", "operation"),
        ("Unresolved", "process"),
    ] {
        let property = &mut defs[definition]["properties"][key];
        if let Some(branches) = property.get_mut("anyOf").and_then(Value::as_array_mut) {
            branches.retain(|s| s["type"] != "null");
        }
        if let Some(types) = property.get_mut("type").and_then(Value::as_array_mut) {
            types.retain(|s| s != "null");
        }
    }
    let durations = &mut defs["Variant"]["properties"]["permittedDeadlineSeconds"];
    durations["minItems"] = json!(1);
    durations["maxItems"] = json!(128);
    let mut bytes = serde_json::to_vec_pretty(&doc)?;
    bytes.push(b'\n');
    Ok(bytes)
}
