// SPDX-License-Identifier: Apache-2.0
//! The producer owns the contents of data. The surrounding HookEnvelope has
//! fixed fields, even when a start reads just one of them. For an event of a
//! BReg register, the exported event contract states what data contains.
use super::{invalid, record, AuthoredMapping, CoordinatorService, Member, Start};
use crate::{
    definition,
    event_trigger::{breg_subject, BREG_RECORD_EVENT},
    CoordinatorError, Result,
};
use registry_platform_config::sha256_uri;
use registry_platform_hooks::HOP_CEILING;
use registry_platform_httputil::valid_resource_uri;
use serde_json::{json, Value};

// A pattern can cover an otherwise undeclared field in an unmapped record.
// Leave its validation to the full schema rather than treating it as additional.
pub(super) fn field<'a>(schema: &'a Value, name: &str) -> &'a Value {
    if let Some(contract) = schema["properties"].get(name) {
        return contract;
    }
    if schema["patternProperties"]
        .as_object()
        .is_some_and(|patterns| !patterns.is_empty())
    {
        return &Value::Bool(true);
    }
    schema
        .get("additionalProperties")
        .unwrap_or(&Value::Bool(true))
}

// Test structural compatibility with one wire shape. Omitted properties are
// fine on an open object. Required fields must all occur in the same variant.
// Value constraints on producer data are checked when projecting a real event.
fn fits(schema: &Value, fields: &[(&str, &str)]) -> bool {
    // Conditional requirements belong to activity responses. The envelope
    // and its subject and causation must declare requirements directly.
    if schema.get("if").is_some() {
        return false;
    }
    if schema["required"].as_array().is_some_and(|keys| {
        keys.iter()
            .any(|key| !fields.iter().any(|(name, _)| key == name))
    }) {
        return false;
    }
    fields.iter().all(|(name, kind)| {
        let field = field(schema, name);
        if field == false {
            return false;
        }
        let compatible = |ty: &Value| ty == kind || (*kind == "integer" && ty == "number");
        *kind == "any"
            || match field.get("type") {
                None => true,
                Some(Value::Array(types)) => types.iter().any(compatible),
                Some(ty) => compatible(ty),
            }
    })
}

// Look for a permitted value only when the author supplied a finite set.
// The existing validator handles intersections with other field constraints.
fn allows_known_value(schema: &Value, valid: impl Fn(&Value) -> bool) -> Result<bool> {
    let values = match (schema.get("const"), schema["enum"].as_array()) {
        (Some(value), _) => std::slice::from_ref(value),
        (_, Some(values)) => values.as_slice(),
        _ => return Ok(true),
    };
    let validator = definition::compile_schema(schema)?;
    Ok(values
        .iter()
        .any(|value| valid(value) && validator.is_valid(value)))
}

// Choose only synthetic defaults and explicit constants or enumerations.
// An unsupported envelope remains available to a full fixture in the CLI.
fn sample_field(schema: &Value, fallback: Value, valid: impl Fn(&Value) -> bool) -> Result<Value> {
    let validator = definition::compile_schema(schema)?;
    schema
        .get("const")
        .into_iter()
        .chain(schema["enum"].as_array().into_iter().flatten())
        .chain(std::iter::once(&fallback))
        .find(|v| valid(v) && validator.is_valid(v))
        .cloned()
        .ok_or_else(mismatch)
}

pub(super) const SAMPLE_TIME: &str = "2026-01-01T00:00:00Z";

pub(super) fn sample_envelope(
    start: &Start,
    paths: &std::collections::BTreeMap<&str, &str>,
) -> Result<Value> {
    let schema = start.event.0.as_value();
    let id = "00000000-0000-4000-8000-000000000001";
    let root = "00000000-0000-4000-8000-000000000002";
    let parent = "00000000-0000-4000-8000-000000000003";
    let source = sample_field(
        field(schema, "source"),
        json!("urn:example:synthetic"),
        |v| v.as_str().is_some_and(valid_resource_uri),
    )?;
    let cause = definition::compile_schema(field(schema, "causation"))?;
    let cause = (0..=HOP_CEILING)
        .map(|hop| match hop {
            0 => json!({"hop":0,"root":id}),
            1 => json!({"hop":1,"root":root,"parent":root}),
            _ => json!({"hop":hop,"root":root,"parent":parent}),
        })
        .find(|c| cause.is_valid(c))
        .ok_or_else(mismatch)?;
    let subject = field(schema, "subject");
    let record = paths.values().any(|p| *p == "/subject/recordReference");
    let proposal = paths.values().any(|p| *p == "/subject/proposalReference");
    if record && proposal {
        return Err(mismatch());
    }
    let (reference, revision) =
        if proposal || (!record && !fits_subject(subject, "recordReference", "recordRevision")?) {
            ("proposalReference", "proposalRevision")
        } else {
            ("recordReference", "recordRevision")
        };
    let mut envelope = json!({"id":id,"type":start.event_type,"source":source,
        "dataschema":start.data_schema,"time":SAMPLE_TIME,"causation":cause,"data":{}});
    if !record && !proposal {
        envelope["subject"][reference] =
            sample_field(field(subject, reference), json!("synthetic"), |v| {
                v.as_str().is_some_and(|s| !s.is_empty())
            })?;
    }
    envelope["subject"][revision] =
        sample_field(field(subject, revision), json!(1), positive_revision)?;
    for key in ["id", "time"] {
        if !definition::compile_schema(field(schema, key))?.is_valid(&envelope[key]) {
            return Err(mismatch());
        }
    }
    Ok(envelope)
}

fn positive_revision(value: &Value) -> bool {
    if let Some(n) = value.as_i64() {
        return n > 0;
    }
    // JSON Schema also accepts 1.0 as an integer. Use the exact exclusive
    // bound since converting i64::MAX to binary64 rounds it up to 2^63.
    value
        .as_f64()
        .is_some_and(|n| n > 0.0 && n < 2_f64.powi(63) && n.fract() == 0.0)
}

fn fits_subject(subject: &Value, reference: &str, revision: &str) -> Result<bool> {
    if !fits(subject, &[(reference, "string"), (revision, "integer")]) {
        return Ok(false);
    }
    allows_known_value(field(subject, revision), positive_revision)
}

fn fits_causation(cause: &Value) -> Result<bool> {
    let root = [("root", "string"), ("hop", "integer")];
    let child = [root[0], root[1], ("parent", "string")];
    let hop = definition::compile_schema(field(cause, "hop"))?;
    Ok((fits(cause, &root) && hop.is_valid(&json!(0)))
        || (fits(cause, &child) && (1..=HOP_CEILING).any(|n| hop.is_valid(&json!(n)))))
}

fn mismatch() -> crate::CoordinatorError {
    invalid(
        "Match a record or proposal event envelope. Select product fields under data, for example /data/reference.",
    )
}

pub(super) fn check(start: &Start) -> Result<()> {
    let event = start.event.0.as_value();
    record(event, false).map_err(|_| mismatch())?;
    let subject = field(event, "subject");
    let envelope = [
        ("id", "string"),
        ("source", "string"),
        ("time", "string"),
        ("type", "string"),
        ("dataschema", "string"),
        ("data", "any"),
        ("subject", "object"),
        ("causation", "object"),
    ];
    if !fits(event, &envelope)
        || !(fits_subject(subject, "recordReference", "recordRevision")?
            || fits_subject(subject, "proposalReference", "proposalRevision")?)
        || !fits_causation(field(event, "causation"))?
        || !allows_known_value(field(event, "source"), |value| {
            value.as_str().is_some_and(valid_resource_uri)
        })?
    {
        return Err(mismatch());
    }
    for (name, value) in [
        ("type", json!(start.event_type)),
        ("dataschema", json!(start.data_schema)),
    ] {
        if !definition::compile_schema(field(event, name))?.is_valid(&value) {
            return Err(mismatch());
        }
    }
    Ok(())
}

// Every record hook has a data schema named by its digest. Proposal hooks
// share one published contract.
fn mismatched(
    field: String,
    message: impl Into<String>,
    action: impl Into<String>,
) -> CoordinatorError {
    CoordinatorError::new("pack.contract", message)
        .at("service.yaml", field)
        .suggest(action)
}

/// The `$schema` keyword tells an exported event schema from the other
/// generated BReg contracts, which name their kind.
pub(super) fn is_contract(document: &Value) -> bool {
    document.get("kind").is_none()
        && document["$schema"].is_string()
        && document["properties"].is_object()
}

fn digest(contract: &Value) -> Result<String> {
    registry_platform_canonical_json::canonicalize_json(contract)
        .map(|bytes| sha256_uri(&bytes))
        .map_err(|_| invalid("The event contract has no canonical form."))
}

fn follows(start: &Start, contract: &Value) -> Result<bool> {
    let schema = start.data_schema.as_str();
    Ok(contract["$id"] == schema
        || (schema.starts_with(BREG_RECORD_EVENT)
            && schema.ends_with(&format!(":{}", digest(contract)?))))
}

/// An event contract that no start follows is stale or was never selected.
pub(super) fn check_contract(
    service: &CoordinatorService,
    contract: &Value,
    pointer: &str,
) -> Result<()> {
    for start in service.starts.values() {
        if follows(start, contract)? {
            return Ok(());
        }
    }
    Err(mismatched(
        pointer.to_owned(),
        format!(
            "No start follows this event contract. Its digest is {}.",
            digest(contract)?
        ),
        "Set dataSchema on the start to the dataschema shown by bregctl hook sample, or install the event contract exported from the same register project.",
    ))
}

/// Compare a start on a BReg event with what the register sends. The subject
/// is the same for every register. Data needs the installed event contract.
pub(super) fn check_register(start: &Start, contracts: &[Value]) -> Result<()> {
    let Some(subject) = breg_subject(start.data_schema.as_str()) else {
        return Ok(());
    };
    if let AuthoredMapping::Fields { fields } = &start.input {
        for (name, member) in &fields.0 {
            if matches!(member, Member::Input { path: Some(path) } if path.0 == subject.pointer()) {
                let (message, action) = subject.misread();
                let field = format!("/input/fields/{}/path", name.0);
                return Err(mismatched(field, message, action));
            }
        }
    }
    let event = start.event.0.as_value();
    if let Some(declared) = event["properties"].get("subject") {
        let sent = json!({"type":"object",
            "required":[subject.reference, subject.revision],
            "properties":{subject.reference:{"type":"string"},
                subject.revision:{"type":"integer","minimum":1}}});
        admits(declared, &sent, "/event/properties/subject")?;
    }
    for contract in contracts {
        if follows(start, contract)? {
            if let Some(declared) = event["properties"].get("data") {
                admits(declared, contract, "/event/properties/data")?;
            }
        }
    }
    Ok(())
}

// A start may ask for less than the register promises. Each rule it states
// must be one the register states too, so no event can be refused on arrival.
fn admits(declared: &Value, sent: &Value, at: &str) -> Result<()> {
    let names = |schema: &Value, key: &str| -> Vec<String> {
        match &schema[key] {
            Value::Array(names) => names
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect(),
            Value::Object(fields) => fields.keys().cloned().collect(),
            _ => Vec::new(),
        }
    };
    let beyond = |ours: Vec<String>, theirs: &[String]| {
        ours.into_iter()
            .filter(|name| !theirs.contains(name))
            .collect::<Vec<_>>()
            .join(", ")
    };
    for (rule, value) in declared.as_object().into_iter().flatten() {
        match rule.as_str() {
            "title" | "description" | "$comment" | "examples" => {}
            "properties" => {
                for (name, field) in value.as_object().into_iter().flatten() {
                    if let Some(sent) = sent["properties"].get(name) {
                        let name = registry_platform_yaml::escape_pointer_segment(name);
                        admits(field, sent, &format!("{at}/properties/{name}"))?;
                    }
                }
            }
            "required" => {
                let promised = names(sent, "required");
                let missing = beyond(names(declared, "required"), &promised);
                if !missing.is_empty() {
                    return Err(mismatched(
                        format!("{at}/required"),
                        format!(
                            "The register does not always send {missing} here. It always sends {}.",
                            promised.join(", ")
                        ),
                        "Require a field that the register always sends, or add the field to the hook's projection in the register project and install the event contract again.",
                    ));
                }
            }
            "additionalProperties" if value.is_boolean() => {
                let undeclared = beyond(names(sent, "properties"), &names(declared, "properties"));
                if value == false && !undeclared.is_empty() {
                    return Err(mismatched(
                        format!("{at}/additionalProperties"),
                        format!("The register also sends {undeclared} here, so this start would refuse every event."),
                        "Remove additionalProperties from this object, or declare every field that the register sends.",
                    ));
                }
            }
            _ if sent.get(rule) == Some(value) => {}
            _ => {
                return Err(mismatched(
                    at.to_owned(),
                    format!("The register does not state the same {rule} for this field."),
                    "Copy the rules of this field from the event contract of the register, then use them in the start's type as well.",
                ));
            }
        }
    }
    Ok(())
}
