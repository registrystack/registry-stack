// SPDX-License-Identifier: Apache-2.0
//! Compile a reviewed mapping against the owner's public explanation.
//! No CLI invocation, live service, secret provider or owner crate is needed.
use crate::{
    native::{
        decode_profiles, project_version, recovery_issue, MAPPING_FORMAT, MAPPING_V2_FORMAT,
        PROVIDER_FORMAT, PROVIDER_V2_FORMAT,
    },
    problem, verify_provider, Activity, Basis, Errors, Field, FlowProvider, Index, Operation,
    Trigger, Type,
};
use registry_platform_canonical_json::{parse_json_strict_within, ParseLimits};
use registry_platform_config::sha256_uri;
use registry_platform_yaml::{
    escape_pointer_segment, BoundedU32, Digest, ExternalId, LocalId, Severity, UniqueList,
    MAXIMUM_DOCUMENT_BYTES,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    fs::File,
    io::{Read, Write},
    path::Path,
};

#[derive(Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FlowMapping {
    #[cfg_attr(feature = "schema", schemars(required, with = "BoundedU32<2, 2>"))]
    pub capability_version: Option<BoundedU32<2, 2>>,
    pub provider: ExternalId,
    pub version: ExternalId,
    pub owner: Owner,
    #[serde(default)]
    pub events: Index<Trigger>,
    #[serde(default)]
    pub requests: Index<Trigger>,
    pub operations: Index<Vec<Selection>>,
}

#[derive(Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Owner {
    pub product: Product,
    pub project: LocalId,
}

#[derive(Deserialize, Clone, Copy)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum Product {
    Breg,
    Casework,
}

#[derive(Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Selection {
    pub contract: Operation,
    pub record_type: Option<LocalId>,
    pub inputs: Index<String>,
    pub outputs: Index<String>,
    #[serde(default)]
    pub effects: UniqueList<LocalId>,
    #[serde(default)]
    pub proposed: UniqueList<ExternalId>,
    /// Confirmed read fields required on every successful result of this projection.
    #[serde(default)]
    pub required_outputs: UniqueList<ExternalId>,
    #[serde(default)]
    pub result_on: UniqueList<LocalId>,
}

/// Native API names and digests, never root paths or credentials.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Native {
    pub project: LocalId,
    pub revision: Digest,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub action_revision: Option<Digest>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub record_type: Option<LocalId>,
    pub inputs: Index<String>,
    pub outputs: Index<String>,
    pub effects: UniqueList<LocalId>,
    /// Only the Casework explanation can supply roles. The policy revision
    /// above also covers the owner-selected visibility and separation rules.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(skip))]
    pub answer_roles: Option<Index<AnswerRole>>,
}

/// Public review-policy pins in an approved v2 export. They constrain the
/// plan. The office independently validates actual answers and permissions.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AnswerRole {
    pub policy: AnswerPolicy,
    pub procedure: LocalId,
    pub step: LocalId,
    pub cardinality: Cardinality,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub relationship: Option<LocalId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub maximum_items: Option<BoundedU32<1, 64>>,
    pub outcomes: UniqueList<LocalId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revisit: Option<Revisit>,
    #[serde(default, skip_serializing_if = "Index::is_empty")]
    pub question: Index<ExternalId>,
    #[serde(default, skip_serializing_if = "Index::is_empty")]
    pub result: Index<ExternalId>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct AnswerPolicy {
    pub id: LocalId,
    pub version: ExternalId,
    pub digest: Digest,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum Cardinality {
    One,
    Each,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Revisit {
    pub outcome: LocalId,
    pub maximum_passes: BoundedU32<2, 64>,
}

impl AnswerRole {
    pub(crate) fn valid(&self) -> bool {
        let each = self.cardinality == Cardinality::Each;
        each == self.relationship.is_some()
            && each == self.maximum_items.is_some()
            && (1..=64).contains(&self.outcomes.len())
            && self
                .revisit
                .as_ref()
                .is_none_or(|r| !self.outcomes.contains(&r.outcome))
            && self
                .question
                .keys()
                .chain(self.result.keys())
                .all(|n| ExternalId::new(n).is_ok())
            && self
                .result
                .values()
                .collect::<std::collections::BTreeSet<_>>()
                .len()
                == self.result.len()
    }
}

fn invalid(at: &str) -> Errors {
    vec![problem(
        "export.incompatible",
        at,
        "The mapping does not match an exact native owner definition.",
        "Check the owner project, selected inputs, result fields, effects and pinned version.",
    )]
}

fn load(path: &Path, limit: usize) -> Result<Vec<u8>, Errors> {
    let mut bytes = Vec::new();
    if !path
        .symlink_metadata()
        .is_ok_and(|m| m.is_file() && m.len() <= limit as u64)
        || File::open(path)
            .and_then(|f| f.take(limit as u64 + 1).read_to_end(&mut bytes))
            .is_err()
        || bytes.len() > limit
    {
        return Err(invalid("file"));
    }
    Ok(bytes)
}

fn find<'a>(list: &'a Value, path: &str, id: &str) -> Option<&'a Value> {
    let mut entries = list
        .as_array()?
        .iter()
        .filter(|v| v.pointer(path).and_then(Value::as_str) == Some(id));
    let entry = entries.next()?;
    entries.next().is_none().then_some(entry)
}

fn field(schema: &Value, basis: Basis) -> Option<Field> {
    let mut f = Field {
        basis,
        ..Default::default()
    };
    match schema["type"].as_str()? {
        "integer" => {
            f.kind = Type::Integer;
            f.minimum = Some(schema["minimum"].as_i64()?);
            f.maximum = Some(schema["maximum"].as_i64()?);
        }
        "boolean" => f.kind = Type::Boolean,
        "string" if schema["enum"].is_array() => {
            f.kind = Type::Code;
            f.codes = serde_json::from_value(schema["enum"].clone()).ok()?;
        }
        "string" => match schema.get("format").map(Value::as_str) {
            Some(Some("date")) => f.kind = Type::Date,
            Some(Some("date-time")) => f.kind = Type::Instant,
            Some(Some("uuid")) => f.kind = Type::Reference,
            None => {
                f.maximum_length = Some(serde_json::from_value(schema["maxLength"].clone()).ok()?);
                let minimum = match schema.get("minLength") {
                    None => 0,
                    Some(value) => value.as_u64()?,
                };
                f.allow_empty = minimum == 0;
                if minimum > 1 {
                    f.minimum_length =
                        Some(serde_json::from_value(schema["minLength"].clone()).ok()?);
                }
            }
            _ => return None,
        },
        _ => return None,
    }
    f.well_formed().then_some(f)
}

/// The same owner-approved display contract is checked during export and
/// installation. Keys and revision metadata are never implicit display fields.
pub fn display_collection(schema: &Value, basis: Basis) -> Option<Field> {
    fn array(schema: &Value, basis: Basis, depth: u64) -> Option<Field> {
        let row = &schema["items"];
        if depth > crate::Bounds::LIMITS.depth
            || schema["type"] != "array"
            || schema.get("minItems").is_some_and(|v| v != 0)
            || schema.get("uniqueItems").is_some_and(|v| v != false)
            || row["type"] != "object"
            || row["additionalProperties"] != false
            || row.get("patternProperties").is_some()
            || [schema, row].iter().any(|s| {
                ["$ref", "anyOf", "oneOf", "allOf", "contains", "prefixItems"]
                    .iter()
                    .any(|k| s.get(*k).is_some())
            })
        {
            return None;
        }
        let properties = row["properties"].as_object()?;
        let required = row
            .get("required")
            .map_or(Some(&[][..]), |r| r.as_array().map(Vec::as_slice))?;
        if required
            .iter()
            .any(|v| v.as_str().is_none_or(|k| !properties.contains_key(k)))
        {
            return None;
        }
        let mut items = Index::new();
        for (name, member) in properties {
            let mut f = if member["type"] == "array" {
                array(member, basis, depth + 1)?
            } else {
                field(member, basis)?
            };
            f.optional = !required.iter().any(|v| v == name);
            items.insert(name.clone(), f);
        }
        Some(Field {
            kind: Type::Collection,
            basis,
            maximum_items: Some(serde_json::from_value(schema["maxItems"].clone()).ok()?),
            maximum_bytes: Some(
                serde_json::from_value(schema["x-registry-maxBytes"].clone()).ok()?,
            ),
            items: Some(items),
            ..Field::default()
        })
    }
    let display = array(schema, basis, 1)?;
    crate::nested::recipient_shape(&display, "display").ok()?;
    Some(display)
}

fn names(fields: &Index<String>) -> bool {
    let mut ids = std::collections::BTreeSet::new();
    fields
        .iter()
        .all(|(k, v)| crate::fields::field_name(k) && ExternalId::new(v).is_ok() && ids.insert(v))
}

/// An office step names a filed record and the person who filed it, or
/// neither. Casework refuses a case that leaves out a person or a filing time
/// its policy needs, so say here which rule asks for it and where to change it.
fn case_problem(name: &str, s: &Selection, report: &Value) -> Option<Diagnostic> {
    let op = &s.contract;
    if !op.activity.human() {
        return None;
    }
    let id = op.settings.get("policy")?;
    let policy = find(&report["reviewPolicies"], "/binding/id", id)?;
    let stage = |excludes: bool| {
        policy["stages"]
            .as_array()?
            .iter()
            .find(|stage| stage["excludeInitiator"] == excludes)?["id"]
            .as_str()
    };
    let refuse = |message: &str, fix: &str| {
        Some(problem(
            "review.case",
            name,
            message,
            &format!("{fix} Then run flow export again."),
        ))
    };
    if let Some(actor) = &op.initiator {
        let filed = op
            .inputs
            .keys()
            .filter(|key| op.origins.get(*key).is_some_and(|o| o.group == actor.group))
            .count();
        if filed != 1 || op.inputs.len() != 1 {
            return refuse(
                "The step names who filed the record, but not exactly one input for that record.",
                "Keep one input for the filed record, with an origin in the same group as initiator.",
            );
        }
        if let Some(stage) = stage(false) {
            return refuse(
                &format!("Stage \"{stage}\" of the policy \"{id}\" lets the person who filed the record decide about it."),
                "Set excludeInitiator: true on that stage in casework.yaml.",
            );
        }
        return None;
    }
    if let Some(input) = op.inputs.keys().next() {
        return refuse(
            &format!("The step sends \"{input}\", but the office does not show it and the step names nobody who filed a record."),
            "Remove that input, or name the person who filed the record with initiator.",
        );
    }
    let without = "Or read a filed record first and name the person who filed it with initiator in this mapping.";
    if let Some(stage) = stage(true) {
        return refuse(
            &format!("Stage \"{stage}\" of the policy \"{id}\" keeps the person who asked away from the decision, and this step names nobody who asked."),
            &format!("Remove excludeInitiator: true from that stage in casework.yaml, or use a policy without it. {without}"),
        );
    }
    let rule = ["answerRoles", "requiredAnswers"]
        .into_iter()
        .find(|rule| policy.get(rule).is_some())
        .or_else(|| {
            policy["displaySchema"]
                .get("x-registry-office")
                .map(|_| "x-registry-office")
        })?;
    refuse(
        &format!("The policy \"{id}\" has {rule}. Casework then checks the filed record itself, and this step names no filed record."),
        &format!("Remove {rule} from the policy in casework.yaml, or use a policy without it. {without}"),
    )
}

fn bind(mut s: Selection, owner: &Owner, report: &Value, v2: bool) -> Option<Operation> {
    let op = &mut s.contract;
    if op.native.is_some() || !names(&s.inputs) || !names(&s.outputs) {
        return None;
    }
    if !s.required_outputs.is_empty()
        && (!matches!(
            (owner.product, op.activity),
            (Product::Breg, Activity::ReadRecord)
        ) || s.required_outputs.iter().any(|key| {
            !s.outputs.contains_key(key.as_str()) || s.proposed.iter().any(|k| k == key)
        }))
    {
        return None;
    }
    let mut action_revision = None;
    let mut answer_roles = None;
    let revision = match owner.product {
        Product::Breg => {
            let model = &report["explanation"];
            if report["kind"] != "BRegCtlReport"
                || model["kind"] != "BRegModelExplanation"
                || model["registryId"] != owner.project.as_str()
            {
                return None;
            }
            match op.activity {
                Activity::ReadRecord => {
                    if !s.inputs.is_empty()
                        || !s.effects.is_empty()
                        || !s.result_on.is_empty()
                        || s.proposed
                            .iter()
                            .any(|k| !s.outputs.contains_key(k.as_str()))
                    {
                        return None;
                    }
                    let record = find(
                        &model["recordTypes"],
                        "/id",
                        s.record_type.as_ref()?.as_str(),
                    )?;
                    for (dst, name) in &s.outputs {
                        let source = find(&record["fields"], "/apiName", name)?;
                        let proposed = s.proposed.iter().any(|k| k.as_str() == dst);
                        // Optional BReg fields use an explicit value-or-null union.
                        // A selected proposed field must be present in the filing.
                        let schema = &source["schema"];
                        let schema = match schema.get("anyOf") {
                            Some(choices)
                                if source["required"] == false
                                    && choices.as_array()?.len() == 2
                                    && choices[1] == json!({"type":"null"}) =>
                            {
                                &choices[0]
                            }
                            Some(_) => return None,
                            None => schema,
                        };
                        let mut f = field(
                            schema,
                            if proposed {
                                Basis::Proposed
                            } else {
                                Basis::Confirmed
                            },
                        )?;
                        // Turning a missing field into a successful read would
                        // let later consumers rely on a condition that never held.
                        f.optional = source["required"] != true
                            && !proposed
                            && !s.required_outputs.iter().any(|k| k.as_str() == dst);
                        if op.outputs.insert(dst.clone(), f).is_some() {
                            return None;
                        }
                    }
                }
                Activity::RunRegistryAction => {
                    if s.record_type.is_some()
                        || !s.outputs.is_empty()
                        || !s.proposed.is_empty()
                        || !s.result_on.is_empty()
                    {
                        return None;
                    }
                    let action = find(&model["actions"], "/id", op.settings.get("action")?)?;
                    let effects = action["plan"]["effects"].as_array()?;
                    if action["execution"]["mode"] != "immediate"
                        || effects.is_empty()
                        || effects.len() != s.effects.len()
                        || s.effects.iter().any(|name| {
                            find(&action["plan"]["effects"], "/id", name.as_str()).is_none()
                        })
                    {
                        return None;
                    }
                    // An operator cannot compensate for a missing process
                    // input. Only owner-identified protected approval evidence
                    // is populated separately from the checked process ports.
                    for input in action["inputs"].as_array()? {
                        let name = input["apiName"].as_str()?;
                        let mapped = s.inputs.values().any(|api| api == name);
                        if input["approvalEvidence"] == true {
                            if mapped || input["required"] != true {
                                return None;
                            }
                        } else if input["required"] == true && !mapped {
                            return None;
                        }
                    }
                    action_revision =
                        Some(serde_json::from_value(action["revision"].clone()).ok()?);
                    for (dst, name) in &s.inputs {
                        let source = find(&action["inputs"], "/apiName", name)?;
                        let mut f = field(
                            &source["schema"],
                            op.origins.get(dst)?.basis.unwrap_or_default(),
                        )?;
                        f.optional = source["required"] != true;
                        if op.inputs.insert(dst.clone(), f).is_some() {
                            return None;
                        }
                    }
                }
                _ => return None,
            }
            &model["revision"]
        }
        Product::Casework => {
            if report["kind"] != "CaseworkReport"
                || report["project"]["id"] != owner.project.as_str()
                || !op.activity.human()
                || s.record_type.is_some()
                || !s.effects.is_empty()
                || !s.proposed.is_empty()
            {
                return None;
            }
            let policy = find(
                &report["reviewPolicies"],
                "/binding/id",
                op.settings.get("policy")?,
            )?;
            if let Some(value) = policy.get("answerRoles") {
                let roles: Index<AnswerRole> = serde_json::from_value(value.clone()).ok()?;
                if json!(roles) != *value {
                    return None;
                }
                answer_roles = Some(roles);
            }
            let display = &policy["displaySchema"];
            if policy["binding"]["version"] != op.settings.get("version")?.as_str()
                || policy["purpose"]
                    != if op.activity == Activity::AskAnOffice {
                        "answer"
                    } else {
                        "approval"
                    }
                || display["properties"].as_object()?.len() != s.inputs.len()
                || s.outputs.is_empty() != s.result_on.is_empty()
            {
                return None;
            }
            for (dst, name) in &s.inputs {
                let schema = &display["properties"][name];
                // The office reads what the author shows. Without a named
                // origin that is a value nobody has confirmed.
                let origin = op.origins.get(dst);
                let basis = origin.map_or(Basis::Proposed, |o| o.basis.unwrap_or_default());
                let mut f = if let Some(file) = schema.get("x-registry-file") {
                    // The office owns the file and schema. Flow sends only the
                    // version selected by a completed, required answer.
                    let origin = origin?;
                    if !file.is_object()
                        || schema.get("type").is_some_and(|kind| kind != "object")
                        || origin.basis.is_some_and(|b| b != Basis::Confirmed)
                        || !op.requires.iter().any(|proof| {
                            proof.group == origin.group
                                && proof.provider == origin.provider
                                && proof.operation == origin.operation
                                && proof.settings == origin.settings
                        })
                    {
                        return None;
                    }
                    Field {
                        kind: Type::Reference,
                        basis: Basis::Confirmed,
                        ..Default::default()
                    }
                } else if v2 && schema["type"] == "array" {
                    display_collection(schema, basis)?
                } else {
                    field(schema, basis)?
                };
                f.optional = !display["required"].as_array()?.iter().any(|n| n == name);
                if op.inputs.insert(dst.clone(), f).is_some() {
                    return None;
                }
            }
            let result = &policy["resultSchema"];
            for (dst, name) in &s.outputs {
                let mut f = field(&result["properties"][name], Basis::Confirmed)?;
                f.on = s.result_on.clone();
                f.optional = !result["required"].as_array()?.iter().any(|n| n == name);
                if op.outputs.insert(dst.clone(), f).is_some() {
                    return None;
                }
            }
            &policy["binding"]["digest"]
        }
    };
    op.native = Some(Native {
        project: owner.project.clone(),
        revision: serde_json::from_value(revision.clone()).ok()?,
        action_revision,
        record_type: s.record_type,
        inputs: s.inputs,
        outputs: s.outputs,
        effects: s.effects,
        answer_roles,
    });
    Some(s.contract)
}

/// A comparison lists the operation names that need another review.
/// The provider document itself is the complete, inspectable contract.
#[derive(Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Comparison {
    pub provider: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub changed: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub previous_digest: Option<Digest>,
    pub changed_operations: Vec<String>,
}

/// The declared mapping profile selects the output envelope. The owner's
/// explanation keeps its own version and is checked independently by bind.
fn read_mapping(bytes: &[u8]) -> Result<(FlowMapping, bool), Errors> {
    let (decoded, v2) = decode_profiles::<FlowMapping>(
        "mapping.json", bytes, MAPPING_FORMAT, MAPPING_V2_FORMAT,
    )
        .map_err(|mut errors| {
            for d in &mut errors {
                if d.path.ends_with("/contract/recovery/settlement")
                    || d.path.ends_with("/contract/recovery/reconciliationIntervalSeconds")
                {
                    d.finding.suggested_action.push_str(
                        " Omit both keys for v1alpha1 and pure reads. A v1alpha2 office task needs \
                         by-key settlement and a positive reconciliationIntervalSeconds within windowSeconds.",
                    );
                }
            }
            errors
        })?;
    let spec = decoded.value;
    if spec.capability_version.is_some() == v2 {
        let remedy = if v2 {
            "Remove capabilityVersion. The v1alpha2 mapping declares its profile through apiVersion."
        } else {
            "Add capabilityVersion 2 to the v1alpha1 mapping."
        };
        let at = if v2 {
            "/capabilityVersion"
        } else {
            "/apiVersion"
        };
        return Err(vec![decoded
            .document
            .diagnostic_at_key(
                Severity::Error,
                "flow.mapping.profile",
                at,
                "The mapping has an incompatible capability declaration.",
                remedy,
            )
            .into()]);
    }
    for (name, variants) in &spec.operations {
        for (i, selection) in variants.iter().enumerate() {
            if let Some((key, remedy)) = recovery_issue(&selection.contract, v2) {
                let base = format!(
                    "/operations/{}/{i}/contract/recovery",
                    escape_pointer_segment(name)
                );
                let path = format!("{base}/{key}");
                let at = if decoded.document.key_span_of(&path).is_some() {
                    &path
                } else {
                    &base
                };
                let mut d = decoded.document.diagnostic_at_key(
                    Severity::Error,
                    "flow.operation.settlement",
                    at,
                    "The recovery settings do not match this activity and mapping version.",
                    remedy,
                );
                d.path = path;
                return Err(vec![d.into()]);
            }
        }
    }
    Ok((spec, v2))
}

pub fn export(
    mapping: &Path,
    report: &Path,
    output: &Path,
    against: Option<&Path>,
) -> Result<(String, Comparison), Errors> {
    let (spec, v2) = read_mapping(&load(mapping, MAXIMUM_DOCUMENT_BYTES)?)?;
    let report = parse_json_strict_within(
        &load(report, 8 * MAXIMUM_DOCUMENT_BYTES)?,
        ParseLimits {
            memory: 64 * MAXIMUM_DOCUMENT_BYTES,
            depth: 128,
        },
    )
    .map_err(|_may_quote_owner_report| invalid("report"))?;
    let api = match spec.owner.product {
        Product::Breg => "id.registrystack.org/formats/breg/ctl-report/v1alpha1",
        Product::Casework => "id.registrystack.org/formats/casework/report/v1",
    };
    if report["command"] != "explain"
        || report["ok"] != true
        || report["apiVersion"] != api
        || spec.operations.is_empty()
    {
        return Err(invalid("report"));
    }
    let mut operations = Index::new();
    for (name, choices) in spec.operations {
        let selections = choices
            .into_iter()
            .map(|s| {
                if let Some(refused) = case_problem(&name, &s, &report) {
                    return Err(vec![refused]);
                }
                bind(s, &spec.owner, &report, v2).ok_or_else(|| invalid(&name))
            })
            .collect::<Result<Vec<_>, _>>()?;
        operations.insert(name, selections);
    }
    let provider = spec.provider.as_str();
    let mut contract = json!(FlowProvider {
        capability_version: spec.capability_version,
        provider: provider.to_owned(),
        version: spec.version.as_str().to_owned(),
        events: spec.events,
        requests: spec.requests,
        operations
    });
    let format = if v2 {
        PROVIDER_V2_FORMAT
    } else {
        PROVIDER_FORMAT
    };
    contract["apiVersion"] = json!(project_version(format).name);
    contract["kind"] = json!(format.kind);
    let mut bytes =
        serde_json::to_vec_pretty(&contract).map_err(|_may_quote_contract| invalid("output"))?;
    bytes.push(b'\n');
    let digest = sha256_uri(&bytes);
    let next = verify_provider(&bytes, provider, &digest)?;
    let mut comparison = Comparison {
        provider: provider.to_owned(),
        changed: None,
        previous_digest: None,
        changed_operations: Vec::new(),
    };
    if let Some(path) = against {
        let previous = load(path, MAXIMUM_DOCUMENT_BYTES)?;
        let prior_digest = sha256_uri(&previous);
        let prior = verify_provider(&previous, provider, &prior_digest)?;
        comparison.changed = Some(digest != prior_digest);
        comparison.previous_digest =
            Some(Digest::new(prior_digest).map_err(|_invalid_prior_digest| invalid("against"))?);
        comparison.changed_operations = prior
            .operations
            .keys()
            .chain(next.operations.keys())
            .filter(|key| json!(prior.operations.get(*key)) != json!(next.operations.get(*key)))
            .cloned()
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect();
    }
    File::create_new(output)
        .and_then(|mut file| file.write_all(&bytes))
        .map_err(|error| {
            vec![problem(
                "export.destination",
                "",
                &format!("Cannot create the export file ({}).", error.kind()),
                "Choose a new file in a writable directory.",
            )]
        })?;
    Ok((digest, comparison))
}
