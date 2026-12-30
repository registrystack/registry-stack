// SPDX-License-Identifier: Apache-2.0
//! Compile a reviewed mapping against the owner's public explanation.
//! No CLI invocation, live service, secret provider or owner crate is needed.
use crate::{
    fields::EXACT,
    native::{
        decode_profiles, project_version, recovery_issue, MAPPING_FORMAT, MAPPING_V2_FORMAT,
        PROVIDER_FORMAT, PROVIDER_V2_FORMAT,
    },
    problem,
    proposal::{self, Verb, HANDLE},
    verify_provider, Activity, Basis, Diagnostic, Errors, Field, FlowProvider, Index, Operation,
    Origin, Resource, Settlement, Trigger, Type, FOUND_RECORD, FOUND_REVISION, SEARCH_RESULTS,
};
use registry_platform_canonical_json::{parse_json_strict_within, ParseLimits};
use registry_platform_config::sha256_uri;
use registry_platform_yaml::{
    escape_pointer_segment, BoundedU32, Digest, Document, ExternalId, LocalId, Severity,
    UniqueList, MAXIMUM_DOCUMENT_BYTES,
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

/// A whole number that Flow sends. An owner may state one end of the range or
/// none. Flow then uses the numbers that JSON carries exactly, so the form
/// decides what a person can enter and the owner still checks every value.
fn sent_integer(ranges: &[&Value], basis: Basis) -> Option<Field> {
    let end = |name: &str| {
        ranges
            .iter()
            .filter_map(|range| range.get(name))
            .map(Value::as_i64)
            .collect::<Option<Vec<_>>>()
    };
    let f = Field {
        kind: Type::Integer,
        basis,
        minimum: end("minimum")?.into_iter().chain([-EXACT]).max(),
        maximum: end("maximum")?.into_iter().chain([EXACT]).min(),
        ..Default::default()
    };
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

/// Why one selection cannot be exported. `at` is a pointer inside that
/// selection. The text names public fields and decisions, never a value.
struct Cause {
    at: String,
    message: String,
    fix: String,
}

fn cause(at: impl Into<String>, message: impl Into<String>, fix: impl Into<String>) -> Cause {
    Cause {
        at: at.into(),
        message: message.into(),
        fix: fix.into(),
    }
}

/// The report has the right envelope but not a member that the selection needs.
fn unread(at: &str) -> Cause {
    cause(
        at,
        "The owner report does not describe this definition completely.",
        "Create the report again with the owner's own tool from the same release as flow.",
    )
}

fn member(group: &str, key: &str) -> String {
    format!("/{group}/{}", escape_pointer_segment(key))
}

fn unknown(group: &str, key: &str) -> Cause {
    cause(
        member(group, key),
        "The owner's definition has no such field.",
        "Use the public name of a field in the owner report.",
    )
}

fn unsupported(group: &str, key: &str) -> Cause {
    cause(
        member(group, key),
        "Flow cannot carry the type or the bounds that the owner states for this field.",
        "Select a closed code list, a text with a maximum length, a whole number with \
         a minimum and a maximum, a date, a date and time, a yes or no value or a reference.",
    )
}

/// A value that Flow receives needs both ends, because a value outside them
/// would stop the run.
fn unbounded(group: &str, key: &str, fix: String) -> Cause {
    cause(
        member(group, key),
        "The owner states no minimum and maximum for this whole number, so Flow cannot check a value it receives.",
        fix,
    )
}

fn open_integer(schema: &Value) -> bool {
    schema["type"] == "integer" && !(schema["minimum"].is_i64() && schema["maximum"].is_i64())
}

fn duplicate(group: &str, key: &str) -> Cause {
    cause(
        member(group, key),
        "The contract declares this field a second time.",
        "Declare each field once, either in the contract or in the selection.",
    )
}

fn unwanted(at: &str) -> Cause {
    cause(
        at,
        "This member does not apply to the selected activity.",
        "Remove it from the selection.",
    )
}

const RETURNED: &str = "changes-requested";

/// Whether an installed office could report this decision with this code.
fn reports(s: &Selection, result: &Value, outcome: &Value, code: &LocalId) -> bool {
    let op = &s.contract;
    let settlement = &outcome["settlement"];
    let returned = settlement == RETURNED;
    let by_key = op.recovery.settlement == Some(Settlement::ByKey);
    let result_needed = s.result_on.contains(code)
        && s.outputs
            .values()
            .any(|name| list(&result["required"]).iter().any(|n| n == name));
    // These two codes report a review that ended without a decision.
    !matches!(code.as_str(), "superseded" | "cancelled")
        && if by_key {
            returned == (code.as_str() == RETURNED)
        } else {
            !returned
        }
        && op
            .outputs
            .get("receipt")
            .is_none_or(|f| f.on.contains(code) == (settlement == "approved"))
        && op
            .outputs
            .iter()
            .filter(|(name, f)| f.kind == Type::Code && *name != "status")
            .all(|(_, f)| f.on.is_empty() || f.on.contains(code))
        && (!result_needed || outcome["resultRequired"] == true)
}

fn list(value: &Value) -> &[Value] {
    value.as_array().map_or(&[], Vec::as_slice)
}

/// The operator links each decision to a code in the installation. Refuse
/// here only when no link can work: a decision without a code, or a code that
/// no decision can give. The host applies the same rules to the chosen links.
fn check_decisions(s: &Selection, policy: &Value) -> Result<(), Cause> {
    const STATUS: &str = "/contract/outputs/status/codes";
    let result = &policy["resultSchema"];
    let decisions = list(&policy["outcomes"]);
    let codes = s
        .contract
        .outputs
        .get("status")
        .map_or(&[][..], |f| &f.codes[..]);
    if decisions.is_empty() || codes.is_empty() {
        return Err(if codes.is_empty() {
            cause(
                "/contract/outputs",
                "The contract has no status codes.",
                "Declare a status output with a code for each result of the review.",
            )
        } else {
            unread("/contract/settings/policy")
        });
    }
    let offered = list(&policy["stages"])
        .last()
        .and_then(|stage| stage["outcomes"].as_array());
    for decision in decisions {
        let id = decision["id"]
            .as_str()
            .ok_or_else(|| unread("/contract/settings/policy"))?;
        // An approval that the last stage does not offer cannot settle a review.
        if decision["settlement"] == "approved"
            && offered.is_some_and(|ids| ids.iter().all(|v| v != id))
        {
            continue;
        }
        if let Some((name, _)) = s.contract.outputs.iter().find(|(name, f)| {
            f.kind == Type::Code && *name != "status" && f.codes.iter().all(|c| c.as_str() != id)
        }) {
            return Err(cause(
                format!("/contract{}/codes", member("outputs", name)),
                format!("The policy can settle with the decision {id}, which this output does not list."),
                format!("Add {id} to the codes, then route it in the process."),
            ));
        }
        if !codes.iter().any(|code| reports(s, result, decision, code)) {
            return Err(cause(
                STATUS,
                format!("No status code can report the decision {id} of the policy."),
                if decision["settlement"] == RETURNED {
                    format!("Add the code {RETURNED} and use by-key settlement in a v1alpha2 mapping, then route it in the process.")
                } else {
                    "Add a code for it and list that code in the outputs it fills. Do not reuse a code that promises a receipt or a required result the decision does not give.".into()
                },
            ));
        }
    }
    for code in codes {
        if !matches!(code.as_str(), "superseded" | "cancelled")
            && !decisions.iter().any(|d| reports(s, result, d, code))
        {
            return Err(cause(
                STATUS,
                format!("No decision of the policy can give the status code {code}."),
                "Remove the code, or select the policy version that has this decision.",
            ));
        }
    }
    Ok(())
}

fn bind(
    mut s: Selection,
    owner: &Owner,
    provider: &str,
    report: &Value,
    v2: bool,
) -> Result<Operation, Cause> {
    if s.contract.native.is_some() {
        return Err(cause(
            "/contract/native",
            "The exporter writes this member from the owner report.",
            "Remove it from the mapping.",
        ));
    }
    for (group, fields) in [("inputs", &s.inputs), ("outputs", &s.outputs)] {
        if !names(fields) {
            return Err(cause(
                format!("/{group}"),
                "A field name is not valid, or two entries select the same owner field.",
                "Start each name with a lowercase letter and select each owner field once.",
            ));
        }
    }
    if s.contract.activity != Activity::ReadRecord && !s.required_outputs.is_empty() {
        return Err(unwanted("/requiredOutputs"));
    }
    for (i, key) in s.required_outputs.iter().enumerate() {
        if !s.outputs.contains_key(key.as_str()) || s.proposed.contains(key) {
            return Err(cause(
                format!("/requiredOutputs/{i}"),
                "Only a selected output that is not proposed can be required.",
                "Select the field under outputs and remove it from proposed.",
            ));
        }
    }
    let (revision, action_revision, answer_roles) = match (owner.product, s.contract.activity) {
        (Product::Breg, activity) => {
            let model = &report["explanation"];
            if model["registryId"] != owner.project.as_str() {
                return Err(other_project());
            }
            let action = match activity {
                Activity::ReadRecord => {
                    bind_read(&mut s, model)?;
                    None
                }
                Activity::RunRegistryAction => Some(bind_action(&mut s, model)?),
                Activity::ProposalOperation | Activity::AwaitProposal => {
                    Some(bind_proposal(&mut s, model, provider, v2)?)
                }
                _ => return Err(other_activity()),
            };
            (&model["revision"], action, None)
        }
        (Product::Casework, activity) => {
            if report["project"]["id"] != owner.project.as_str() {
                return Err(other_project());
            }
            if !activity.human() {
                return Err(other_activity());
            }
            let policy = bind_review(&mut s, report, v2)?;
            (&policy["binding"]["digest"], None, answer_roles(policy)?)
        }
    };
    let mut op = s.contract;
    op.native = Some(Native {
        project: owner.project.clone(),
        revision: serde_json::from_value(revision.clone())
            .map_err(|_may_quote_owner_report| unread(""))?,
        action_revision,
        record_type: s.record_type,
        inputs: s.inputs,
        outputs: s.outputs,
        effects: s.effects,
        answer_roles,
    });
    if op.proposal.is_some() || op.wait.is_some() {
        proposal::validate(&op, provider).map_err(|finding| proposal_cause(&op, &finding))?;
    }
    Ok(op)
}

fn other_project() -> Cause {
    cause(
        "",
        "The owner report describes another project than the mapping names.",
        "Create the report from the project that owner.product and owner.project name.",
    )
}

fn other_activity() -> Cause {
    cause(
        "/contract/activity",
        "This command cannot export the activity from this owner's report.",
        "Use a record read, an action or a proposal step for a register, and a question or a decision for an office.",
    )
}

fn bind_read(s: &mut Selection, model: &Value) -> Result<(), Cause> {
    for (at, absent) in [
        ("/effects", s.effects.is_empty()),
        ("/resultOn", s.result_on.is_empty()),
    ] {
        if !absent {
            return Err(unwanted(at));
        }
    }
    if let Some(i) = s
        .proposed
        .iter()
        .position(|k| !s.outputs.contains_key(k.as_str()))
    {
        return Err(cause(
            format!("/proposed/{i}"),
            "Only a selected output can be proposed.",
            "Select the field under outputs.",
        ));
    }
    let record = s
        .record_type
        .as_ref()
        .and_then(|id| find(&model["recordTypes"], "/id", id.as_str()))
        .ok_or_else(|| {
            cause(
                "/recordType",
                "The register has no record type with this name.",
                "Use the identifier of a record type in the owner report.",
            )
        })?;
    // Conditions make the read a search. Without them it is a read by ID or a
    // list, whose inputs the contract states.
    let search = !s.inputs.is_empty();
    if search {
        bind_search(s, record)?;
    } else if let Some(issue) = s.contract.plain_read_issue() {
        return Err(cause(
            format!("/contract{}", issue.at),
            issue.message,
            issue.fix,
        ));
    }
    for (dst, name) in &s.outputs {
        let source =
            find(&record["fields"], "/apiName", name).ok_or_else(|| unknown("outputs", dst))?;
        let proposed = s.proposed.iter().any(|k| k.as_str() == dst);
        // A selected proposed field must be present in the filing.
        let schema = stated(source).ok_or_else(|| unsupported("outputs", dst))?;
        // The model lists the rules of a record type beside its fields.
        let mut schema = schema.clone();
        if open_integer(&schema) {
            let rules = record["constraints"].as_object();
            for rule in rules.into_iter().flat_map(|rules| rules.values()) {
                if rule["type"] != "int-range" || rule["field"] != source["id"] {
                    continue;
                }
                for (end, tighter) in [
                    ("minimum", i64::max as fn(i64, i64) -> i64),
                    ("maximum", i64::min),
                ] {
                    if let Some(limit) = rule[end].as_i64() {
                        let stated = schema[end].as_i64().unwrap_or(limit);
                        schema[end] = json!(tighter(stated, limit));
                    }
                }
            }
            if open_integer(&schema) {
                return Err(unbounded(
                    "outputs",
                    dst,
                    format!("Add an int-range constraint with a minimum and a maximum for {name} to the record type and create the owner report again, or leave the field out of the selection."),
                ));
            }
        }
        let mut f = field(
            &schema,
            if proposed {
                Basis::Proposed
            } else {
                Basis::Confirmed
            },
        )
        .ok_or_else(|| unsupported("outputs", dst))?;
        // Turning a missing field into a successful read would
        // let later consumers rely on a condition that never held.
        f.optional = source["required"] != true
            && !proposed
            && !s.required_outputs.iter().any(|k| k.as_str() == dst);
        if search {
            f.on = only_one();
        }
        if s.contract.outputs.insert(dst.clone(), f).is_some() {
            return Err(duplicate("outputs", dst));
        }
    }
    Ok(())
}

/// Optional BReg fields use an explicit value-or-null union.
fn stated(source: &Value) -> Option<&Value> {
    let schema = &source["schema"];
    match schema.get("anyOf") {
        Some(choices)
            if source["required"] == false
                && list(choices).len() == 2
                && choices[1] == json!({"type":"null"}) =>
        {
            Some(&choices[0])
        }
        Some(_) => None,
        None => Some(schema),
    }
}

fn only_one() -> UniqueList<LocalId> {
    serde_json::from_value(json!([SEARCH_RESULTS[0]])).expect("a fixed code")
}

/// Write what a search for one record already fixes: its results, the
/// identity of the record and a condition for each selected field. Which
/// fields a caller may search is a permission that only the register knows.
fn bind_search(s: &mut Selection, record: &Value) -> Result<(), Cause> {
    let op = &mut s.contract;
    for (at, absent) in [
        ("/contract/inputs", op.inputs.is_empty()),
        ("/contract/outputs", op.outputs.is_empty()),
    ] {
        if !absent {
            return Err(cause(
                at,
                "The exporter writes this member of a search for one record.",
                "Leave it empty. Select the conditions under inputs and the results under outputs.",
            ));
        }
    }
    if s.outputs.is_empty() {
        return Err(cause(
            "/outputs",
            "The search selects no field of the record.",
            "Select at least one field that the process needs.",
        ));
    }
    if let Some(taken) = s
        .outputs
        .keys()
        .find(|key| ["status", FOUND_RECORD, FOUND_REVISION].contains(&key.as_str()))
    {
        return Err(cause(
            member("outputs", taken),
            "This name belongs to the search itself.",
            "Give the selected output another name.",
        ));
    }
    for (dst, name) in &s.inputs {
        let source =
            find(&record["fields"], "/apiName", name).ok_or_else(|| unknown("inputs", dst))?;
        let schema = stated(source).ok_or_else(|| unsupported("inputs", dst))?;
        let mut f = if schema["type"] == "integer" {
            sent_integer(&[schema], Basis::Proposed)
        } else {
            field(schema, Basis::Proposed)
        }
        .filter(|f| f.kind.comparable())
        .ok_or_else(|| {
            cause(
                member("inputs", dst),
                "Flow cannot search by a field of this type or without the bounds that the owner states.",
                "Search by a text with a maximum length, a code, a yes or no value, a whole number, a reference or a date.",
            )
        })?;
        // A text that is too short for the register finds nothing.
        if f.kind == Type::String {
            f.minimum_length = None;
            f.allow_empty = true;
        }
        op.inputs.insert(dst.clone(), f);
    }
    let fixed = |kind| Field {
        kind,
        basis: Basis::Confirmed,
        on: only_one(),
        ..Default::default()
    };
    op.outputs.insert(
        "status".into(),
        Field {
            codes: serde_json::from_value(json!(SEARCH_RESULTS)).expect("fixed codes"),
            on: Default::default(),
            ..fixed(Type::Code)
        },
    );
    op.outputs
        .insert(FOUND_RECORD.into(), fixed(Type::Reference));
    op.outputs.insert(
        FOUND_REVISION.into(),
        Field {
            minimum: Some(1),
            maximum: Some(EXACT),
            ..fixed(Type::Integer)
        },
    );
    Ok(())
}

/// Whether an origin allows this selection of its operation.
fn selects(origin: &Origin, op: &Operation) -> bool {
    std::iter::once(&origin.settings)
        .chain(origin.alternative_settings.iter().flatten())
        .any(|settings| *settings == op.settings)
}

/// The record types that a reference in this output can have.
fn returned<'a>(op: &'a Operation, output: &str, model: &'a Value) -> Vec<&'a str> {
    if op.activity == Activity::RunRegistryAction {
        return selected_action(op, model)
            .map(|action| list(&action["plan"]["effects"]))
            .unwrap_or_default()
            .iter()
            .filter_map(|effect| effect["target"]["recordType"].as_str())
            .collect();
    }
    let Some((native, record)) = op
        .native
        .as_ref()
        .and_then(|native| Some((native, native.record_type.as_ref()?.as_str())))
    else {
        return Vec::new();
    };
    match native.outputs.get(output) {
        None => vec![record],
        Some(api) => find(&model["recordTypes"], "/id", record)
            .and_then(|found| find(&found["fields"], "/apiName", api))
            .and_then(|field| field["fieldType"]["target"].as_str())
            .into_iter()
            .collect(),
    }
}

/// Write the record type of a proposal's input at the step it comes from, so
/// that both ends of the mapping state the same one.
fn state_sources(
    operations: &mut Index<Vec<Operation>>,
    provider: &str,
    model: &Value,
) -> Vec<(String, usize, Cause)> {
    let mut refused = Vec::new();
    let mut wanted: Vec<(String, usize, String, Origin, Resource)> = Vec::new();
    for (name, choices) in operations.iter() {
        for (i, op) in choices.iter().enumerate() {
            if op.activity != Activity::ProposalOperation {
                continue;
            }
            for (dst, field) in &op.inputs {
                if let (Some(resource), Some(origin)) = (&field.resource, op.origins.get(dst)) {
                    if resource.kind == "record" && origin.provider.as_deref() == Some(provider) {
                        wanted.push((
                            name.clone(),
                            i,
                            dst.clone(),
                            origin.clone(),
                            resource.clone(),
                        ));
                    }
                }
            }
        }
    }
    for (name, i, dst, origin, resource) in wanted {
        let Some(sources) = origin
            .operation
            .as_ref()
            .and_then(|operation| operations.get_mut(operation.as_str()))
        else {
            continue;
        };
        for op in sources {
            if !selects(&origin, op) {
                continue;
            }
            let gives = returned(op, &origin.field, model).contains(&resource.name.as_str());
            let Some(field) = op.outputs.get_mut(&origin.field) else {
                continue;
            };
            if !gives {
                refused.push((
                    name.clone(),
                    i,
                    cause(
                        format!("/contract/origins/{}", escape_pointer_segment(&dst)),
                        format!(
                            "The register expects a record of the type \"{}\" here, and this source gives another one.",
                            resource.name
                        ),
                        "Take the reference from a step that reads, creates or changes a record of that type.",
                    ),
                ));
            } else if field.kind == Type::Reference && field.resource.is_none() {
                field.resource = Some(resource.clone());
            }
        }
    }
    refused
}

/// Returns the pinned revision of the action's definition.
fn bind_action(s: &mut Selection, model: &Value) -> Result<Digest, Cause> {
    for (at, absent) in [
        ("/recordType", s.record_type.is_none()),
        ("/outputs", s.outputs.is_empty()),
        ("/proposed", s.proposed.is_empty()),
        ("/resultOn", s.result_on.is_empty()),
    ] {
        if !absent {
            return Err(unwanted(at));
        }
    }
    let op = &mut s.contract;
    let action = selected_action(op, model)?;
    if action["execution"]["mode"] != "immediate" {
        return Err(cause(
            "/contract/settings/action",
            "This action waits for a review or runs elsewhere. A run-registry-action step needs an immediate action.",
            "Select an immediate action, or use proposal steps for a reviewed change.",
        ));
    }
    if let Some(issue) = op.immediate_result_issue() {
        return Err(cause(
            format!("/contract{}", issue.at),
            issue.message,
            issue.fix,
        ));
    }
    let effects = &action["plan"]["effects"];
    if list(effects).is_empty()
        || list(effects).len() != s.effects.len()
        || s.effects
            .iter()
            .any(|name| find(effects, "/id", name.as_str()).is_none())
    {
        return Err(cause(
            "/effects",
            "The selection does not name exactly the changes this action makes.",
            "List every effect of the action in the owner report once.",
        ));
    }
    // An operator cannot compensate for a missing process
    // input. Only owner-identified protected approval evidence
    // is populated separately from the checked process ports.
    for input in list(&action["inputs"]) {
        let name = input["apiName"].as_str().ok_or_else(|| unread("/inputs"))?;
        let mapped = s.inputs.iter().find(|(_, api)| *api == name);
        if input["approvalEvidence"] == true {
            if let Some((dst, _)) = mapped {
                return Err(cause(
                    member("inputs", dst),
                    "The host fills this input from the approval itself.",
                    "Remove it from the selected inputs.",
                ));
            }
            if input["required"] != true {
                return Err(cause(
                    "/contract/settings/action",
                    format!("The action does not require its approval evidence {name}."),
                    "Ask the register's owner to make the approval evidence required.",
                ));
            }
        } else if input["required"] == true && mapped.is_none() {
            return Err(cause(
                "/inputs",
                format!("The action requires the input {name}, which the selection leaves out."),
                format!("Select {name} under inputs and state its origin."),
            ));
        }
    }
    action_inputs(op, &s.inputs, action)?;
    action_revision(action)
}

fn selected_action<'a>(op: &Operation, model: &'a Value) -> Result<&'a Value, Cause> {
    op.settings
        .get("action")
        .and_then(|id| find(&model["actions"], "/id", id))
        .ok_or_else(|| {
            cause(
                "/contract/settings/action",
                "The register has no action with this name.",
                "Use the identifier of an action in the owner report.",
            )
        })
}

fn action_revision(action: &Value) -> Result<Digest, Cause> {
    serde_json::from_value(action["revision"].clone())
        .map_err(|_may_quote_owner_report| unread("/contract/settings/action"))
}

/// Give each selected input the type and the bounds of the action's own.
fn action_inputs(
    op: &mut Operation,
    selected: &Index<String>,
    action: &Value,
) -> Result<(), Cause> {
    for (dst, name) in selected {
        let source =
            find(&action["inputs"], "/apiName", name).ok_or_else(|| unknown("inputs", dst))?;
        let origin = op.origins.get(dst).ok_or_else(|| no_origin(dst))?;
        let (schema, basis) = (&source["schema"], origin.basis.unwrap_or_default());
        let mut f = if schema["type"] == "integer" {
            // The register states what its records accept in the author's report.
            sent_integer(&[schema, &source["storedRange"]], basis)
        } else {
            field(schema, basis)
        }
        .ok_or_else(|| unsupported("inputs", dst))?;
        f.optional = source["required"] != true;
        if op.inputs.insert(dst.clone(), f).is_some() {
            return Err(duplicate("inputs", dst));
        }
    }
    Ok(())
}

/// Write everything about one proposal step that the register or the closed
/// proposal protocol already fixes: the handle, the results and the types.
/// `proposal::validate` stays the only judge of the outcome.
fn bind_proposal(
    s: &mut Selection,
    model: &Value,
    provider: &str,
    v2: bool,
) -> Result<Digest, Cause> {
    for (at, absent) in [
        ("/recordType", s.record_type.is_none()),
        ("/outputs", s.outputs.is_empty()),
        ("/proposed", s.proposed.is_empty()),
        ("/resultOn", s.result_on.is_empty()),
        ("/effects", s.effects.is_empty()),
    ] {
        if !absent {
            return Err(unwanted(at));
        }
    }
    let op = &mut s.contract;
    if !v2 {
        return Err(cause(
            "/contract/activity",
            "Proposal steps need the v1alpha2 contract.",
            "Use a flow/mapping/v1alpha2 mapping.",
        ));
    }
    for (at, absent) in [
        ("/contract/inputs", op.inputs.is_empty()),
        ("/contract/outputs", op.outputs.is_empty()),
        ("/contract/correlates", op.correlates.is_empty()),
        (
            "/contract/proposal/inputs",
            op.proposal.as_ref().is_none_or(|c| c.inputs.is_empty()),
        ),
    ] {
        if !absent {
            return Err(cause(
                at,
                "The exporter writes this member of a proposal step.",
                "Leave it empty. Select the inputs of the action under inputs.",
            ));
        }
    }
    let action = selected_action(op, model)?;
    if action["execution"]["mode"] != "proposal" {
        return Err(cause(
            "/contract/settings/action",
            "This action does not work through a proposal.",
            "Use a run-registry-action step for an immediate action.",
        ));
    }
    let mode = &action["execution"]["proposal"]["application"]["mode"];
    let revision = action_revision(action)?;
    let name = op.settings.get("action").cloned().unwrap_or_default();
    if let Some(taken) = s.inputs.keys().find(|key| HANDLE.contains(&key.as_str())) {
        return Err(cause(
            format!("/inputs/{taken}"),
            "This name belongs to the proposal handle.",
            "Give the selected input another name.",
        ));
    }
    let handle = |on: &[&str]| {
        proposal::handle_fields(provider, &name, on)
            .ok_or_else(|| unread("/contract/settings/action"))
    };
    let codes: Vec<&str>;
    match op.activity {
        Activity::ProposalOperation => {
            let verb = op
                .proposal
                .as_ref()
                .ok_or_else(|| {
                    cause(
                        "/contract/proposal",
                        "The step names no command.",
                        "Add proposal.command, for example start or submit.",
                    )
                })?
                .command;
            match verb {
                Verb::Start | Verb::Edit | Verb::Revise | Verb::Rebase => {}
                Verb::Submit | Verb::Retry | Verb::Cancel | Verb::Apply => {
                    if !s.inputs.is_empty() {
                        return Err(cause(
                            "/inputs",
                            format!(
                                "The command {} sends no input of the action.",
                                verb.as_str()
                            ),
                            "Remove the selected inputs. The step carries the proposal handle.",
                        ));
                    }
                }
                Verb::Add | Verb::Answer | Verb::Message => return Err(cause(
                    "/contract/proposal/command",
                    format!("This command cannot export {}.", verb.as_str()),
                    "Write this operation by hand in a separate provider document and review it.",
                )),
            }
            if verb == Verb::Start {
                let missing = list(&action["inputs"]).iter().find(|input| {
                    input["required"] == true && s.inputs.values().all(|v| input["apiName"] != **v)
                });
                if let Some(input) = missing {
                    let api = input["apiName"].as_str().ok_or_else(|| unread("/inputs"))?;
                    return Err(cause(
                        "/inputs",
                        format!(
                            "The action requires the input {api}, which the selection leaves out."
                        ),
                        format!("Select {api} under inputs and state its origin."),
                    ));
                }
            } else {
                op.inputs = handle(&[])?;
                handle_origins(op);
            }
            if verb == Verb::Apply && mode != "manual" {
                return Err(cause(
                    "/contract/proposal/command",
                    "The register applies this action itself after its review.",
                    "Remove the apply step and wait for the status applied.",
                ));
            }
            action_inputs(op, &s.inputs, action)?;
            // The host starts a proposal only with references of a known type.
            for (dst, api) in &s.inputs {
                let target = find(&action["inputs"], "/apiName", api)
                    .and_then(|input| input["fieldType"]["target"].as_str());
                if let (Some(name), Some(field)) = (target, op.inputs.get_mut(dst)) {
                    field.resource = Some(Resource {
                        source: provider.to_owned(),
                        kind: "record".into(),
                        name: name.to_owned(),
                    });
                }
            }
            if let Some(command) = &mut op.proposal {
                for (dst, api) in &s.inputs {
                    let pair = ExternalId::new(api)
                        .ok()
                        .zip(ExternalId::new(dst).ok())
                        .ok_or_else(|| unknown("inputs", dst))?;
                    command.inputs.insert(pair.0, pair.1);
                }
            }
            op.outputs = handle(&proposal::RESULTS[..1])?;
            codes = proposal::RESULTS.to_vec();
        }
        _ => {
            if !s.inputs.is_empty() {
                return Err(unwanted("/inputs"));
            }
            let wait = op.wait.ok_or_else(|| {
                cause(
                    "/contract/wait",
                    "The step does not say what it waits for.",
                    "Add wait with until, applicationMode and the two intervals.",
                )
            })?;
            if json!(wait.application_mode) != *mode {
                return Err(cause(
                    "/contract/wait/applicationMode",
                    "The register applies this action in the other way.",
                    if mode == "manual" {
                        "Use manual, and give ready-to-apply a path."
                    } else {
                        "Use automatic, and wait for applied."
                    },
                ));
            }
            op.inputs = handle(&[])?;
            handle_origins(op);
            op.outputs = handle(&[])?;
            if wait.until == proposal::Until::AskOrResolution {
                let ask = serde_json::from_value(
                    json!({"type":"reference","basis":"confirmed","on":["ask-open"]}),
                )
                .map_err(|_invalid_ask_field| unread("/contract/wait"))?;
                op.outputs.insert("askId".into(), ask);
            }
            op.correlates = [HANDLE[0], HANDLE[2]]
                .map(|key| (key.to_owned(), key.to_owned()))
                .into_iter()
                .collect();
            codes = wait.statuses().collect();
        }
    }
    let status = serde_json::from_value(json!({"type":"code","basis":"confirmed","codes":codes}))
        .map_err(|_invalid_status_field| unread("/contract/outputs"))?;
    op.outputs.insert("status".into(), status);
    Ok(revision)
}

/// All three parts of a handle come from one step. Its author names that step
/// for proposalId, and the other parts follow under their own names.
fn handle_origins(op: &mut Operation) {
    let Some(first) = op.origins.get(HANDLE[0]).cloned() else {
        return;
    };
    for key in &HANDLE[1..] {
        op.origins.entry((*key).to_owned()).or_insert_with(|| {
            let mut origin = first.clone();
            origin.field = (*key).to_owned();
            origin
        });
    }
}

/// Say what is wrong with a proposal step in the words of its mapping.
fn proposal_cause(op: &Operation, finding: &Diagnostic) -> Cause {
    match finding.path.trim_start_matches('/') {
        "proposal" if op.wait.is_some() => cause(
            "/contract/recovery",
            "The wait does not fit its own time limits, or it is not a plain read.",
            "Use method read, protection none and no settlement. Keep reconciliationIntervalSeconds within maximumProposalWaitSeconds, and that within windowSeconds.",
        ),
        "proposal" => cause(
            "/contract/recovery",
            "A proposal command is sent once and settled by its key.",
            "Use method lookup, settlement by-key, protection none and maximumAttempts 1.",
        ),
        "origins" => cause(
            "/contract/origins/proposalId",
            "The proposal handle must come from one step that confirmed it.",
            "Name the operation that returned the proposal of this action, with its settings.",
        ),
        _ => cause(
            "/contract/settings",
            "The settings of a proposal step are the action and its version, and no guard of another activity applies.",
            "Set action and version only, and remove members that belong to other activities.",
        ),
    }
}

fn no_origin(key: &str) -> Cause {
    cause(
        member("inputs", key),
        "The contract does not say where this input comes from.",
        "Add an entry with the same name under contract.origins.",
    )
}

fn answer_roles(policy: &Value) -> Result<Option<Index<AnswerRole>>, Cause> {
    let Some(value) = policy.get("answerRoles") else {
        return Ok(None);
    };
    serde_json::from_value::<Index<AnswerRole>>(value.clone())
        .ok()
        .filter(|roles| json!(roles) == *value)
        .map(Some)
        .ok_or_else(|| unread("/contract/settings/policy"))
}

fn bind_review<'a>(s: &mut Selection, report: &'a Value, v2: bool) -> Result<&'a Value, Cause> {
    for (at, absent) in [
        ("/recordType", s.record_type.is_none()),
        ("/effects", s.effects.is_empty()),
        ("/proposed", s.proposed.is_empty()),
    ] {
        if !absent {
            return Err(unwanted(at));
        }
    }
    let op = &s.contract;
    let policy = op
        .settings
        .get("policy")
        .and_then(|id| find(&report["reviewPolicies"], "/binding/id", id))
        .ok_or_else(|| {
            cause(
                "/contract/settings/policy",
                "The office has no review policy with this name.",
                "Use the identifier of a review policy in the owner report.",
            )
        })?;
    if op
        .settings
        .get("version")
        .is_none_or(|v| policy["binding"]["version"] != v.as_str())
    {
        return Err(cause(
            "/contract/settings/version",
            "The office has another version of this policy.",
            "Review the current version, then select it here and in the process.",
        ));
    }
    let purpose = if op.activity == Activity::AskAnOffice {
        "answer"
    } else {
        "approval"
    };
    if policy["purpose"] != purpose {
        return Err(cause(
            "/contract/activity",
            "The purpose of the policy does not fit this activity.",
            "Use ask-an-office for a policy that answers and request-decision for one that approves.",
        ));
    }
    if s.outputs.is_empty() != s.result_on.is_empty() {
        return Err(cause(
            "/resultOn",
            "Result fields and the codes that carry them must be given together.",
            "List the status codes that carry the selected outputs, or remove both.",
        ));
    }
    check_decisions(s, policy)?;
    let display = &policy["displaySchema"];
    let shown = display["properties"]
        .as_object()
        .ok_or_else(|| unread("/contract/settings/policy"))?;
    if let Some(name) = shown.keys().find(|k| s.inputs.values().all(|v| v != *k)) {
        return Err(cause(
            "/inputs",
            format!("The review shows the field {name}, which the selection leaves out."),
            format!("Select {name} under inputs and state its origin."),
        ));
    }
    let op = &mut s.contract;
    for (dst, name) in &s.inputs {
        let schema = shown.get(name).ok_or_else(|| unknown("inputs", dst))?;
        let origin = op.origins.get(dst).ok_or_else(|| no_origin(dst))?;
        let mut f = if let Some(file) = schema.get("x-registry-file") {
            // The office owns the file and schema. Flow sends only the
            // version selected by a completed, required answer.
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
                return Err(cause(
                    member("inputs", dst),
                    "A shown file must come from a completed answer that this step requires.",
                    "Add the answer that selects the file under contract.requires.",
                ));
            }
            Field {
                kind: Type::Reference,
                basis: Basis::Confirmed,
                ..Default::default()
            }
        } else if v2 && schema["type"] == "array" {
            display_collection(schema, origin.basis.unwrap_or_default())
                .ok_or_else(|| unsupported("inputs", dst))?
        } else if schema["type"] == "integer" {
            sent_integer(&[schema], origin.basis.unwrap_or_default())
                .ok_or_else(|| unsupported("inputs", dst))?
        } else {
            field(schema, origin.basis.unwrap_or_default())
                .ok_or_else(|| unsupported("inputs", dst))?
        };
        f.optional = !list(&display["required"]).iter().any(|n| n == name);
        if op.inputs.insert(dst.clone(), f).is_some() {
            return Err(duplicate("inputs", dst));
        }
    }
    let result = &policy["resultSchema"];
    for (dst, name) in &s.outputs {
        let schema = result["properties"]
            .get(name)
            .ok_or_else(|| unknown("outputs", dst))?;
        if open_integer(schema) {
            return Err(unbounded(
                "outputs",
                dst,
                format!("Add a minimum and a maximum to {name} in the result schema of the policy, then create the owner report again."),
            ));
        }
        let mut f = field(schema, Basis::Confirmed).ok_or_else(|| unsupported("outputs", dst))?;
        f.on = s.result_on.clone();
        f.optional = !list(&result["required"]).iter().any(|n| n == name);
        if op.outputs.insert(dst.clone(), f).is_some() {
            return Err(duplicate("outputs", dst));
        }
    }
    Ok(policy)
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
    /// What the owner still has to grant. An export gives no permission.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    #[cfg_attr(feature = "schema", schemars(default))]
    pub notes: Vec<String>,
}

/// The declared mapping profile selects the output envelope. The owner's
/// explanation keeps its own version and is checked independently by bind.
fn read_mapping(bytes: &[u8]) -> Result<(FlowMapping, Document, bool), Errors> {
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
                return Err(vec![placed(
                    &decoded.document,
                    "flow.operation.settlement",
                    name,
                    i,
                    &format!("/contract/recovery/{key}"),
                    "The recovery settings do not match this activity and mapping version.",
                    remedy,
                )]);
            }
        }
    }
    Ok((spec, decoded.document, v2))
}

/// Report a problem in one selection at the closest member the mapping has.
fn placed(
    document: &Document,
    code: &str,
    operation: &str,
    index: usize,
    at: &str,
    message: &str,
    fix: &str,
) -> Diagnostic {
    let selection = format!("/operations/{}/{index}", escape_pointer_segment(operation));
    let path = format!("{selection}{at}");
    let mut closest = path.as_str();
    while closest.len() > selection.len() && document.span_of(closest).is_none() {
        closest = closest.rsplit_once('/').map_or("", |(parent, _)| parent);
    }
    let mut finding = document.diagnostic_at_key(Severity::Error, code, closest, message, fix);
    finding.path = path;
    let mut diagnostic = Diagnostic::from(finding);
    diagnostic.object_id = operation.to_owned();
    diagnostic
}

pub fn export(
    mapping: &Path,
    report: &Path,
    output: &Path,
    against: Option<&Path>,
) -> Result<(String, Comparison), Errors> {
    let (spec, document, v2) = read_mapping(&load(mapping, MAXIMUM_DOCUMENT_BYTES)?)?;
    let report = parse_json_strict_within(
        &load(report, 8 * MAXIMUM_DOCUMENT_BYTES)?,
        ParseLimits {
            memory: 64 * MAXIMUM_DOCUMENT_BYTES,
            depth: 128,
        },
    )
    .map_err(|_may_quote_owner_report| invalid("report"))?;
    let (api, kind, command) = match spec.owner.product {
        Product::Breg => (
            "id.registrystack.org/formats/breg/ctl-report/v1alpha1",
            "BRegCtlReport",
            "bregctl explain model",
        ),
        Product::Casework => (
            "id.registrystack.org/formats/casework/report/v1",
            "CaseworkReport",
            "caseworkctl explain",
        ),
    };
    if report["command"] != "explain"
        || report["apiVersion"] != api
        || report["kind"] != kind
        || matches!(spec.owner.product, Product::Breg)
            && report["explanation"]["kind"] != "BRegModelExplanation"
    {
        return Err(vec![problem(
            "export.incompatible",
            "report",
            &format!("The owner report is not the report of `{command}`."),
            &format!("Create the report with `{command}` and `--format json` from the project that the mapping names."),
        )]);
    }
    if report["ok"] != true || spec.operations.is_empty() {
        return Err(invalid("report"));
    }
    let mut operations = Index::new();
    let mut refused = Errors::new();
    for (name, choices) in spec.operations {
        let mut selections = Vec::new();
        for (i, selection) in choices.into_iter().enumerate() {
            match bind(selection, &spec.owner, spec.provider.as_str(), &report, v2) {
                Ok(op) => selections.push(op),
                Err(Cause { at, message, fix }) => refused.push(placed(
                    &document,
                    "flow.export.incompatible",
                    &name,
                    i,
                    &at,
                    &message,
                    &fix,
                )),
            }
        }
        operations.insert(name, selections);
    }
    if !refused.is_empty() {
        return Err(refused);
    }
    let provider = spec.provider.as_str();
    for (name, i, Cause { at, message, fix }) in
        state_sources(&mut operations, provider, &report["explanation"])
    {
        refused.push(placed(
            &document,
            "flow.export.incompatible",
            &name,
            i,
            &at,
            &message,
            &fix,
        ));
    }
    if !refused.is_empty() {
        return Err(refused);
    }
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
        notes: Vec::new(),
    };
    for (name, op) in next
        .operations
        .iter()
        .flat_map(|(name, ops)| ops.iter().map(move |op| (name, op)))
    {
        if op.finds_one()
            && next.operations.values().flatten().any(|later| {
                later.activity == Activity::RunRegistryAction
                    && later.origins.values().any(|o| {
                        o.field == FOUND_RECORD
                            && o.provider.as_deref() == Some(provider)
                            && o.operation.as_ref().map(LocalId::as_str) == Some(name.as_str())
                            && selects(o, op)
                    })
            })
        {
            comparison.notes.push(format!(
                "{name}: a later action changes the found record and reads it again by its ID. The access profile of this read needs get as well as list on that record type. The register's report does not say which profile Flow uses."
            ));
        }
        let reviewed = selected_action(op, &report["explanation"])
            .is_ok_and(|action| action["execution"]["proposal"]["review"]["type"] != "none");
        match op.proposal.as_ref().map(|c| c.command) {
            Some(Verb::Apply) => comparison.notes.push(format!(
                "{name}: this contract gives no right to apply. Only a caller with a separate Apply grant at the register can act on ready-to-apply."
            )),
            Some(Verb::Start | Verb::Submit) if reviewed => comparison.notes.push(format!(
                "{name}: check whether the review policy excludes the person who asked. If it does, the office refuses a proposal that a service account submitted. The register's report does not say this."
            )),
            _ => {}
        }
    }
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
