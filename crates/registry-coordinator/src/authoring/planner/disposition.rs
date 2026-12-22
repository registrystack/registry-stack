// SPDX-License-Identifier: Apache-2.0
//! One reviewed BReg disposition recorded only after the declared approval
//! decision on the exact unchanged record read, using a pinned generated
//! BReg Action contract shipped in the same installed service release.
use super::{
    event, invalid,
    question::Purpose,
    record_read::{NEXT_EXIT, RECORD_ID},
    request::Source,
    CoordinatorService, InstalledOffer, Offer, Outputs, Uses, Work,
};
use crate::{
    authoring::FieldName,
    definition::{compile_schema, Fields, Member, Reference},
    CoordinatorError, Result,
};
use registry_platform_yaml::{ExternalId, LocalId};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest as _, Sha256};
use std::collections::BTreeMap;

/// Product that generated a contract shipped beside service.yaml.
#[derive(Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub(super) enum ContractKind {
    Breg,
}

/// Generated public product contract pinned in this release's pack.yaml members.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub(super) struct ContractImport {
    /// Producer of the generated contract file.
    #[serde(rename = "type")]
    pub product: ContractKind,
    /// Single verified member file name listed in pack.yaml.
    pub member: ExternalId,
}

/// Selection of one immediate Action from a contract declared in this service.
#[derive(Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub(super) struct ActionSelection {
    /// Local contract identifier declared under contracts in this service.
    pub contract: LocalId,
    /// Exact immediate Action identifier in that contract.
    pub id: LocalId,
}

/// One additional input value for a reviewed BReg disposition.
#[derive(Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub(super) enum DispositionValue {
    /// Visible fact from the reviewed record role (shown in the decision).
    Fact(FieldName),
    /// Fixed text literal validated against the Action's input schema.
    Literal(String),
}

#[cfg(feature = "schema")]
fn fields_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
    let key = generator.subschema_for::<FieldName>();
    let external = generator.subschema_for::<registry_platform_yaml::ExternalId>();
    let value = generator.subschema_for::<DispositionValue>();
    schemars::json_schema!({
        "type": "object",
        "propertyNames": {"allOf": [external, key]},
        "additionalProperties": value,
        "maxProperties": 15
    })
}

/// One reviewed BReg disposition bound to a prior approval decision on the
/// exact unchanged record read. Its receipt proves the disposition only.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub(super) struct Disposition {
    /// Input slot holding the reviewed record role.
    pub record: LocalId,
    /// Field of that role mapped to /data/recordId on the record read.
    pub id_field: FieldName,
    /// Review offer in this service whose decision authorizes the disposition.
    pub decision: LocalId,
    /// Required decision status exit (such as approved) on that review.
    pub on_decision: LocalId,
    /// Additional Action input fields beyond the sole conditional target.
    #[serde(default)]
    #[cfg_attr(feature = "schema", schemars(schema_with = "fields_schema"))]
    pub fields: BTreeMap<FieldName, DispositionValue>,
}

/// Verified metadata extracted from a pinned BReg Action contract.
pub(super) struct ResolvedAction {
    pub contract: LocalId,
    pub action_id: String,
    pub action_revision: String,
    pub target: String,
    pub result_key: String,
    pub record_type: String,
    pub input_schema: Value,
    pub output_schema: Value,
}

fn refused(message: &'static str, action: &'static str, field: &str) -> CoordinatorError {
    CoordinatorError::new("pack.contract", message)
        .at("service.yaml", field)
        .suggest(action)
}

fn sole_required_property(schema: &Value) -> Option<&str> {
    let required = schema.get("required")?.as_array()?;
    if required.len() != 1 {
        return None;
    }
    let name = required[0].as_str()?;
    schema.get("properties")?.get(name)?;
    Some(name)
}

fn parse_breg_contract(bytes: &[u8], pointer: &str) -> Result<Value> {
    registry_platform_canonical_json::parse_json_strict(bytes).map_err(|_| {
        refused(
            "The imported BReg contract must be strict JSON.",
            "Include the file written by bregctl generate as a verified member in pack.yaml.",
            pointer,
        )
    })
}

fn parse_breg_action_contract(bytes: &[u8], pointer: &str) -> Result<Value> {
    let value = parse_breg_contract(bytes, pointer)?;
    let valid = value.get("apiVersion").and_then(Value::as_str)
        == Some("id.registrystack.org/formats/breg/action-contracts/v1")
        && value.get("kind").and_then(Value::as_str) == Some("BRegActionContracts");
    if !valid {
        return Err(refused(
            "The imported contract must be a generated BRegActionContracts document or event schema.",
            "Pin action-contracts.json from bregctl generate actions (apiVersion id.registrystack.org/formats/breg/action-contracts/v1, kind BRegActionContracts) or an event schema from bregctl generate schemas.",
            pointer,
        ));
    }
    Ok(value)
}

impl CoordinatorService {
    /// Verify every contract import declared by this service against the
    /// digest-verified members loaded from pack.yaml. Returns the event contracts.
    pub(super) fn check_contracts(&self, alias: &str) -> Result<Vec<Value>> {
        if self.contracts.len() > 16 {
            return Err(refused(
                "Declare at most 16 BReg contracts per installed service.",
                "Keep only the reviewed generated contracts needed by this service.",
                "/contracts",
            )
            .at(format!("packs/{alias}/{}", self.entry_file), "/contracts"));
        }
        let mut events = Vec::new();
        for (id, import) in &self.contracts {
            let pointer = format!("/contracts/{id}/member");
            let member = import.member.as_str();
            if import.product != ContractKind::Breg
                || member.contains(['/', '\\', ':'])
                || member.eq_ignore_ascii_case("pack.yaml")
                || member == self.entry_file
            {
                return Err(refused(
                    "Select a single verified BReg contract file listed beside service.yaml in pack.yaml.",
                    "Name a non-entry pack.yaml member file with no directory separators.",
                    &pointer,
                )
                .at(format!("packs/{alias}/{}", self.entry_file), &pointer));
            }
            let bytes = self.members.get(member).ok_or_else(|| {
                refused(
                    "The named BReg contract is missing from this release's verified pack.yaml members.",
                    "Pin the generated contract file in pack.yaml members before referencing it in service.yaml.",
                    &pointer,
                )
                .at(format!("packs/{alias}/{}", self.entry_file), &pointer)
            })?;
            let document = parse_breg_contract(bytes, &pointer).and_then(|document| {
                if event::is_contract(&document) {
                    event::check_contract(self, &document, &pointer)?;
                    return Ok(Some(document));
                }
                parse_breg_action_contract(bytes, &pointer).map(|_| None)
            });
            events.extend(document.map_err(|error| {
                error.at(format!("packs/{alias}/{}", self.entry_file), &pointer)
            })?);
        }
        Ok(events)
    }

    /// Resolve one pinned immediate BReg Action from a verified contract member.
    pub(super) fn resolve_action(&self, selection: &ActionSelection) -> Result<ResolvedAction> {
        let import = self.contracts.get(&selection.contract).ok_or_else(|| {
            refused(
                "Select a BReg action contract declared under contracts in this service.",
                "Add the verified contract member under contracts in service.yaml.",
                "/disposition",
            )
        })?;
        let bytes = self.members.get(import.member.as_str()).ok_or_else(|| {
            refused(
                "The selected BReg action contract member is missing from pack.yaml.",
                "Pin the generated contract file in pack.yaml members.",
                "/disposition",
            )
        })?;
        let export = parse_breg_action_contract(bytes, "/disposition")?;
        let imported = BTreeMap::from([(selection.contract.to_string(), export)]);
        let action_ref = json!({
            "contract": selection.contract.as_str(),
            "id": selection.id.as_str(),
        });
        let contract = crate::contracts::resolve_operation(
            crate::protocol::Operation::InvokeBregAction,
            Some(&action_ref),
            None,
            None,
            &imported,
        )
        .map_err(|error| {
            CoordinatorError::new("pack.contract", error.message)
                .at("service.yaml", "/disposition")
                .suggest("Select one immediate BReg Action from the pinned generated contract.")
        })?;
        let pinned = contract.action.ok_or_else(|| {
            refused(
                "A disposition requires a pinned immediate BReg Action contract.",
                "Select one immediate Action ID from the imported BRegActionContracts file.",
                "/disposition",
            )
        })?;
        let target = sole_required_property(&contract.input["properties"]["preconditions"])
            .ok_or_else(|| {
                refused(
                    "The selected BReg Action must require exactly one conditional target under preconditions.",
                    "Select an immediate BReg Action that guards one target record with ifUnchanged.",
                    "/disposition",
                )
            })?
            .to_owned();
        let action_input = &contract.input["properties"]["input"];
        let valid_target = action_input["type"] == "object"
            && action_input["additionalProperties"] == false
            && action_input["required"]
                .as_array()
                .is_some_and(|keys| keys.iter().any(|k| k == &target))
            && action_input["properties"][&target]["type"] == "string"
            && action_input["properties"][&target]["format"] == "uuid";
        if !valid_target {
            return Err(refused(
                "The selected BReg Action input must be a closed object requiring a UUID target matching its precondition.",
                "Use a generated immediate BReg Action whose input is closed and requires the UUID record identifier.",
                "/disposition",
            ));
        }
        let has_results = contract.output["required"]
            .as_array()
            .is_some_and(|keys| keys.iter().any(|k| k == "results"));
        let result_key = has_results
            .then(|| sole_required_property(&contract.output["properties"]["results"]))
            .flatten()
            .ok_or_else(|| {
                refused(
                    "The selected BReg Action output must require exactly one record receipt under results.",
                    "Select an immediate BReg Action whose output confirms one updated record receipt.",
                    "/disposition",
                )
            })?
            .to_owned();
        let receipt = &contract.output["properties"]["results"]["properties"][&result_key];
        let record_type = receipt["properties"]["recordType"]["const"]
            .as_str()
            .and_then(|value| LocalId::new(value).ok())
            .map(LocalId::into_string)
            .ok_or_else(|| {
                refused(
                    "The selected BReg Action receipt must declare a fixed recordType.",
                    "Use a generated BReg Action contract whose result pins recordType as a const local identifier.",
                    "/disposition",
                )
            })?;
        let valid_receipt = receipt["required"].as_array().is_some_and(|keys| {
            ["recordType", "recordId", "revision"]
                .iter()
                .all(|field| keys.iter().any(|k| k == field))
        });
        if !valid_receipt {
            return Err(refused(
                "The selected BReg Action receipt must require recordType, recordId and revision.",
                "Use a generated BReg Action contract returning a complete record receipt.",
                "/disposition",
            ));
        }
        Ok(ResolvedAction {
            contract: selection.contract.clone(),
            action_id: pinned.action_id,
            action_revision: pinned.action_revision,
            target,
            result_key,
            record_type,
            input_schema: contract.input,
            output_schema: contract.output,
        })
    }

    /// A reviewed BReg disposition always has one successor (`next`) and
    /// produces no role. Its receipt proves the disposition only.
    pub(super) fn disposition_exits(&self, offer: &Offer) -> Result<Vec<String>> {
        let Some((disp, op)) = offer
            .disposition
            .as_ref()
            .zip(self.operations.get(&offer.operation))
            .filter(|(_, op)| {
                op.uses == Uses::InvokeAction
                    && op.action.is_some()
                    && op.path.is_none()
                    && op.response_schema.is_none()
                    && op.completions.is_empty()
                    && offer.kind == Work::Action
                    && offer.query.is_empty()
                    && offer.decision.is_none()
                    && offer.ask().is_none()
                    && offer.classification.is_none()
                    && offer.expose.is_none()
                    && offer.record.is_none()
                    && offer.function.is_none()
            })
        else {
            return Err(refused(
                "A disposition needs kind action, a disposition block and an operation using breg.invoke-action/v1 with a pinned action.",
                "Declare uses: breg.invoke-action/v1, connection and action on the operation. Remove query, decision, question, review, classification, expose and record.",
                "/disposition",
            ));
        };
        let action = op.action.as_ref().expect("checked action selection");
        let resolved = self.resolve_action(action)?;
        if offer.inputs.len() != 1 {
            return Err(refused(
                "A disposition takes only the single reviewed record role.",
                "Declare exactly one input slot holding the record role reviewed by the decision.",
                "/inputs",
            ));
        }
        let record_role = offer.inputs.get(&disp.record).ok_or_else(|| {
            refused(
                "The disposition record slot must name this activity's input slot.",
                "Set disposition.record to the input slot name.",
                "/disposition/record",
            )
        })?;
        // A disposition must rely only on BReg record reads, never a start event
        // or an exposed GET/answer output.
        if self
            .starts
            .values()
            .any(|start| &start.produces == record_role)
        {
            return Err(refused(
                "A disposition cannot use a role produced by a start event.",
                "Read the versioned record with breg.read-record/v1 and review that read before recording a disposition.",
                "/disposition/record",
            ));
        }
        if self.offers.values().any(|candidate| {
            candidate
                .expose
                .as_ref()
                .is_some_and(|expose| &expose.produces == record_role)
        }) {
            return Err(refused(
                "A disposition's record role can be produced only by breg.read-record/v1 activities, never by an exposed GET or answer.",
                "Use a separate role for exposed GET or answer outputs so every producer of the reviewed record role is a verified breg.read-record/v1 read.",
                "/disposition/record",
            ));
        }
        let record_readers: Vec<_> = self
            .offers
            .values()
            .filter_map(|candidate| {
                let read = candidate.record.as_ref()?;
                (&read.produces == record_role).then_some((candidate, read))
            })
            .collect();
        if record_readers.is_empty() {
            return Err(refused(
                "A disposition requires a breg.read-record/v1 activity in this service producing its record role.",
                "Add a record read producing the reviewed record role on the same BReg connection.",
                "/disposition/record",
            ));
        }
        for (reader_offer, read) in &record_readers {
            let reader_op = self.operations.get(&reader_offer.operation);
            if reader_op.is_none_or(|reader_op| reader_op.connection != op.connection) {
                return Err(refused(
                    "The disposition and its record read must use the same BReg connection.",
                    "Use the same logical connection on both the breg.read-record/v1 read and the breg.invoke-action/v1 disposition.",
                    "/disposition/record",
                ));
            }
            if read.field(RECORD_ID) != Some(disp.id_field.0.as_str()) {
                return Err(refused(
                    "disposition.idField must name the /data/recordId fact of the record read.",
                    "Set disposition.idField to the field mapped to /data/recordId on the record read.",
                    "/disposition/idField",
                ));
            }
            if read.record_type.as_deref() != Some(resolved.record_type.as_str()) {
                return Err(refused(
                    "The record read's recordType must match the BReg Action receipt's fixed recordType.",
                    "Set record.recordType on the record read to the exact recordType declared by the Action contract.",
                    "/disposition/record",
                ));
            }
        }
        let review_offer = self.offers.get(&disp.decision).ok_or_else(|| {
            refused(
                "The disposition names an unknown decision activity in this service.",
                "Set disposition.decision to an ask-for-decision activity declared in this service.",
                "/disposition/decision",
            )
        })?;
        let Some(ask) = review_offer
            .ask()
            .filter(|ask| ask.purpose == Purpose::Approval)
        else {
            return Err(refused(
                "A disposition requires an ask-for-decision approval review, never an information question.",
                "Set disposition.decision to an ask-for-decision activity.",
                "/disposition/decision",
            ));
        };
        if !ask
            .results()
            .any(|status| status == disp.on_decision.as_str())
        {
            return Err(refused(
                "disposition.onDecision must name one of the review's declared decision statuses.",
                "Use a status declared in the review's decisions (such as approved).",
                "/disposition/onDecision",
            ));
        }
        if ask.subject_role(review_offer) != Some(record_role) {
            return Err(refused(
                "The named decision must review the exact same record role as the disposition.",
                "Bind the review's subject id, version and digest to the same record role.",
                "/disposition/decision",
            ));
        }
        let visible = ask.visible_facts(review_offer, record_role);
        let action_input = &resolved.input_schema["properties"]["input"];
        let properties = action_input["properties"].as_object().ok_or_else(|| {
            refused(
                "The selected BReg Action input must declare object properties.",
                "Use a generated BReg Action contract with closed object properties.",
                "/disposition/fields",
            )
        })?;
        if disp.fields.keys().any(|key| key.0 == resolved.target) {
            return Err(refused(
                "The conditional target field is bound automatically to the reviewed record's /data/recordId and cannot be rebound.",
                "Remove the target record identifier from disposition.fields.",
                "/disposition/fields",
            ));
        }
        if disp.fields.len() + 1 > 16 {
            return Err(refused(
                "A disposition can supply at most 16 Action input fields including the target.",
                "Select a smaller BReg Action input contract.",
                "/disposition/fields",
            ));
        }
        for (param, value) in &disp.fields {
            let Some(prop_schema) = properties.get(&param.0) else {
                return Err(refused(
                    "disposition.fields names a property not declared in the selected BReg Action input.",
                    "Keep only input properties declared by the pinned BReg Action contract.",
                    "/disposition/fields",
                ));
            };
            match value {
                DispositionValue::Fact(fact) => {
                    let field_schema = self.check_field(
                        offer,
                        &Source {
                            slot: disp.record.clone(),
                            field: fact.clone(),
                        },
                    )?;
                    if !visible.contains(fact.0.as_str()) {
                        return Err(refused(
                            "A disposition can send only facts visible in the approving decision.",
                            "Reference only fields shown in review.show or bound in review.subject, never hidden record facts.",
                            "/disposition/fields",
                        ));
                    }
                    if prop_schema["type"] != "string"
                        || prop_schema
                            .get("const")
                            .is_some_and(|expected| field_schema.get("const") != Some(expected))
                        || prop_schema
                            .get("format")
                            .is_some_and(|expected| field_schema.get("format") != Some(expected))
                    {
                        return Err(refused(
                            "The referenced record fact does not match the selected BReg Action input property.",
                            "Match the Action input property's string type, format and const constraints.",
                            "/disposition/fields",
                        ));
                    }
                }
                DispositionValue::Literal(text) => {
                    if text.trim().is_empty()
                        || text.len() > 256
                        || text.chars().any(crate::scenarios::unsafe_in_line)
                        || !compile_schema(prop_schema)?.is_valid(&json!(text))
                    {
                        return Err(refused(
                            "A disposition literal must be a single line that satisfies the selected BReg Action input property.",
                            "Provide a valid literal accepted by the pinned BReg Action contract.",
                            "/disposition/fields",
                        ));
                    }
                }
            }
        }
        if let Some(required) = action_input["required"].as_array() {
            for key in required {
                let Some(name) = key.as_str() else {
                    return Err(invalid(
                        "The BReg Action input has an invalid required list.",
                    ));
                };
                if name != resolved.target && !disp.fields.keys().any(|k| k.0 == name) {
                    return Err(refused(
                        "disposition.fields must supply every required property of the selected BReg Action input.",
                        "Provide each required Action input field from a visible fact or fixed literal.",
                        "/disposition/fields",
                    ));
                }
            }
        }
        Ok(vec![NEXT_EXIT.to_owned()])
    }
}

impl InstalledOffer<'_> {
    pub(super) fn disposition(&self) -> Option<&Disposition> {
        self.work.disposition.as_ref()
    }

    pub(super) fn resolved_action(&self) -> Result<ResolvedAction> {
        let selection = self
            .read()
            .action
            .as_ref()
            .ok_or_else(|| invalid("The disposition operation needs a pinned BReg Action."))?;
        self.service.resolve_action(selection)
    }

    /// Deterministic, collision-safe contract ID and generated/ path for a
    /// pinned BReg Action contract in this installed service.
    pub(super) fn contract_asset(&self) -> Result<(String, String)> {
        let selection = self
            .read()
            .action
            .as_ref()
            .ok_or_else(|| invalid("The disposition operation needs a pinned BReg Action."))?;
        let tag = hex::encode(Sha256::digest(
            format!("{}\0{}", self.alias, selection.contract).as_bytes(),
        ));
        let key = format!("breg-{}", &tag[..16]);
        let path = format!("generated/{key}.contract.json");
        Ok((key, path))
    }

    /// Verified bytes of the pinned BReg Action contract member from pack.yaml.
    pub(super) fn contract_bytes(&self) -> Result<&[u8]> {
        let selection = self
            .read()
            .action
            .as_ref()
            .ok_or_else(|| invalid("The disposition operation needs a pinned BReg Action."))?;
        let import = self
            .service
            .contracts
            .get(&selection.contract)
            .ok_or_else(|| invalid("The selected BReg Action contract is missing."))?;
        self.service
            .members
            .get(import.member.as_str())
            .map(Vec::as_slice)
            .ok_or_else(|| invalid("The selected BReg Action contract member is missing."))
    }

    pub(super) fn describe_disposition(&self, disp: &Disposition) -> Result<Value> {
        let resolved = self.resolved_action()?;
        let role = &self.work.inputs[&disp.record];
        let mut fields = Vec::new();
        for (param, value) in &disp.fields {
            match value {
                DispositionValue::Fact(fact) => fields.push(json!({
                    "parameter": param.0,
                    "role": role,
                    "field": fact.0,
                })),
                DispositionValue::Literal(text) => fields.push(json!({
                    "parameter": param.0,
                    "literal": text,
                })),
            }
        }
        Ok(json!({
            "contract": resolved.contract,
            "action": resolved.action_id,
            "actionRevision": resolved.action_revision,
            "recordType": resolved.record_type,
            "decision": format!("{}.{}", self.alias, disp.decision),
            "onDecision": disp.on_decision,
            "target": {
                "parameter": resolved.target,
                "role": role,
                "field": disp.id_field.0,
            },
            "fields": fields,
            "receiptProves": "disposition-only",
        }))
    }

    /// Build the native `breg.invoke-action/v1` `input` mapping (`type: fields`)
    /// so `ifUnchanged` sees the direct `/data/recordId` step reference.
    pub(super) fn disposition_mapping(
        &self,
        disp: &Disposition,
        inputs: &BTreeMap<&str, &str>,
        outputs: &Outputs<'_>,
    ) -> Result<Fields> {
        let resolved = self.resolved_action()?;
        let target_ref = self.reference(
            &Source {
                slot: disp.record.clone(),
                field: disp.id_field.clone(),
            },
            inputs,
            outputs,
        )?;
        let mut action_fields = BTreeMap::from([(resolved.target, Member::Reference(target_ref))]);
        for (param, value) in &disp.fields {
            let member = match value {
                DispositionValue::Fact(fact) => Member::Reference(self.reference(
                    &Source {
                        slot: disp.record.clone(),
                        field: fact.clone(),
                    },
                    inputs,
                    outputs,
                )?),
                DispositionValue::Literal(text) => {
                    Member::Reference(Reference::Literal { value: json!(text) })
                }
            };
            action_fields.insert(param.0.clone(), member);
        }
        Ok(Fields {
            kind: Default::default(),
            fields: BTreeMap::from([(
                "input".to_owned(),
                Member::Fields(Fields {
                    kind: Default::default(),
                    fields: action_fields,
                }),
            )]),
        })
    }
}
