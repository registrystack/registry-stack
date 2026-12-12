// SPDX-License-Identifier: Apache-2.0

//! Tools derive their shape from the caller-filtered Action contract.

use registry_breg_client::{BRegActionMode, BRegMetadata, BRegOperationKind};
use serde_json::Value;
use std::collections::BTreeSet;

use crate::tools::START_ATTEMPT_ID;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ContractSpec {
    pub(crate) access_profile: String,
    pub(crate) details_record_type: String,
    pub(crate) action: String,
    pub(crate) target_input: String,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct LabelledField {
    pub(crate) api_name: String,
    pub(crate) label: String,
}
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct EditableField {
    pub(crate) api_name: String,
    pub(crate) label: String,
    pub(crate) schema: Value,
    pub(crate) required: bool,
}
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Contract {
    pub(crate) action_revision: String,
    pub(crate) details_route: String,
    pub(crate) details_fields: Vec<LabelledField>,
    pub(crate) target_api_name: String,
    pub(crate) editable: Vec<EditableField>,
    pub(crate) patch_editable: BTreeSet<String>,
}
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub(crate) enum ContractError {
    #[error("the registry publishes no list of the citizen's own record")]
    DetailsListMissing,
    #[error("the registry publishes no proposal-mode Action for the configured profile")]
    ActionMissing,
    #[error("the target input does not reference the citizen's own record type")]
    TargetInputInvalid,
    #[error("profile `{profile}` cannot read target input `{input}` for Record type `{record_type}` on Proposal Get. Add `{input}` to readableInputs in the profile's permissions.proposals entry for Action `{action}`")]
    TargetInputUnreadable {
        profile: String,
        action: String,
        record_type: String,
        input: String,
    },
    #[error("the Action offers no editable input")]
    NothingEditable,
    #[error("rename the Action input with API name startAttemptId; it is reserved for the MCP start attempt")]
    ReservedStartAttemptInput,
    #[error("the Action `{action}` declares the record-reference input `{input}` besides the target input; the gateway fills only the target, from the citizen's own record, so remove `{input}` from the Action or offer it through another channel")]
    ExtraReferenceInput { action: String, input: String },
}
impl Contract {
    pub(crate) fn derive(
        metadata: &BRegMetadata,
        spec: &ContractSpec,
    ) -> Result<Self, ContractError> {
        let details = metadata
            .operations()
            .iter()
            .find(|operation| {
                matches!(operation.kind(), BRegOperationKind::List)
                    && operation.source_record_type() == spec.details_record_type
                    && operation.access_profile() == spec.access_profile
            })
            .ok_or(ContractError::DetailsListMissing)?;
        let details_route = details
            .path()
            .strip_prefix("/v1/records/")
            .filter(|route| !route.is_empty() && !route.contains('/'))
            .ok_or(ContractError::DetailsListMissing)?
            .to_owned();
        let details_fields = details
            .fields()
            .iter()
            .filter(|field| {
                details
                    .readable_fields()
                    .iter()
                    .any(|id| id == field.identifier())
            })
            .map(|field| LabelledField {
                api_name: field.api_name().to_owned(),
                label: field.label().to_owned(),
            })
            .collect();
        let action = metadata
            .actions()
            .iter()
            .find(|action| {
                action.identifier() == spec.action
                    && action.access_profile() == spec.access_profile
                    && action.mode() == BRegActionMode::Proposal
            })
            .ok_or(ContractError::ActionMissing)?;
        if action
            .inputs()
            .iter()
            .any(|input| input.api_name() == START_ATTEMPT_ID)
        {
            return Err(ContractError::ReservedStartAttemptInput);
        }
        let target = action
            .inputs()
            .iter()
            .find(|input| input.identifier() == spec.target_input)
            .filter(|input| {
                input.required()
                    && action.reference_inputs().iter().any(|reference| {
                        reference.input_identifier() == input.identifier()
                            && reference.target_record_type() == spec.details_record_type
                    })
            })
            .ok_or(ContractError::TargetInputInvalid)?;
        // A Start-only task grant has no Proposal Get yet. When Get is
        // advertised, ownership depends on the target in its input projection.
        if metadata.proposal_actions().iter().any(|grant| {
            grant.action_identifier() == spec.action
                && grant.access_profile() == spec.access_profile
                && grant
                    .operations()
                    .iter()
                    .any(|operation| operation == "get")
                && !grant.readable_inputs().contains(&spec.target_input)
        }) {
            return Err(ContractError::TargetInputUnreadable {
                profile: spec.access_profile.clone(),
                action: spec.action.clone(),
                record_type: spec.details_record_type.clone(),
                input: spec.target_input.clone(),
            });
        }
        // The target is the only record the gateway lets the Action reference,
        // and it fills that one itself; any other reference input would be a
        // record the model chooses.
        let extra_reference = action
            .reference_inputs()
            .iter()
            .map(|reference| reference.input_identifier())
            .chain(
                action
                    .inputs()
                    .iter()
                    .filter(|input| {
                        input.field_type().get("type").and_then(Value::as_str) == Some("reference")
                    })
                    .map(|input| input.identifier()),
            )
            .find(|identifier| *identifier != target.identifier());
        if let Some(input) = extra_reference {
            return Err(ContractError::ExtraReferenceInput {
                action: action.identifier().to_owned(),
                input: input.to_owned(),
            });
        }
        let editable: Vec<_> = action
            .inputs()
            .iter()
            .filter(|input| input.identifier() != target.identifier())
            .map(|input| EditableField {
                api_name: input.api_name().to_owned(),
                label: input.label().to_owned(),
                schema: input.schema().clone(),
                required: input.required(),
            })
            .collect();
        if editable.is_empty() {
            return Err(ContractError::NothingEditable);
        }
        let patch_editable = editable
            .iter()
            .map(|input| input.api_name.clone())
            .collect();
        Ok(Self {
            action_revision: action.definition_revision().to_owned(),
            details_route,
            details_fields,
            target_api_name: target.api_name().to_owned(),
            editable,
            patch_editable,
        })
    }
}
#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use serde_json::json;
    pub(crate) const FIXTURE: &[u8] =
        include_bytes!("../tests/fixtures/citizen-agent-metadata.json");
    pub(crate) fn spec() -> ContractSpec {
        ContractSpec {
            access_profile: "citizen-agent".into(),
            details_record_type: "person-address".into(),
            action: "correct-address".into(),
            target_input: "address".into(),
        }
    }
    pub(crate) fn fixture_contract() -> Contract {
        Contract::derive(&BRegMetadata::from_slice(FIXTURE).unwrap(), &spec()).unwrap()
    }
    pub(crate) fn divergent_fixture() -> Vec<u8> {
        let mut value: Value = serde_json::from_slice(FIXTURE).unwrap();
        value["actions"][0]["inputs"][0]["id"] = json!("target-ref");
        value["actions"][0]["referenceInputs"][0]["input"] = json!("target-ref");
        value["proposals"]["actions"][0]["readableInputs"][0] = json!("target-ref");
        serde_json::to_vec(&value).unwrap()
    }
    #[test]
    fn only_proposal_mode_for_the_selected_profile_is_offered() {
        let mut value: Value = serde_json::from_slice(FIXTURE).unwrap();
        value["actions"][0]["execution"]["mode"] = json!("immediate");
        let metadata = BRegMetadata::from_slice(&serde_json::to_vec(&value).unwrap());
        assert!(metadata.is_err() || Contract::derive(&metadata.unwrap(), &spec()).is_err());
        let mut other = spec();
        other.access_profile = "other".into();
        assert!(Contract::derive(&BRegMetadata::from_slice(FIXTURE).unwrap(), &other).is_err());
    }
    #[test]
    fn generated_schema_constraints_are_offered_without_reconstruction() {
        let mut value: Value = serde_json::from_slice(FIXTURE).unwrap();
        let schema = json!({"type":"object","required":["when"],
            "properties":{"when":{"type":"string","format":"date-time"}},
            "additionalProperties":false});
        value["actions"][0]["inputs"][1]["schema"] = schema.clone();
        let metadata = BRegMetadata::from_slice(&serde_json::to_vec(&value).unwrap()).unwrap();
        let contract = Contract::derive(&metadata, &spec()).unwrap();
        assert_eq!(contract.editable[0].schema, schema);
        value["actions"][0]["inputs"][1]
            .as_object_mut()
            .unwrap()
            .remove("schema");
        assert!(BRegMetadata::from_slice(&serde_json::to_vec(&value).unwrap()).is_err());
    }
    #[test]
    fn controlled_inputs_are_never_editable() {
        let contract = fixture_contract();
        assert!(!contract.patch_editable.contains("address"));
        assert!(!contract.patch_editable.contains("owner"));
        assert_eq!(contract.editable.len(), 3);
    }
    #[test]
    fn start_attempt_name_cannot_be_an_action_input() {
        let mut value: Value = serde_json::from_slice(FIXTURE).unwrap();
        value["actions"][0]["inputs"][1]["apiName"] = json!(START_ATTEMPT_ID);
        let metadata = BRegMetadata::from_slice(&serde_json::to_vec(&value).unwrap()).unwrap();
        assert_eq!(
            Contract::derive(&metadata, &spec()),
            Err(ContractError::ReservedStartAttemptInput)
        );
    }
    /// The gateway fills the target from the citizen's own linked record. A
    /// second record reference would be chosen by the model, so a contract
    /// that declares one is refused, whether the metadata lists it under
    /// `referenceInputs` or only types the input as a reference.
    #[test]
    fn a_second_record_reference_input_is_refused() {
        let second = json!({
            "id": "previous-address",
            "apiName": "previousAddress",
            "fieldType": {"type": "reference", "target": "person-address", "onDelete": "restrict"},
            "required": true,
            "nullable": false,
            "classification": "internal",
            "label": "Previous address",
            "schema": {"type": "string", "format": "uuid"}
        });
        let listed_reference = json!({
            "input": "previous-address",
            "apiName": "previousAddress",
            "targetRecordType": "person-address"
        });
        for listed in [true, false] {
            let mut value: Value = serde_json::from_slice(FIXTURE).unwrap();
            value["actions"][0]["inputs"]
                .as_array_mut()
                .unwrap()
                .push(second.clone());
            if listed {
                value["actions"][0]["referenceInputs"]
                    .as_array_mut()
                    .unwrap()
                    .push(listed_reference.clone());
            }
            let metadata = BRegMetadata::from_slice(&serde_json::to_vec(&value).unwrap()).unwrap();
            let refused = Contract::derive(&metadata, &spec());
            assert_eq!(
                refused,
                Err(ContractError::ExtraReferenceInput {
                    action: "correct-address".into(),
                    input: "previous-address".into(),
                }),
                "listed under referenceInputs: {listed}"
            );
            let message = refused.unwrap_err().to_string();
            for named in ["`correct-address`", "`previous-address`"] {
                assert!(message.contains(named), "{message}");
            }
        }
    }

    #[test]
    fn proposal_get_must_disclose_the_target_even_when_start_accepts_it() {
        let mut value: Value = serde_json::from_slice(FIXTURE).unwrap();
        let grant = &mut value["proposals"]["actions"][0];
        grant["operations"] = json!(["get", "list"]);
        grant["readableInputs"] = json!(["new-address-line"]);
        let metadata = BRegMetadata::from_slice(&serde_json::to_vec(&value).unwrap()).unwrap();
        let result = Contract::derive(&metadata, &spec());
        assert!(matches!(
            result,
            Err(ContractError::TargetInputUnreadable { .. })
        ));
        let message = result.unwrap_err().to_string();
        for name in [
            "citizen-agent",
            "correct-address",
            "person-address",
            "`address`",
            "readableInputs",
        ] {
            assert!(message.contains(name), "{message}");
        }
    }

    #[test]
    fn a_start_only_grant_needs_no_proposal_get_projection() {
        let mut value: Value = serde_json::from_slice(FIXTURE).unwrap();
        value.as_object_mut().unwrap().remove("proposals");
        let metadata = BRegMetadata::from_slice(&serde_json::to_vec(&value).unwrap()).unwrap();
        Contract::derive(&metadata, &spec()).expect("Start before any instance grant");
    }

    #[test]
    fn target_uses_identifier_and_exact_record_type() {
        let metadata = BRegMetadata::from_slice(&divergent_fixture()).unwrap();
        assert_eq!(
            Contract::derive(&metadata, &spec()),
            Err(ContractError::TargetInputInvalid)
        );
        let mut renamed = spec();
        renamed.target_input = "target-ref".into();
        assert_eq!(
            Contract::derive(&metadata, &renamed)
                .unwrap()
                .target_api_name,
            "address"
        );
    }
}
