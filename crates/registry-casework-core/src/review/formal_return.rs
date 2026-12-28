// SPDX-License-Identifier: Apache-2.0
//! A formal return settles this review. A follow-up never does. Its public
//! corrections can select only signed instructions for submitted inputs.
use super::*;
use registry_platform_yaml::{BoundedU32, DisplayText, ExternalId, LocalId};
use registry_review_protocol::{
    ReviewCorrections, MAXIMUM_CORRECTION_EXAMPLE_BYTES, MAXIMUM_CORRECTION_INSTRUCTION_BYTES,
    MAXIMUM_REVIEW_CORRECTIONS,
};

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum CorrectionRecipient {
    Initiator,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum CorrectionInput {
    Field,
    File,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CorrectionRule {
    pub input: ExternalId,
    pub kind: CorrectionInput,
    pub instruction: DisplayText,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub example: Option<DisplayText>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReturnLimit {
    pub maximum_returns: BoundedU32<1, 64>,
    pub escalation_queue: LocalId,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FormalReturnPolicy {
    pub recipient: CorrectionRecipient,
    /// Record-owned previous revision, null on the initial filing.
    pub replacement_field: ExternalId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<ReturnLimit>,
    #[cfg_attr(feature = "schema", schemars(schema_with = "codes_schema"))]
    pub codes: BTreeMap<LocalId, CorrectionRule>,
}

#[cfg(feature = "schema")]
fn codes_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
    let mut schema =
        <BTreeMap<String, CorrectionRule> as schemars::JsonSchema>::json_schema(generator);
    schema.insert(
        "propertyNames".into(),
        generator.subschema_for::<LocalId>().to_value(),
    );
    schema.insert("minProperties".into(), 1.into());
    schema.insert("maxProperties".into(), MAXIMUM_REVIEW_CORRECTIONS.into());
    schema
}

impl FormalReturnPolicy {
    pub(super) fn valid(&self, policy: &ReviewPolicy) -> bool {
        let changes =
            |o: &&ReviewOutcomePolicy| o.settlement == ReviewOutcomeSettlement::ChangesRequested;
        let has_return = policy
            .outcomes
            .iter()
            .filter(changes)
            .any(|o| policy.stages.iter().any(|s| s.offers_outcome(&o.id)));
        if !has_return
            || policy.purpose != ReviewPurpose::Approval
            || !policy.required_answers.is_empty()
            || !policy.answer_roles.is_empty()
            || policy.result_schema.is_some()
            || policy
                .stages
                .iter()
                .any(|s| !s.negative_decisions.is_settle())
            || !(1..=MAXIMUM_REVIEW_CORRECTIONS).contains(&self.codes.len())
        {
            return false;
        }
        let properties = &policy.display_schema["properties"];
        let field = self.replacement_field.as_str();
        if properties.get(field).is_some() || matches!(field, "recordId" | "revision") {
            return false;
        }
        let files = policy.shown_files();
        let text = |value: &DisplayText, maximum| {
            value.as_str().len() <= maximum && check_public_reason(value.as_str()).is_ok()
        };
        let mut inputs = std::collections::BTreeSet::new();
        let mut names = std::collections::BTreeSet::new();
        self.codes.iter().all(|(code, rule)| {
            let input = rule.input.as_str();
            !matches!(input, "recordId" | "revision")
                && names.insert(code.as_str().replace('-', "_"))
                && inputs.insert(input)
                && properties.get(input).is_some_and(Value::is_object)
                && files.iter().any(|file| file.field == input)
                    == (rule.kind == CorrectionInput::File)
                && text(&rule.instruction, MAXIMUM_CORRECTION_INSTRUCTION_BYTES)
                && rule
                    .example
                    .as_ref()
                    .is_none_or(|value| text(value, MAXIMUM_CORRECTION_EXAMPLE_BYTES))
        }) && policy
            .correctable
            .iter()
            .all(|input| inputs.contains(input.as_str()))
    }

    /// Check the entire list before releasing any item. A decision cannot
    /// replace approved wording or select another office's private fields.
    pub fn read_corrections(
        &self,
        result: &Value,
    ) -> Result<ReviewCorrections, ReviewValidationError> {
        let invalid =
            || ReviewValidationError::new(RESULT_PATH, ReviewValidationReason::SchemaMismatch);
        let list =
            ReviewCorrections::read(result).map_err(|_malformed_correction_list| invalid())?;
        for entry in &list.corrections {
            let name = LocalId::new(&entry.code).map_err(|_invalid_correction_code| invalid())?;
            let rule = self.codes.get(&name).ok_or_else(invalid)?;
            if rule.instruction.as_str() != entry.instruction
                || entry.example.as_deref().is_some_and(|value| {
                    Some(value) != rule.example.as_ref().map(DisplayText::as_str)
                })
            {
                return Err(invalid());
            }
        }
        Ok(list)
    }

    pub fn escalation_queue(&self, round: u32) -> Option<&str> {
        self.limit
            .as_ref()
            .filter(|l| round > l.maximum_returns.get())
            .map(|l| l.escalation_queue.as_str())
    }
}

impl ReviewPolicyClosure {
    /// Check a retained public return independently of the private decision.
    pub fn validate_return(
        &self,
        outcome: Option<&str>,
        public_reason: Option<&str>,
        result: Option<&Value>,
    ) -> Result<ReviewCorrections, ReviewDecisionValidationError> {
        let invalid =
            || ReviewValidationError::new(RESULT_PATH, ReviewValidationReason::SchemaMismatch);
        let selected = self
            .outcomes
            .iter()
            .find(|o| {
                o.settlement == ReviewOutcomeSettlement::ChangesRequested
                    && Some(o.id.as_str()) == outcome
            })
            .ok_or_else(invalid)?;
        Self::validate_public_reason(selected, public_reason)?;
        Ok(self
            .formal_return()
            .ok_or_else(invalid)?
            .read_corrections(result.ok_or_else(invalid)?)?)
    }

    /// This capability is committed by the closed office policy. Clients
    /// additionally check the service capability header and exact policy pin.
    pub fn formal_return(&self) -> Option<FormalReturnPolicy> {
        self.office_controls()?.formal_return
    }
}
