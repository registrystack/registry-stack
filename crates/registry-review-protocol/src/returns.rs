// SPDX-License-Identifier: Apache-2.0
//! Formal returns use the original work envelope. The proof here identifies
//! what the owner must look up. It never authenticates the result by itself.
use super::*;

pub const REVIEW_RETURN_HEADER: &str = "registry-review-return";
pub const REVIEW_RETURN_CONTRACT: &str = "registry.review.return.v1";
pub const MAXIMUM_REVIEW_CORRECTIONS: usize = 16;
pub const MAXIMUM_CORRECTION_INSTRUCTION_BYTES: usize = 512;
pub const MAXIMUM_CORRECTION_EXAMPLE_BYTES: usize = 256;

/// Only display belongs in reviewer views. The submission digest binds the
/// original case, principal, work ID, procedure, step, round and entire proof.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReviewReturnSnapshot {
    pub display: Value,
    pub return_review: ReviewReturnBinding,
}

#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReviewReturnBinding {
    #[cfg_attr(feature = "schema", schemars(range(min = 1, max = 1)))]
    pub version: u8,
    #[serde(
        default,
        deserialize_with = "deserialize_present_pin",
        skip_serializing_if = "Option::is_none"
    )]
    pub previous: Option<ReviewReturnProof>,
}

#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReviewReturnProof {
    pub request_id: Uuid,
    pub result_id: Uuid,
    pub submission_digest: SubmissionDigest,
    pub subject: SubjectBinding,
}

fn revision(subject: &SubjectBinding) -> Result<u64, ProtocolError> {
    let n = subject
        .version
        .parse::<u64>()
        .map_err(|_invalid_subject_revision| ProtocolError::Work)?;
    if !(1..=MAXIMUM_PORTABLE_JSON_INTEGER).contains(&n) || n.to_string() != subject.version {
        return Err(ProtocolError::Work);
    }
    Ok(n)
}

impl ReviewReturnSnapshot {
    pub fn read(request: &ReviewCreateRequest) -> Result<Self, ProtocolError> {
        let ReviewContext::Submitted { snapshot } = &request.context else {
            return Err(ProtocolError::Work);
        };
        request.context.check()?;
        let work = request.work.as_ref().ok_or(ProtocolError::Work)?;
        let value: Self = serde_json::from_value(snapshot.clone())
            .map_err(|_may_quote_protected_snapshot| ProtocolError::Work)?;
        if serde_json::to_value(&value)
            .map_err(|_unserializable_return_snapshot| ProtocolError::Work)?
            != *snapshot
            || !value.display.is_object()
            || value.return_review.version != 1
            || request.first_submitted_at.is_none()
            || request.initiator.is_none()
            || request.changed_inputs.is_some()
            || request.compared_submission_digest.is_some()
            || request.result_constraints.is_some()
            || work.round == 0
            || (work.round == 1) != value.return_review.previous.is_none()
        {
            return Err(ProtocolError::Work);
        }
        let subject = &request.subject;
        let version = revision(subject)?;
        if let Some(previous) = &value.return_review.previous {
            let prior = &previous.subject;
            prior.check()?;
            if previous.request_id.is_nil()
                || previous.result_id.is_nil()
                || prior.source != subject.source
                || prior.subject_type != subject.subject_type
                || prior.id != subject.id
                || prior.digest == subject.digest
                || revision(prior)? >= version
            {
                return Err(ProtocolError::Work);
            }
        }
        Ok(value)
    }
}

/// A minimized public result. Its codes, text and optional examples must
/// also agree with the independently installed policy and submitted inputs.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReviewCorrections {
    #[cfg_attr(feature = "schema", schemars(range(min = 1, max = 1)))]
    pub version: u8,
    #[cfg_attr(feature="schema", schemars(length(min=1,max=MAXIMUM_REVIEW_CORRECTIONS)))]
    pub corrections: Vec<ReviewCorrectionItem>,
}

#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReviewCorrectionItem {
    pub code: String,
    pub instruction: String,
    #[serde(
        default,
        deserialize_with = "deserialize_present_pin",
        skip_serializing_if = "Option::is_none"
    )]
    pub example: Option<String>,
}

impl ReviewCorrections {
    pub fn read(result: &Value) -> Result<Self, ProtocolError> {
        if canonical_bytes(result)?.len() > MAXIMUM_RESULT_BYTES {
            return Err(ProtocolError::ResultTooLarge);
        }
        let invalid = ProtocolError::ResultShape;
        let value: Self =
            serde_json::from_value(result.clone()).map_err(|_may_quote_correction_text| invalid)?;
        if value.version != 1
            || !(1..=MAXIMUM_REVIEW_CORRECTIONS).contains(&value.corrections.len())
            || serde_json::to_value(&value).map_err(|_unserializable_corrections| invalid)?
                != *result
        {
            return Err(invalid);
        }
        let mut codes = std::collections::BTreeSet::new();
        for entry in &value.corrections {
            ReviewProgressCode::parse(&entry.code).map_err(|_invalid_correction_code| invalid)?;
            if !codes.insert(&entry.code) {
                return Err(invalid);
            }
            check_bounded_text(&entry.instruction, MAXIMUM_CORRECTION_INSTRUCTION_BYTES)?;
            if let Some(example) = &entry.example {
                check_bounded_text(example, MAXIMUM_CORRECTION_EXAMPLE_BYTES)?;
            }
        }
        Ok(value)
    }
}
