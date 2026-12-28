// SPDX-License-Identifier: Apache-2.0
//! Protected context of a group review under the existing work contract.
//! The pinned policy selects this document. Shape checks here do not attest
//! membership, answer eligibility, or permission to create a successor.
use super::*;
use std::collections::{BTreeMap, BTreeSet};

pub const REVIEW_GROUP_HEADER: &str = "registry-review-group";
pub const REVIEW_GROUP_CONTRACT: &str = "registry.review.group.v1";

/// Only the display belongs in ordinary task views. Commit the entire
/// snapshot through work_submission_digest, including the filing binding
/// on the enclosing request.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReviewGroupSnapshot {
    pub display: Value,
    pub decision_policy: PolicyBinding,
    pub work: ReviewGroupWork,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(
    tag = "type",
    rename_all = "camelCase",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum ReviewGroupWork {
    Answer {
        role: String,
        #[serde(
            default,
            deserialize_with = "deserialize_present_pin",
            skip_serializing_if = "Option::is_none"
        )]
        item: Option<ReviewMember>,
        #[serde(
            default,
            deserialize_with = "deserialize_present_pin",
            skip_serializing_if = "Option::is_none"
        )]
        previous: Option<ReviewAnswerProof>,
    },
    Decision {
        answers: BTreeMap<String, ReviewRoleAnswers>,
    },
}

/// A single finding has no relationship. For an each role, entries in
/// canonical member order carry the independently checked membership
/// snapshot and the exact final answer for each item together.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReviewRoleAnswers {
    #[serde(
        default,
        deserialize_with = "deserialize_present_pin",
        skip_serializing_if = "Option::is_none"
    )]
    pub relationship: Option<String>,
    pub entries: Vec<ReviewBoundAnswer>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReviewBoundAnswer {
    #[serde(
        default,
        deserialize_with = "deserialize_present_pin",
        skip_serializing_if = "Option::is_none"
    )]
    pub item: Option<ReviewMember>,
    pub proof: ReviewAnswerProof,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReviewMember {
    pub key: Uuid,
    #[cfg_attr(feature="schema",schemars(range(min=1,max=MAXIMUM_PORTABLE_JSON_INTEGER)))]
    pub version: u64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReviewAnswerProof {
    pub work_id: Uuid,
    #[cfg_attr(feature = "schema", schemars(range(min = 1, max = 1)))]
    pub round: u32,
    pub request_id: Uuid,
    pub result_id: Uuid,
    pub submission_digest: SubmissionDigest,
}

impl ReviewMember {
    fn check(&self) -> Result<(), ProtocolError> {
        if self.key.is_nil() || !(1..=MAXIMUM_PORTABLE_JSON_INTEGER).contains(&self.version) {
            return Err(ProtocolError::Identifier);
        }
        Ok(())
    }
}

impl ReviewAnswerProof {
    fn check(&self) -> Result<(), ProtocolError> {
        if self.work_id.is_nil()
            || self.request_id.is_nil()
            || self.result_id.is_nil()
            || self.round != 1
        {
            return Err(ProtocolError::Work);
        }
        Ok(())
    }
}

impl ReviewGroupSnapshot {
    /// Require named objects and canonical identifiers, never positional
    /// aliases for structures inside the protected context.
    pub fn read(snapshot: &Value) -> Result<Self, ProtocolError> {
        let invalid = ProtocolError::ContextShape;
        if canonical_bytes(snapshot)?.len() > MAXIMUM_CONTEXT_BYTES {
            return Err(ProtocolError::ContextTooLarge);
        }
        let group: Self = serde_json::from_value(snapshot.clone())
            .map_err(|_may_quote_protected_snapshot| invalid)?;
        if serde_json::to_value(&group).map_err(|_unserializable_group_snapshot| invalid)?
            != *snapshot
            || !group.display.is_object()
        {
            return Err(invalid);
        }
        group.decision_policy.check()?;
        let local = |name: &str| {
            ReviewProgressCode::parse(name).map_err(|_invalid_role_or_relationship| invalid)
        };
        match &group.work {
            ReviewGroupWork::Answer {
                role,
                item,
                previous,
            } => {
                local(role)?;
                if let Some(item) = item {
                    item.check()?;
                }
                if let Some(prior) = previous {
                    prior.check()?;
                }
            }
            ReviewGroupWork::Decision { answers } => {
                if answers.is_empty() {
                    return Err(invalid);
                }
                let mut works = BTreeSet::new();
                let mut requests = BTreeSet::new();
                let mut results = BTreeSet::new();
                let mut digests = BTreeSet::new();
                for (role, set) in answers {
                    local(role)?;
                    if let Some(relationship) = &set.relationship {
                        local(relationship)?;
                    }
                    if set.entries.is_empty()
                        || (set.relationship.is_none() && set.entries.len() != 1)
                    {
                        return Err(invalid);
                    }
                    let mut previous = None;
                    for entry in &set.entries {
                        if entry.item.is_some() != set.relationship.is_some() {
                            return Err(invalid);
                        }
                        if let Some(item) = &entry.item {
                            item.check()?;
                            if previous.is_some_and(|key| key >= item.key) {
                                return Err(invalid);
                            }
                            previous = Some(item.key);
                        }
                        let proof = &entry.proof;
                        proof.check()?;
                        if !works.insert(proof.work_id)
                            || !requests.insert(proof.request_id)
                            || !results.insert(proof.result_id)
                            || !digests.insert(proof.submission_digest.as_str())
                        {
                            return Err(invalid);
                        }
                    }
                }
            }
        }
        Ok(group)
    }
}
