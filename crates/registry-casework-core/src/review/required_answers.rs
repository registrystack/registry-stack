// SPDX-License-Identifier: Apache-2.0
//! An approval can require exact, separately settled answers from the same
//! producer. Only declared business fields become part of the reviewer view.
use super::*;
use std::collections::BTreeSet;

const MAXIMUM_REQUIRED_ANSWERS: usize = 16;
const MAXIMUM_INTERVALS: usize = 16;

/// The map key is the answer policy ID. The version and digest pin its
/// complete closure, including the trusted producer and deciding team.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RequiredReviewAnswer {
    pub version: String,
    #[cfg_attr(feature = "schema", schemars(with = "registry_platform_yaml::Digest"))]
    pub digest: ContentDigest,
    #[serde(deserialize_with = "crate::typed::local_id")]
    #[cfg_attr(feature = "schema", schemars(with = "registry_platform_yaml::LocalId"))]
    pub outcome: String,
    /// Accepted elapsed intervals, measured by the answer owner.
    #[serde(deserialize_with = "crate::typed::unique_list")]
    #[cfg_attr(feature = "schema", schemars(
        with = "Vec<registry_platform_yaml::BoundedU32<1, { u32::MAX }>>",
        length(min = 1, max = MAXIMUM_INTERVALS), extend("uniqueItems" = true)
    ))]
    pub expires_after_seconds: Vec<u32>,
}

/// Protected correlation of one actual answer, never a display field.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReviewAnswerReference {
    pub request_id: Uuid,
    pub result_id: Uuid,
    pub submission_digest: registry_review_protocol::SubmissionDigest,
}

/// The submitted snapshot for a policy with required answers. The normal
/// submission digest covers the complete value, including every reference.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReviewAnswerSubmission {
    pub display: Value,
    pub answers: BTreeMap<String, ReviewAnswerReference>,
}

pub(super) fn read_requirements<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<BTreeMap<String, RequiredReviewAnswer>, D::Error> {
    let map = crate::typed::local_id_keys(deserializer)?;
    if !(1..=MAXIMUM_REQUIRED_ANSWERS).contains(&map.len()) {
        return Err(serde::de::Error::custom(
            "expected 1 to 16 required answers",
        ));
    }
    Ok(map)
}

#[cfg(feature = "schema")]
pub fn required_review_answers_schema(
    generator: &mut schemars::SchemaGenerator,
) -> schemars::Schema {
    let mut schema =
        <BTreeMap<String, RequiredReviewAnswer> as schemars::JsonSchema>::json_schema(generator);
    schema.insert(
        "propertyNames".into(),
        generator
            .subschema_for::<registry_platform_yaml::LocalId>()
            .to_value(),
    );
    schema.insert("minProperties".into(), 1.into());
    schema.insert("maxProperties".into(), MAXIMUM_REQUIRED_ANSWERS.into());
    schema
}

impl ReviewPolicy {
    pub(super) fn requirement_findings(&self) -> Findings {
        let mut findings = Findings::default();
        if self.required_answers.is_empty() {
            return findings;
        }
        if self.purpose != ReviewPurpose::Approval
            || self.context != crate::ReviewContextPolicy::Submitted
            || self.stages.iter().any(|s| !s.exclude_initiator)
            || !self.resubmission.is_default()
            || self.required_answers.len() > MAXIMUM_REQUIRED_ANSWERS
        {
            findings.push(
                "casework.review-policy.required-answers",
                "/requiredAnswers",
                "only submitted approvals that exclude the initiator and restart at the first stage can require answers",
                "Declare up to 16 required answers on a submitted approval with excludeInitiator on every stage.",
            );
        }
        for (id, requirement) in &self.required_answers {
            let intervals = &requirement.expires_after_seconds;
            if id == &self.id
                || !valid_identifier(id)
                || !valid_identifier(&requirement.outcome)
                || !valid_version(&requirement.version)
                || !(1..=MAXIMUM_INTERVALS).contains(&intervals.len())
                || intervals.contains(&0)
                || intervals.iter().collect::<BTreeSet<_>>().len() != intervals.len()
            {
                findings.push(
                    "casework.review-policy.invalid-required-answer",
                    format!("/requiredAnswers/{}", registry_platform_yaml::escape_pointer_segment(id)),
                    "expected another answer policy, an outcome and distinct positive elapsed intervals",
                    "Pin another policy by version and digest, name its outcome and list 1 to 16 positive intervals in seconds.",
                );
            }
        }
        findings
    }

    pub(crate) fn check_required_answers(
        &self,
        project: &crate::CaseworkProject,
        at: &str,
        findings: &mut Findings,
    ) {
        for (id, requirement) in &self.required_answers {
            let answer = project.review_policies.iter().find(|p| &p.id == id);
            let valid = answer.is_some_and(|p| {
                p.purpose == ReviewPurpose::Answer
                    && p.version == requirement.version
                    && p.context == crate::ReviewContextPolicy::Submitted
                    && p.stages.iter().all(|s| s.exclude_initiator)
                    && p.outcomes.iter().any(|o| {
                        o.id == requirement.outcome
                            && o.settlement == ReviewOutcomeSettlement::Answered
                            && o.result_required
                    })
                    && project
                        .trusted_producers
                        .iter()
                        .filter(|producer| producer.review_policies.contains(&self.id))
                        .all(|producer| producer.review_policies.contains(id))
                    && p.result_schema.as_ref().is_some_and(|result| {
                        [&p.display_schema, result]
                            .iter()
                            .all(|schema| closed_fields_covered(schema, &self.display_schema))
                    })
                    && p.closure_with(project.policy_dependencies(p))
                        .is_ok_and(|closure| closure.identity.digest == requirement.digest)
            });
            if !valid {
                findings.push(
                    "casework.review-policy.unavailable-required-answer",
                    format!("{at}/requiredAnswers/{}",registry_platform_yaml::escape_pointer_segment(id)),
                    "the required answer must match a submitted answer policy, its result and its producer grants",
                    "Pin the exact policy, require a structured outcome, exclude the initiator, grant both policies and include every question and answer field in the approval display.",
                );
            }
        }
    }
}

// Sharing field names makes the mapping unambiguous. A new question or
// result field needs a reviewed disclosure decision in the approval policy.
fn closed_fields_covered(schema: &Value, display: &Value) -> bool {
    schema["additionalProperties"] == false
        && schema["properties"].as_object().is_some_and(|fields| {
            !fields.is_empty()
                && fields.keys().all(|name| {
                    [schema, display].iter().all(|s| {
                        s["properties"].get(name).is_some()
                            && s["required"]
                                .as_array()
                                .is_some_and(|names| names.iter().any(|n| n == name))
                    })
                })
        })
}
