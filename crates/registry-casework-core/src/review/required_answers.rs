// SPDX-License-Identifier: Apache-2.0
//! An approval can require exact, separately settled answers from the same
//! producer. Only declared business fields become part of the reviewer view.
use super::*;
use std::collections::BTreeSet;

const MAXIMUM_REQUIRED_ANSWERS: usize = 16;
const MAXIMUM_INTERVALS: usize = 16;

/// With a source, the key is an independent role rather than the policy
/// name. Only named source fields are disclosed, under their display names.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AnswerSource {
    pub policy: registry_platform_yaml::LocalId,
    pub procedure: registry_platform_yaml::LocalId,
    pub step: registry_platform_yaml::LocalId,
    /// Explicitly require an untimed answer, instead of an elapsed interval.
    #[serde(default)]
    pub untimed: bool,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub question: BTreeMap<registry_platform_yaml::ExternalId, registry_platform_yaml::ExternalId>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub result: BTreeMap<registry_platform_yaml::ExternalId, registry_platform_yaml::ExternalId>,
}

/// Legacy keys name the answer policy. An explicit source allows multiple
/// ordered steps under the same policy. Both pin the complete closure.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RequiredReviewAnswer {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<AnswerSource>,
    pub version: String,
    #[cfg_attr(feature = "schema", schemars(with = "registry_platform_yaml::Digest"))]
    pub digest: ContentDigest,
    #[serde(deserialize_with = "crate::typed::local_id")]
    #[cfg_attr(feature = "schema", schemars(with = "registry_platform_yaml::LocalId"))]
    pub outcome: String,
    /// Accepted elapsed intervals, measured by the answer owner.
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "crate::typed::unique_list"
    )]
    #[cfg_attr(feature = "schema", schemars(
        with = "Vec<registry_platform_yaml::BoundedU32<1, { u32::MAX }>>",
        length(min = 1, max = MAXIMUM_INTERVALS), extend("uniqueItems" = true)
    ))]
    pub expires_after_seconds: Vec<u32>,
}

/// Protected correlation of one actual answer, never a display field.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReviewAnswerReference {
    pub request_id: Uuid,
    pub result_id: Uuid,
    pub submission_digest: registry_review_protocol::SubmissionDigest,
}

/// The submitted snapshot for a policy with required answers. The normal
/// submission digest covers the complete value, including every reference.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReviewAnswerSubmission {
    pub display: Value,
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "answer_map_schema::<ReviewAnswerReference>")
    )]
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
    answer_map_schema::<RequiredReviewAnswer>(generator)
}

#[cfg(feature = "schema")]
fn answer_map_schema<T: schemars::JsonSchema>(
    generator: &mut schemars::SchemaGenerator,
) -> schemars::Schema {
    let mut schema = <BTreeMap<String, T> as schemars::JsonSchema>::json_schema(generator);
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
        let mut steps = BTreeSet::new();
        let mut releases = BTreeSet::new();
        for (id, requirement) in &self.required_answers {
            let intervals = &requirement.expires_after_seconds;
            let source = requirement.from.as_ref();
            if source.map_or(id.as_str(), |s| s.policy.as_str()) == self.id
                || source.is_some_and(|s| {
                    !steps.insert((&s.procedure, &s.step))
                        || s.result.values().any(|name| !releases.insert(name))
                })
                || !valid_identifier(id)
                || !valid_identifier(&requirement.outcome)
                || !valid_version(&requirement.version)
                || intervals.len() > MAXIMUM_INTERVALS
                || intervals.is_empty() != source.is_some_and(|s| s.untimed)
                || intervals.contains(&0)
                || intervals.iter().collect::<BTreeSet<_>>().len() != intervals.len()
            {
                findings.push(
                    "casework.review-policy.invalid-required-answer",
                    format!("/requiredAnswers/{}", registry_platform_yaml::escape_pointer_segment(id)),
                    "expected another answer policy, an outcome and distinct positive elapsed intervals",
                    "Pin each source step and outcome, with 1 to 16 positive intervals in seconds or an explicitly untimed source. Use distinct result targets.",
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
            let target = requirement
                .from
                .as_ref()
                .map_or_else(|| id.clone(), |s| s.policy.as_str().to_owned());
            let answer = project.review_policies.iter().find(|p| p.id == target);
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
                        .all(|producer| producer.review_policies.contains(&target))
                    && p.result_schema.as_ref().is_some_and(|result| {
                        if let Some(source) = &requirement.from {
                            let work_matches = p.office_controls().is_none_or(|office| {
                                office.procedure == source.procedure && office.step == source.step
                            });
                            work_matches
                                && selected(
                                    &p.display_schema,
                                    &source.question,
                                    &self.display_schema,
                                )
                                && selected(result, &source.result, &self.display_schema)
                        } else {
                            [&p.display_schema, result]
                                .iter()
                                .all(|schema| closed_fields_covered(schema, &self.display_schema))
                        }
                    })
                    && p.closure_with(project.policy_dependencies(p))
                        .is_ok_and(|closure| closure.identity.digest == requirement.digest)
            });
            if !valid {
                findings.push(
                    "casework.review-policy.unavailable-required-answer",
                    format!("{at}/requiredAnswers/{}",registry_platform_yaml::escape_pointer_segment(id)),
                    "the required answer must match a submitted answer policy, its result and its producer grants",
                    "Pin the exact policy, require a structured outcome, exclude the initiator, grant both policies and include the selected question and answer fields in the approval display. Match any named procedure and step to the answer policy's office controls when present.",
                );
            }
        }
    }
}

// Only exact required fields can be carried into an explicit role. The
// recipient must declare the same shape, including any file limits.
pub(super) fn selected(
    schema: &Value,
    mapping: &BTreeMap<registry_platform_yaml::ExternalId, registry_platform_yaml::ExternalId>,
    display: &Value,
) -> bool {
    mapping.iter().all(|(source, target)| {
        let field = schema["properties"].get(source.as_str());
        field.is_some()
            && display["properties"].get(target.as_str()) == field
            && [(schema, source), (display, target)]
                .into_iter()
                .all(|(s, name)| {
                    s["required"]
                        .as_array()
                        .is_some_and(|names| names.iter().any(|n| n == name.as_str()))
                })
    })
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
