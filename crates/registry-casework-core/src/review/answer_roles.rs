// SPDX-License-Identifier: Apache-2.0
//! A group review pins the source policy and the subset of answer fields
//! the decision maker may see. Membership and successor eligibility stay
//! with the owners. No role gives a producer permission to make a decision.
use super::*;
use registry_platform_yaml::{BoundedU32, ExternalId, LocalId};
use std::collections::BTreeSet;

const MAXIMUM_ROLES: usize = 16;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum ReviewCardinality {
    One,
    Each,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReviewRevisit {
    pub outcome: LocalId,
    /// Includes the first answer. A producer never selects the pass number.
    pub maximum_passes: BoundedU32<2, 64>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReviewAnswerRole {
    pub policy: ReviewPolicyIdentity,
    pub procedure: LocalId,
    pub step: LocalId,
    pub cardinality: ReviewCardinality,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relationship: Option<LocalId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub maximum_items: Option<BoundedU32<1, 64>>,
    #[serde(deserialize_with = "crate::typed::unique_list")]
    #[cfg_attr(feature = "schema", schemars(length(min = 1, max = MAXIMUM_REVIEW_OUTCOMES), extend("uniqueItems" = true)))]
    pub outcomes: Vec<LocalId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revisit: Option<ReviewRevisit>,
    /// Answer question fields that must match the decision display.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub question: BTreeMap<ExternalId, ExternalId>,
    /// Required answer result fields disclosed in this role's findings.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub result: BTreeMap<ExternalId, ExternalId>,
}

pub(super) fn read_roles<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<BTreeMap<String, ReviewAnswerRole>, D::Error> {
    let roles = crate::typed::local_id_keys(deserializer)?;
    if !(1..=MAXIMUM_ROLES).contains(&roles.len()) {
        return Err(serde::de::Error::custom("expected 1 to 16 answer roles"));
    }
    Ok(roles)
}

#[cfg(feature = "schema")]
pub fn review_answer_roles_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
    let mut schema =
        <BTreeMap<String, ReviewAnswerRole> as schemars::JsonSchema>::json_schema(generator);
    schema.insert(
        "propertyNames".into(),
        generator.subschema_for::<LocalId>().to_value(),
    );
    schema.insert("minProperties".into(), 1.into());
    schema.insert("maxProperties".into(), MAXIMUM_ROLES.into());
    schema
}

impl ReviewAnswerRole {
    pub fn accepts(&self, outcome: &str) -> bool {
        self.outcomes.iter().any(|id| id.as_str() == outcome)
    }

    fn well_formed(&self) -> bool {
        let each = self.cardinality == ReviewCardinality::Each;
        valid_identifier(&self.policy.id)
            && valid_version(&self.policy.version)
            && each == self.relationship.is_some()
            && each == self.maximum_items.is_some()
            && (1..=MAXIMUM_REVIEW_OUTCOMES).contains(&self.outcomes.len())
            && self.outcomes.iter().collect::<BTreeSet<_>>().len() == self.outcomes.len()
            && self
                .revisit
                .as_ref()
                .is_none_or(|rule| !self.accepts(rule.outcome.as_str()))
            && self.result.values().collect::<BTreeSet<_>>().len() == self.result.len()
    }

    fn available(&self, policy: &ReviewPolicy, decision: &ReviewPolicy) -> bool {
        let eligible = |id: &LocalId, result: bool| {
            policy.outcomes.iter().any(|outcome| {
                outcome.id == id.as_str()
                    && outcome.settlement == ReviewOutcomeSettlement::Answered
                    && (!result || outcome.result_required)
            })
        };
        policy.purpose == ReviewPurpose::Answer
            && policy.eligible_for_group()
            && self
                .outcomes
                .iter()
                .all(|id| eligible(id, !self.result.is_empty()))
            && self
                .revisit
                .as_ref()
                .is_none_or(|rule| eligible(&rule.outcome, false))
            && required_answers::selected(
                &policy.display_schema,
                &self.question,
                &decision.display_schema,
            )
            && self.result.keys().all(|name| {
                policy.result_schema.as_ref().is_some_and(|schema| {
                    schema["properties"]
                        .get(name.as_str())
                        .is_some_and(|field| first_file_marker(field).is_none())
                        && schema["required"]
                            .as_array()
                            .is_some_and(|items| items.iter().any(|value| value == name.as_str()))
                })
            })
    }
}

impl ReviewPolicy {
    fn eligible_for_group(&self) -> bool {
        self.context == crate::ReviewContextPolicy::Submitted
            && self.stages.iter().all(|stage| stage.exclude_initiator)
            && self.resubmission.is_default()
            && self.correctable.is_empty()
            && self.required_answers.is_empty()
            && self.office_controls().is_none()
    }

    pub(super) fn answer_role_findings(&self) -> Findings {
        let mut findings = Findings::default();
        if self.answer_roles.is_empty() {
            return findings;
        }
        if self.purpose != ReviewPurpose::Approval
            || !self.eligible_for_group()
            || self.answer_roles.len() > MAXIMUM_ROLES
            || self.display_schema["properties"].get("findings").is_some()
        {
            findings.push(
                "casework.review-policy.answer-roles",
                "/answerRoles",
                "a group decision must be a submitted approval with independent reviewers and owner-provided findings",
                "Exclude the initiator at every stage. Remove requiredAnswers, office controls, corrections and the reserved display field findings.",
            );
        }
        let mut steps = BTreeSet::new();
        for (name, role) in &self.answer_roles {
            if !valid_identifier(name)
                || role.policy.id == self.id
                || !role.well_formed()
                || !steps.insert((&role.procedure, &role.step))
            {
                findings.push(
                    "casework.review-policy.invalid-answer-role",
                    format!("/answerRoles/{}", registry_platform_yaml::escape_pointer_segment(name)),
                    "the role needs a distinct source step and final outcomes separate from a revisit",
                    "Pin the source policy and step. Give only each roles a relationship and maximumItems. Use distinct result targets.",
                );
            }
        }
        findings
    }

    pub(crate) fn check_answer_roles(
        &self,
        project: &crate::CaseworkProject,
        at: &str,
        findings: &mut Findings,
    ) {
        for (name, role) in &self.answer_roles {
            let available = project
                .review_policies
                .iter()
                .find(|p| p.id == role.policy.id)
                .is_some_and(|policy| {
                    role.available(policy, self)
                        && project
                            .trusted_producers
                            .iter()
                            .filter(|producer| producer.review_policies.contains(&self.id))
                            .all(|producer| producer.review_policies.contains(&policy.id))
                        && policy
                            .closure_with(project.policy_dependencies(policy))
                            .is_ok_and(|closure| closure.identity == role.policy)
                });
            if !available {
                findings.push(
                    "casework.review-policy.unavailable-answer-role",
                    format!("{at}/answerRoles/{}", registry_platform_yaml::escape_pointer_segment(name)),
                    "the role does not match an available answer policy, its outcomes, grants and required fields",
                    "Pin the exact submitted answer policy, grant both policies, exclude the initiator and select declared, required fields.",
                );
            }
        }
    }
}

/// A signer can see the reviewed outcome and selected result values. The
/// underlying work, producer receipts and private reasons are never disclosed.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReviewFinding {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub item: Option<registry_review_protocol::ReviewMember>,
    pub outcome: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub result: BTreeMap<String, Value>,
}

impl ReviewAnswerRole {
    pub fn validates_findings(&self, entries: &[ReviewFinding]) -> bool {
        let each = self.cardinality == ReviewCardinality::Each;
        let mut previous = None;
        !entries.is_empty()
            && entries.len() <= self.maximum_items.map_or(1, |n| n.get() as usize)
            && entries.iter().all(|finding| {
                let bound = finding.item.is_some() == each
                    && finding.item.is_none_or(|item| {
                        let ordered = previous.is_none_or(|key| key < item.key);
                        previous = Some(item.key);
                        ordered
                            && !item.key.is_nil()
                            && (1..=registry_review_protocol::MAXIMUM_PORTABLE_JSON_INTEGER)
                                .contains(&item.version)
                    });
                bound
                    && self.accepts(&finding.outcome)
                    && self.result.len() == finding.result.len()
                    && self
                        .result
                        .values()
                        .all(|target| finding.result.contains_key(target.as_str()))
            })
    }
}
