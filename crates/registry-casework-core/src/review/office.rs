// SPDX-License-Identifier: Apache-2.0
//! Supplementary exchanges are outside the submitted facts and outcome.
use super::*;
use registry_platform_yaml::{BoundedU32, DisplayText, LocalId};

pub const OFFICE_CONTROLS: &str = "x-registry-office";

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OfficeControls {
    pub procedure: LocalId,
    pub step: LocalId,
    #[serde(default, skip_serializing_if = "is_false")]
    pub corrections: bool,
    /// Omit for legacy independent work and ordinary office exchanges.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub formal_return: Option<FormalReturnPolicy>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    #[cfg_attr(feature = "schema", schemars(schema_with = "questions_schema"))]
    pub questions: BTreeMap<LocalId, FollowUpRule>,
}
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FollowUpRule {
    pub stage: LocalId,
    pub prompt: DisplayText,
    #[serde(default, skip_serializing_if = "is_false")]
    pub optional: bool,
    pub input: FollowUpInput,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(
    tag = "type",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum FollowUpInput {
    Text {
        maximum_length: BoundedU32<1, 2000>,
    },
    File {
        media_types: Vec<String>,
        maximum_bytes: BoundedU32<1, 67108864>,
    },
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FollowUpRequest {
    pub question: LocalId,
}

#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(tag = "type", rename_all = "kebab-case", deny_unknown_fields)]
pub enum FollowUpReply {
    Text {
        #[cfg_attr(feature = "schema", schemars(length(min = 1, max = 2000)))]
        text: String,
    },
    File {
        file: crate::ReviewResultFile,
    },
    Decline {},
}

#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReviewFollowUp {
    pub request_id: Uuid,
    pub followup_id: Uuid,
    pub question: LocalId,
    pub prompt: DisplayText,
    pub optional: bool,
    pub input: FollowUpInput,
    pub asked_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replied_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply: Option<FollowUpReply>,
}

#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReviewFollowUps {
    #[cfg_attr(feature = "schema", schemars(length(max = 16)))]
    pub items: Vec<ReviewFollowUp>,
}

#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PreviousReviewResult {
    pub result_id: Uuid,
    pub submission_digest: ContentDigest,
}

#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReviewCorrection {
    pub previous: PreviousReviewResult,
    pub request: crate::ReviewCreateRequest,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_after_seconds: Option<u32>,
}

#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReviewSuccessor {
    pub previous: ReviewAnswerReference,
    pub accepted: crate::ReviewRequestAccepted,
}

impl FollowUpInput {
    fn valid(&self) -> bool {
        match self {
            Self::Text { .. } => true,
            Self::File {
                media_types,
                maximum_bytes,
            } => {
                let marker = json!({"properties":{"file":{"x-registry-file":{
                    "mediaTypes":media_types,"maximumBytes":maximum_bytes
                }}}});
                result_file_rules(&marker).is_ok_and(|rules| rules.len() == 1)
            }
        }
    }

    pub fn accepts_file(&self, media: &str, length: u64) -> bool {
        matches!(self, Self::File{media_types,maximum_bytes}
            if length>0 && length<=u64::from(maximum_bytes.get()) && media_types.iter().any(|m| m==media))
    }
}
impl ReviewFollowUp {
    /// Check only the wire reply. File custody and the acting person remain
    /// authoritative at the owner.
    pub fn accepts(&self, reply: &FollowUpReply) -> bool {
        self.input.accepts(reply, self.optional)
    }
}
impl FollowUpRule {
    pub fn accepts(&self, reply: &FollowUpReply) -> bool {
        self.input.accepts(reply, self.optional)
    }
}
impl FollowUpInput {
    /// File custody is verified independently by the owner at admission.
    fn accepts(&self, reply: &FollowUpReply, optional: bool) -> bool {
        match (self, reply) {
            (_, FollowUpReply::Decline {}) => optional,
            (FollowUpInput::Text { maximum_length }, FollowUpReply::Text { text }) => {
                check_public_reason(text).is_ok()
                    && text.chars().count() <= maximum_length.get() as usize
            }
            (FollowUpInput::File { .. }, FollowUpReply::File { file }) => {
                !file.version_id.is_nil()
                    && !file.document_id.is_nil()
                    && self.accepts_file(&file.media_type, file.byte_size)
            }
            _ => false,
        }
    }
}

fn controls(schema: &Value) -> Option<OfficeControls> {
    // A serde struct can also deserialize a sequence in declaration order.
    // These controls are authored, signed objects with named fields only.
    let value = schema.get(OFFICE_CONTROLS)?;
    let fields = value.as_object()?;
    if let Some(questions) = fields.get("questions") {
        for rule in questions.as_object()?.values() {
            rule.as_object()?.get("input")?.as_object()?;
        }
    }
    let parsed: OfficeControls = serde_json::from_value(value.clone()).ok()?;
    // Require named objects, without positional, null or implicit aliases.
    if let Some(authored) = fields.get("formalReturn") {
        let formal = parsed.formal_return.as_ref()?;
        if serde_json::to_value(formal).ok()? != *authored {
            return None;
        }
    }
    Some(parsed)
}
pub(super) fn uses_files(schema: &Value) -> bool {
    controls(schema).is_some_and(|c| {
        c.questions
            .values()
            .any(|q| matches!(q.input, FollowUpInput::File { .. }))
    })
}
impl ReviewPolicy {
    pub fn office_controls(&self) -> Option<OfficeControls> {
        controls(&self.display_schema)
    }

    pub(super) fn office_findings(&self) -> Findings {
        let mut findings = Findings::default();
        if self.display_schema.get(OFFICE_CONTROLS).is_none() {
            return findings;
        }
        let valid = self.office_controls().is_some_and(|office| {
            let mut size = 0u64;
            for (key, rule) in &office.questions {
                if let FollowUpInput::File { maximum_bytes, .. } = &rule.input {
                    size += u64::from(maximum_bytes.get());
                }
                if !rule.input.valid()
                    || !self.stages.iter().any(|s| s.id == rule.stage.as_str())
                    || self.display_schema["properties"]
                        .get(key.as_str())
                        .is_some()
                    || self
                        .result_schema
                        .as_ref()
                        .is_some_and(|s| s["properties"].get(key.as_str()).is_some())
                {
                    return false;
                }
            }
            size <= crate::MAXIMUM_RESULT_FILE_BYTES
                && office.questions.len() <= 16
                && match &office.formal_return {
                    Some(rules) => !office.corrections && rules.valid(self),
                    None => {
                        (office.corrections || !office.questions.is_empty())
                            && self.resubmission.is_default()
                    }
                }
                && self.context == crate::ReviewContextPolicy::Submitted
                && self.display_schema["additionalProperties"] == false
                && self.stages.iter().all(|s| s.exclude_initiator)
        });
        if !valid {
            findings.push("casework.review-policy.invalid-office-controls","/displaySchema/x-registry-office",
                 "expected closed controls for named submitted work with initiator exclusion",
                 "Choose a procedure and step. Use one correction mode, name submitted fields or files for public instructions, and declare up to 16 supplementary questions at known stages with at most 64 MiB in files.");
        }
        findings
    }
    pub(crate) fn check_office_grants(
        &self,
        project: &crate::CaseworkProject,
        at: &str,
        findings: &mut Findings,
    ) {
        let Some(office) = self.office_controls() else {
            return;
        };
        if let Some(limit) = office
            .formal_return
            .as_ref()
            .and_then(|policy| policy.limit.as_ref())
        {
            let queue = limit.escalation_queue.as_str();
            if !project.queues.iter().any(|q| q.id == queue)
                || !project
                    .teams
                    .iter()
                    .any(|t| t.serves.iter().any(|id| id == queue))
            {
                findings.push(
                    "casework.review-policy.invalid-escalation-queue",
                    format!(
                        "{at}/displaySchema/x-registry-office/formalReturn/limit/escalationQueue"
                    ),
                    "the escalation queue must have a serving team",
                    "Choose a declared queue served by a team.",
                );
            }
        }
        if (!office.questions.is_empty() || office.formal_return.is_some())
            && project.trusted_producers.iter().any(|p| {
                p.review_policies.contains(&self.id)
                    && (p.initiator_profile.is_none()
                        || p.trusted_initiator_issuer.is_none()
                        || p.trusted_initiator_principal_claim.is_none())
            })
        {
            findings.push("casework.review-policy.missing-respondent",format!("{at}/displaySchema/x-registry-office/{}", if office.formal_return.is_some() {"formalReturn"} else {"questions"}),
                "each producer of this policy must bind the responding person",
                "Set initiatorProfile, trustedInitiatorIssuer and trustedInitiatorPrincipalClaim for each producer.");
        }
    }
}
impl ReviewPolicyClosure {
    pub fn office_controls(&self) -> Option<OfficeControls> {
        (self.format == ReviewPolicyClosureFormat::V5)
            .then(|| controls(&self.display_schema))
            .flatten()
    }
}

#[cfg(feature = "schema")]
fn questions_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
    let mut schema =
        <BTreeMap<String, FollowUpRule> as schemars::JsonSchema>::json_schema(generator);
    schema.insert(
        "propertyNames".into(),
        generator.subschema_for::<LocalId>().to_value(),
    );
    schema.insert("maxProperties".into(), 16.into());
    schema
}

#[cfg(feature = "schema")]
pub(super) fn office_display_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
    schemars::json_schema!({
        "x-registry-foreign": "json-schema-2020-12",
        "properties": {"x-registry-office": generator.subschema_for::<OfficeControls>()}
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn controls_and_questions_never_take_positional_syntax() {
        let prompt = json!({"type":"text","maximumLength":40});
        let mut value = json!({"x-registry-office":{"procedure":"filing","step":"inspect",
            "questions":{"note":{"stage":"review","prompt":"Anything else?","optional":true,"input":prompt}}
        }});
        assert!(controls(&value).is_some());
        value[OFFICE_CONTROLS]["questions"]["note"] =
            json!(["review", "Anything else?", true, prompt]);
        assert!(controls(&value).is_none());
        value[OFFICE_CONTROLS] = json!(["filing", "inspect", true, {}]);
        assert!(controls(&value).is_none());
    }
}
