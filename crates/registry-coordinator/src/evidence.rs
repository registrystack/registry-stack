// SPDX-License-Identifier: Apache-2.0
//! One audience-scoped, two-subject Boolean from the direct source channel.
//! Only the institution's protected enrollment can supply selectors and pins.
//! The worker stores a scoped commitment, never the assertion or the enrollment.

use chrono::{DateTime, Utc};
use registry_evidence_client::{
    AssuranceProfile, EvidenceClient, EvidenceClientConfig, EvidenceRequestSpec,
    EvidenceResponseFormat, ExpectedFormDocument, ExpectedOutputDocument,
    ExpectedScalarFormDocument, ExpectedSubjectDocument, JwksDocument, PeerPolicy,
    PreparedEvidenceRequest, PublicValue, StaticToken, SubjectExpectations, SubjectRequest,
};
use registry_platform_canonical_json::parse_json_strict;
use registry_platform_config::{SecretReference, SecretResolver};
use registry_platform_yaml::{BoundedU32, Digest, ExternalId};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest as _, Sha256};
use std::{sync::Arc, time::Duration};
use url::Url;
use uuid::Uuid;

use crate::{
    adapters::refused,
    definition::{Mapping, Member, Reference, Step, Workflow},
    protocol::{CallOutcome, Operation},
    CoordinatorError, Result,
};

#[derive(Clone, Debug, PartialEq, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Question {
    /// Identifier of the requirement this signed answer must satisfy.
    requirement: ExternalId,
    /// Evidence type the provider must issue for this requirement.
    evidence_type: ExternalId,
    /// Purpose for which the provider may release the answer.
    purpose: ExternalId,
    /// Digest of the expected provider configuration revision.
    configuration_revision: Digest,
    /// Concept identifier for the single true or false finding.
    concept: ExternalId,
    /// Oldest acceptable source observation in seconds at verification.
    maximum_observation_age_seconds: BoundedU32<1, 31536000>,
    /// Two distinct subject roles. The protected enrollment supplies their identities.
    subjects: [Role; 2],
}

#[derive(Clone, Debug, PartialEq, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
struct Role {
    /// Role of this subject in the question, such as household or candidate.
    role: ExternalId,
    /// Selector profile the provider uses to identify this subject.
    profile: ExternalId,
    /// Identifier field in that selector profile. Supply only the field name here.
    field: ExternalId,
}

impl Question {
    pub(crate) fn valid(&self) -> bool {
        // The public selector contract uses lower-case field and profile names.
        let name = |value: &str, maximum: usize, purpose: bool| {
            value.len() <= maximum
                && value.starts_with(|c: char| c.is_ascii_lowercase())
                && value.bytes().all(|b| {
                    b.is_ascii_lowercase()
                        || b.is_ascii_digit()
                        || matches!(b, b'.' | b'_' | b'-')
                        || (purpose && b == b':')
                })
        };
        self.subjects.iter().all(|s| {
            name(s.role.as_str(), 64, false)
                && name(s.profile.as_str(), 128, false)
                && name(s.field.as_str(), 64, false)
        }) && self.subjects[0].role != self.subjects[1].role
            && name(self.purpose.as_str(), 128, true)
            && [&self.requirement, &self.evidence_type, &self.concept]
                .iter()
                .all(|id| !id.as_str().trim().is_empty())
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EvidenceConfig {
    #[serde(deserialize_with = "crate::runtime::endpoint")]
    #[cfg_attr(feature = "schema", schemars(with = "registry_platform_yaml::Url"))]
    pub(crate) base_url: Url,
    issued_by: ExternalId,
    provided_by: ExternalId,
    audience: ExternalId,
    trusted_key_id: ExternalId,
    pub(crate) trusted_jwks_ref: SecretReference,
    pub(crate) token_ref: SecretReference,
    pub(crate) enrollments_ref: SecretReference,
}

impl EvidenceConfig {
    pub(crate) fn check_target(&self, peer: PeerPolicy) -> Result<()> {
        // The controlled integration can use only a synthetic local deployment.
        // Institutional activation requires independent provider and user proof.
        if !matches!(peer, PeerPolicy::AcceptDevelopmentPeer)
            || !crate::outbound::numeric_loopback(&self.base_url)
        {
            return Err(CoordinatorError::new(
                "coordinator.evidence.unavailable",
                "Signed Evidence is unavailable for live deployments.",
            )
            .suggest(
                "Use development posture and a numeric loopback target for synthetic checks.",
            ));
        }
        Ok(())
    }

    fn target(&self) -> Value {
        json!({"baseUrl":self.base_url,"issuedBy":self.issued_by,"providedBy":self.provided_by,
               "audience":self.audience,"trustedKeyId":self.trusted_key_id,"assuranceProfile":"local"})
    }

    pub(crate) fn references(&self) -> [(&'static str, &SecretReference); 3] {
        [
            ("tokenRef", &self.token_ref),
            ("trustedJwksRef", &self.trusted_jwks_ref),
            ("enrollmentsRef", &self.enrollments_ref),
        ]
    }
}

#[derive(Deserialize, Serialize, PartialEq)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub(crate) struct Submission {
    application: ExternalId,
    revision: ExternalId,
}

#[derive(Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Finding {
    finding: bool,
    reference: Uuid,
    verified_at: DateTime<Utc>,
    usable_until: DateTime<Utc>,
}

// The protected record binds one independently confirmed submission to one
// admitted run and step. Multiple matches are as unusable as a missing record.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Enrollments {
    target: Value,
    question: Question,
    records: Vec<Enrollment>,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Enrollment {
    run_id: Uuid,
    step: String,
    submission: Submission,
    expires_at: DateTime<Utc>,
    subjects: [Subject; 2],
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Subject {
    role: ExternalId,
    selector: ExternalId,
    binding: ExternalId,
}

#[derive(Clone, Copy)]
pub(crate) struct Visit<'a> {
    pub(crate) run_id: Uuid,
    pub(crate) step: &'a str,
    pub(crate) question: &'a Question,
}

pub struct EvidenceConnection {
    config: EvidenceConfig,
    secrets: Arc<SecretResolver>,
}

struct Checked {
    client: EvidenceClient,
    enrollment: Enrollment,
    commitment: Vec<u8>,
}

impl EvidenceConnection {
    pub(crate) fn new(
        config: &EvidenceConfig,
        secrets: Arc<SecretResolver>,
        peer: PeerPolicy,
    ) -> Result<Self> {
        config.check_target(peer)?;
        Ok(Self {
            config: config.clone(),
            secrets,
        })
    }

    async fn checked(&self, input: &Value, visit: Visit<'_>) -> Option<Checked> {
        let submission: Submission = serde_json::from_value(input.clone()).ok()?;
        if !visit.question.valid()
            || submission.application.as_str().trim().is_empty()
            || submission.revision.as_str().trim().is_empty()
        {
            return None;
        }
        let secrets = self.secrets.clone();
        let config = self.config.clone();
        let (enrollments, keys, token) = tokio::task::spawn_blocking(move || {
            let read = |reference: &SecretReference| secrets.resolve_reference(reference).ok();
            let records = read(&config.enrollments_ref)?;
            let enrollments: Enrollments =
                serde_json::from_value(parse_json_strict(records.expose_secret()).ok()?).ok()?;
            let keys = read(&config.trusted_jwks_ref)?;
            let jwks: JwksDocument =
                serde_json::from_value(parse_json_strict(keys.expose_secret()).ok()?).ok()?;
            let token = read(&config.token_ref)?;
            let credential =
                StaticToken::new(std::str::from_utf8(token.expose_secret()).ok()?).ok()?;
            Some((enrollments, jwks, credential))
        })
        .await
        .ok()??;
        let target = self.config.target();
        if enrollments.target != target
            || &enrollments.question != visit.question
            || keys.keys.len() != 1
            || keys.keys[0]["kid"] != self.config.trusted_key_id.as_str()
        {
            return None;
        }
        let mut matches = enrollments
            .records
            .into_iter()
            .filter(|r| r.run_id == visit.run_id && r.step == visit.step);
        let enrollment = matches.next()?;
        if matches.next().is_some()
            || enrollment.submission != submission
            || enrollment.expires_at <= Utc::now()
            || enrollment.subjects[0].binding == enrollment.subjects[1].binding
        {
            return None;
        }
        for (role, subject) in visit.question.subjects.iter().zip(&enrollment.subjects) {
            if role.role != subject.role
                || subject.selector.as_str().trim().is_empty()
                || !valid_pin(subject.binding.as_str())
            {
                return None;
            }
        }
        let client = EvidenceClient::new(
            EvidenceClientConfig::new(
                self.config.base_url.clone(),
                Arc::new(token),
                keys,
                Vec::new(),
                PeerPolicy::AcceptDevelopmentPeer,
            )
            .with_attempt_timeout(Duration::from_millis(
                crate::operations::HTTP_REQUEST_TIMEOUT_MILLISECONDS,
            ))
            .with_connect_timeout(Duration::from_millis(
                crate::operations::HTTP_CONNECT_TIMEOUT_MILLISECONDS,
            ))
            .with_maximum_response_bytes(crate::operations::MAXIMUM_HTTP_RESPONSE_BYTES),
        )
        .ok()?;
        // The digest covers both high-entropy pins and the complete target.
        // It stays inside the worker's encrypted, run- and step-scoped command.
        let commitment =
            Sha256::digest(serde_json::to_vec(&(target, visit.question, &enrollment)).ok()?)
                .to_vec();
        Some(Checked {
            client,
            enrollment,
            commitment,
        })
    }

    pub(crate) async fn prepare(&self, input: &Value, visit: Visit<'_>) -> Option<Vec<u8>> {
        Some(self.checked(input, visit).await?.commitment)
    }

    pub(crate) async fn current(
        &self,
        input: &Value,
        visit: Visit<'_>,
        bytes: &[u8],
        output: &Value,
    ) -> bool {
        let Ok(finding) = serde_json::from_value::<Finding>(output.clone()) else {
            return false;
        };
        let Some(check) = self.checked(input, visit).await else {
            return false;
        };
        let now = Utc::now();
        check.commitment == bytes
            && finding.verified_at <= now
            && now < finding.usable_until
            && now < check.enrollment.expires_at
    }

    pub(crate) async fn dispatch(
        &self,
        input: &Value,
        visit: Visit<'_>,
        bytes: &[u8],
    ) -> CallOutcome {
        let Some(check) = self.checked(input, visit).await else {
            return refused("evidence-unavailable");
        };
        if check.commitment != bytes {
            return refused("evidence-unavailable");
        }
        // Client validation and the last enrollment check perform no I/O
        // against Evidence. A refusal here cannot be a lost acquisition.
        let Some(prepared) = self.prepare_request(visit.question, &check) else {
            return refused("evidence-unavailable");
        };
        if Utc::now() >= check.enrollment.expires_at {
            return refused("evidence-unavailable");
        }
        // From the first send onward the lease must never silently retry.
        // No response bytes are retained for subsequent verification.
        Self::acquire(visit.question, check, prepared)
            .await
            .map_or_else(
                || CallOutcome::Uncertain {
                    code: "evidence-not-established".into(),
                },
                CallOutcome::Success,
            )
    }

    fn prepare_request(
        &self,
        question: &Question,
        check: &Checked,
    ) -> Option<PreparedEvidenceRequest> {
        let mut subjects = Vec::new();
        let mut pins = Vec::new();
        for (role, subject) in question.subjects.iter().zip(&check.enrollment.subjects) {
            subjects.push(SubjectRequest {
                role: role.role.as_str().into(),
                selector_profile: role.profile.as_str().into(),
                selector_values: Some(vec![(
                    role.field.as_str().into(),
                    subject.selector.as_str().into(),
                )]),
            });
            pins.push(ExpectedSubjectDocument {
                role: role.role.as_str().into(),
                binding: subject.binding.as_str().into(),
            });
        }
        check
            .client
            .prepare(EvidenceRequestSpec {
                response_format: EvidenceResponseFormat::SignedJws,
                requirement: question.requirement.as_str().into(),
                purpose: question.purpose.as_str().into(),
                audience: self.config.audience.as_str().into(),
                evidence_type: question.evidence_type.as_str().into(),
                issued_by: self.config.issued_by.as_str().into(),
                provided_by: self.config.provided_by.as_str().into(),
                configuration_revision: question.configuration_revision.as_str().into(),
                expected_assurance_profile: AssuranceProfile::Local,
                subjects,
                holder_keys: Vec::new(),
                expected_outputs: vec![ExpectedOutputDocument {
                    handle: "finding".into(),
                    concept: question.concept.as_str().into(),
                    required: true,
                    form: ExpectedFormDocument::Scalar(ExpectedScalarFormDocument::Boolean),
                }],
                maximum_assertion_lifetime_seconds: 300,
                clock_skew_seconds: 0,
                subject_expectations: SubjectExpectations::Pinned(pins),
            })
            .ok()
    }

    async fn acquire(
        question: &Question,
        check: Checked,
        prepared: PreparedEvidenceRequest,
    ) -> Option<Value> {
        let verified = check.client.request_and_verify(&prepared).await.ok()?;
        let evidence = verified.evidence();
        let [value] = evidence.supported_values.as_slice() else {
            return None;
        };
        let PublicValue::Boolean(finding) = value.value else {
            return None;
        };
        let observed = evidence.observed_at.parse::<DateTime<Utc>>().ok()?;
        let verified_at = Utc::now();
        let usable_until = evidence
            .valid_until
            .parse::<DateTime<Utc>>()
            .ok()?
            .min(check.enrollment.expires_at)
            .min(
                observed.checked_add_signed(chrono::Duration::seconds(i64::from(
                    question.maximum_observation_age_seconds.get(),
                )))?,
            );
        if observed > verified_at || verified_at >= usable_until {
            return None;
        }
        serde_json::to_value(Finding {
            finding,
            reference: Uuid::new_v4(),
            verified_at,
            usable_until,
        })
        .ok()
    }
}

fn valid_pin(binding: &str) -> bool {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    binding
        .strip_prefix("urn:evidence:subject:v1_")
        .is_some_and(|value| {
            URL_SAFE_NO_PAD
                .decode(value)
                .is_ok_and(|bytes| bytes.len() == 32)
        })
}

/// A finding has one use, the next choice on its Boolean. No transform,
/// later visit, wait, or external command can consume the protected receipt.
pub(crate) fn workflow_findings(flow: &Workflow) -> Vec<CoordinatorError> {
    use crate::definition::authored;
    let mut errors = Vec::new();
    for (alias, op) in &flow.operations {
        if (op.uses == Operation::RequestEvidence) != op.evidence.is_some()
            || op.evidence.as_ref().is_some_and(|q| !q.valid())
        {
            errors.push(authored("definition.operation",&format!("operations.{alias}.evidence"),
                "The Evidence operation needs a pinned two-subject question.",
                "Bind two different subject roles and one Boolean concept to the native Evidence operation."));
        }
    }
    for (source, step) in &flow.steps {
        let Step::Call {
            call, input, next, ..
        } = step
        else {
            continue;
        };
        if call.operation != Operation::RequestEvidence {
            continue;
        }
        let admitted = matches!(input,Mapping::Fields{fields} if fields.len()==2 &&
            ["application","revision"].iter().all(|key|matches!(fields.get(*key),
                Some(Member::Reference(Reference::Input{path:Some(path)})) if path==&format!("/{key}"))));
        if !admitted {
            errors.push(authored("definition.operation",&format!("steps.{source}.input"),
                "Evidence requires the admitted submission and revision.",
                "Map application and revision directly from /application and /revision. The enrollment source supplies both subjects."));
        }
        let valid_choice = matches!(flow.steps.get(next),Some(Step::Choose{choose:Mapping::Compare{compare},..})
            if matches!(compare.all.as_deref(),Some([test]) if test.equals==Some(Value::Bool(true))
                && matches!(&test.value,Reference::Step{step,path:Some(path)} if step==source && path=="/finding")));
        let refers_to_result = |mapping: &Mapping| {
            mapping.references().iter().any(
                |(_, reference)| matches!(reference, Reference::Step {step,..} if step == source),
            )
        };
        let reused =
            flow.steps.iter().any(|(id, consumer)| {
                id != next && consumer.mapping().is_some_and(refers_to_result)
            }) || flow
                .reminders
                .values()
                .any(|reminder| refers_to_result(&reminder.input))
                || flow
                    .observation_checks
                    .values()
                    .flatten()
                    .any(|check| check.producer == *source);
        if !valid_choice || reused {
            errors.push(authored("definition.operation",&format!("steps.{source}.next"),
                "A verified finding belongs only to the immediate choice.",
                "Use one compare with all, testing /finding equals true. Route matched and unmatched separately."));
        }
    }
    errors
}

#[cfg(all(test, unix))]
#[path = "evidence_tests.rs"]
mod tests;
