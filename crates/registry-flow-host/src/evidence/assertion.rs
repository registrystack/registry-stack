// SPDX-License-Identifier: Apache-2.0
use super::*;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use chrono::TimeDelta;
use registry_evidence_client::{
    definitions::DefinitionConceptForm, ChannelKind, ConceptForm, DefinitionResponseFormat,
    EvidenceDefinition, EvidenceRequestSpec, EvidenceResponseFormat, ExpectedSubjectDocument,
    PublicValue, SelectorValueOrigin, SubjectBindingMode, SubjectExpectations, SubjectRequest,
    VerificationError,
};

pub(crate) fn failure(error: EvidenceClientError) -> Error {
    use EvidenceClientError::*;
    match error {
        Token(missing) => crate::no_token(missing),
        // Without a code of the owner the answer can come from something in
        // front of it, and decides nothing.
        Protocol {
            status, code: None, ..
        } => crate::foreign_answer(status),
        Transport { .. }
        | Unavailable { .. }
        | Denied { status: 429, .. }
        | Protocol {
            status: 429 | 500..=599,
            ..
        } => Error::Unavailable,
        Denied { status: 401, .. } => Error::Unauthenticated,
        Denied { .. } | DevelopmentPeer => Error::Denied,
        _ => Error::Invalid,
    }
}

/// All bounds start at the signed observation, never at receipt or replay.
/// An observation dated slightly ahead counts from now, so it gains no time.
pub(super) fn usable_until(
    operation: &str,
    now: DateTime<Utc>,
    observed: DateTime<Utc>,
    valid: DateTime<Utc>,
    age: u32,
    freshness: u32,
) -> Result<DateTime<Utc>> {
    crate::clock::check_moment(operation, observed, now)?;
    let limit = observed
        .min(now)
        .checked_add_signed(TimeDelta::seconds(i64::from(age.min(freshness))))
        .ok_or(Error::Invalid)?
        .min(valid);
    if now >= limit {
        return Err(Error::Invalid);
    }
    Ok(limit)
}

/// The verifier reports every fault of time alike, after the signature and all
/// other expectations have passed. The signed moments tell a clock that runs
/// ahead from dates that do not fit.
fn time_failure(operation: &str, response: &[u8], received: DateTime<Utc>) -> Error {
    let latest = || -> Option<DateTime<Utc>> {
        let jws: Value = serde_json::from_slice(response).ok()?;
        let payload = URL_SAFE_NO_PAD.decode(jws["payload"].as_str()?).ok()?;
        let payload: Value = serde_json::from_slice(&payload).ok()?;
        let moment = |name: &str| payload[name].as_str()?.parse::<DateTime<Utc>>().ok();
        Some(moment("issuedAt")?.max(moment("observedAt")?))
    };
    match latest().map(|at| crate::clock::check_moment(operation, at, received)) {
        Some(Err(ahead)) => ahead,
        Some(Ok(())) | None => crate::clock::misdated(operation),
    }
}

impl RelyingParty {
    /// Recheck the caller-filtered contract. The published key set is never
    /// consulted. Only the exact previously approved question may be sent.
    pub(super) async fn live(&self) -> Result<EvidenceDefinition> {
        let c = &self.config;
        let catalog = self.client.discover().await.map_err(failure)?;
        catalog.validate_for_request().map_err(failure)?;
        let d = catalog
            .definition(c.question.as_str())
            .ok_or(Error::Denied)?;
        let shape = d.request_shape(ChannelKind::Source).ok_or(Error::Denied)?;
        let [subject] = shape.subjects else {
            return Err(Error::Denied);
        };
        let [concept] = d.concepts.as_slice() else {
            return Err(Error::Denied);
        };
        if catalog.issued_by != c.selection.issuer.as_str()
            || catalog.provided_by != c.owner.as_str()
            || catalog.audience != c.selection.audience.as_str()
            || catalog.assurance_profile != c.assurance_profile
            || d.configuration_revision != c.question_digest.as_str()
            || d.purpose != c.selection.purpose.as_str()
            || d.evidence_type != c.evidence_type.as_str()
            || d.subject_binding_mode == Some(SubjectBindingMode::HolderBound)
            || !shape
                .response_formats
                .contains(&DefinitionResponseFormat::SignedJws)
            || subject.role != c.subject_role.as_str()
            || subject.selector.profile != c.selector_profile.as_str()
            || subject.selector.value_origin != SelectorValueOrigin::Request
            || subject.selector.fields.len() != c.read.selectors.len()
            || subject
                .selector
                .fields
                .iter()
                .any(|f| !c.read.selectors.keys().any(|k| k.as_str() == f.name()))
            || concept.concept != c.concept.as_str()
            || !concept.required
            || concept.form != DefinitionConceptForm::Scalar(ConceptForm::Boolean)
        {
            return Err(Error::Denied);
        }
        Ok(d.clone())
    }

    pub(super) async fn assertion(&self, r: &Invocation) -> Result<Observation> {
        let (identity, prepared) = self.context(r)?;
        let c = &self.config;
        let d = self.live().await?;
        let selector = &d
            .request_shape(ChannelKind::Source)
            .ok_or(Error::Denied)?
            .subjects[0]
            .selector;
        if !selector.accepts_request_values(&identity.selectors) {
            return Err(Error::Invalid);
        }
        let request = self
            .client
            .prepare(EvidenceRequestSpec {
                response_format: EvidenceResponseFormat::SignedJws,
                requirement: c.question.to_string(),
                purpose: c.selection.purpose.to_string(),
                audience: c.selection.audience.to_string(),
                evidence_type: c.evidence_type.to_string(),
                issued_by: c.selection.issuer.to_string(),
                provided_by: c.owner.to_string(),
                configuration_revision: c.question_digest.to_string(),
                expected_assurance_profile: c.assurance_profile,
                subjects: vec![SubjectRequest {
                    role: c.subject_role.to_string(),
                    selector_profile: c.selector_profile.to_string(),
                    selector_values: Some(identity.selectors.into_iter().collect()),
                }],
                holder_keys: Vec::new(),
                expected_outputs: vec![d.concepts[0]
                    .scalar_expected_output()
                    .ok_or(Error::Invalid)?],
                maximum_assertion_lifetime_seconds: c.maximum_lifetime_seconds.get().into(),
                // The verifier also extends the expiry by this difference.
                // `usable_until` below still ends at the exact second.
                clock_skew_seconds: crate::clock::TOLERANCE_SECONDS.into(),
                subject_expectations: SubjectExpectations::Pinned(vec![ExpectedSubjectDocument {
                    role: c.subject_role.to_string(),
                    binding: identity.binding,
                }]),
            })
            .map_err(failure)?;

        let mut evidence = json!({"key":r.operation_key,"requestDigest":prepared["requestDigest"],
            "filingDigest":identity.filing,"profileDigest":self.pin,"questionDigest":c.question_digest});
        let answer = match self.client.send(&request).await {
            Ok(response) => {
                let received = Utc::now();
                match self
                    .client
                    .verify_with_status_check(&request, &response)
                    .await
                {
                    Err(EvidenceClientError::Verification(VerificationError::Time)) => {
                        return Err(time_failure(&self.operation, response.body(), received))
                    }
                    checked => checked,
                }
            }
            Err(error) => Err(error),
        };
        let output = match answer {
            Ok(verified) => {
                let assertion = verified.evidence();
                let [fact] = assertion.supported_values.as_slice() else {
                    return Err(Error::Invalid);
                };
                let PublicValue::Boolean(answer) = fact.value else {
                    return Err(Error::Invalid);
                };
                let now = Utc::now();
                let until = usable_until(
                    &self.operation,
                    now,
                    assertion
                        .observed_at
                        .parse()
                        .map_err(|_invalid_observation_time| Error::Invalid)?,
                    assertion
                        .valid_until
                        .parse()
                        .map_err(|_invalid_expiry_time| Error::Invalid)?,
                    c.selection.maximum_age_seconds.get(),
                    c.freshness_seconds.get(),
                )?;
                evidence["assertionDigest"] = json!(digest(assertion)?);
                json!({"status":"verified","answer":answer,"verifiedAt":now,"usableUntil":until})
            }
            // Only the registered Evidence problem is conclusive here. A
            // generic 422, denial, timeout or verification refusal never is.
            Err(EvidenceClientError::NotAvailable { .. }) => json!({"status":"not-established"}),
            // The owner may have changed its key before the operator activated
            // it here. No other verification failure can be repaired that way.
            Err(EvidenceClientError::Verification(VerificationError::Key)) => {
                tracing::warn!(
                    operation = self.operation,
                    "an answer was refused because this installation does not trust its \
                         signing key; check the pinned and the revoked keys"
                );
                return Ok(Observation::UntrustedKey);
            }
            Err(error) => return Err(failure(error)),
        };
        evidence["resultDigest"] = json!(digest(&output)?);
        Ok(Observation::Confirmed {
            output,
            evidence,
            completed_at: None,
        })
    }
}
