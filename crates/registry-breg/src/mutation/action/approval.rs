// SPDX-License-Identifier: Apache-2.0
//! Bind the reviewed snapshot to the authorized record. The result is read
//! outside the SQL transaction and the binding is reconstructed under lock.

use super::*;
use crate::contract::SystemValueSource;
use crate::review_integration::AcceptedReviewEvidence;
use registry_review_protocol::{
    canonical_bytes, submission_digest, timed_submission_digest, ContentDigest, HumanIdentity,
    PolicyBinding, ReviewCreateRequest, ReviewRequestAccepted, SubjectBinding, SubmissionDigest,
    TimedReviewCreateRequest,
};
use std::borrow::Cow;

mod answers;

pub(super) fn materialize<'a>(
    effects: &'a [CompiledPlanEffect],
    bases: &BTreeMap<String, CurrentRow>,
    claims: &ActionClaimContext,
    inputs: &ActionInputs,
    now: time::OffsetDateTime,
) -> Result<Cow<'a, [CompiledPlanEffect]>, MutationError> {
    let mut resolved = Cow::Borrowed(effects);
    for (index, effect) in effects.iter().enumerate() {
        for (slot, mutation) in effect.mutations.iter().enumerate() {
            let CompiledPlanMutation::Set { field, value } = mutation else {
                continue;
            };
            let value = match value {
                CompiledPlanValue::FromSystem { source } => {
                    let row = bases
                        .get(&effect.id)
                        .ok_or(MutationError::PreconditionFailed)?;
                    let value = system_value(*source, field, row, claims, now)?;
                    CompiledPlanValue::Literal { value }
                }
                CompiledPlanValue::FromInputOrClear { input } => {
                    if !inputs.contains_key(input) {
                        resolved.to_mut()[index].mutations[slot] = CompiledPlanMutation::Clear {
                            field: field.clone(),
                        };
                        continue;
                    }
                    CompiledPlanValue::FromInput {
                        input: input.clone(),
                    }
                }
                _ => continue,
            };
            resolved.to_mut()[index].mutations[slot] = CompiledPlanMutation::Set {
                field: field.clone(),
                value,
            };
        }
    }
    Ok(resolved)
}

fn system_value(
    source: SystemValueSource,
    field: &str,
    row: &CurrentRow,
    claims: &ActionClaimContext,
    now: time::OffsetDateTime,
) -> Result<Value, MutationError> {
    let human = || {
        claims
            .human_identity()
            .filter(|identity| identity.check().is_ok())
            .ok_or(MutationError::PreconditionFailed)
    };
    Ok(match source {
        SystemValueSource::PreviousRevision => Value::from(row.record_revision),
        SystemValueSource::RequestTime => {
            if row.data.get(field).is_some_and(|value| !value.is_null()) {
                return Err(MutationError::PreconditionFailed);
            }
            // PostgreSQL stores microseconds. The value in the submitted
            // projection must equal the one a later read observes.
            let now = now
                .replace_nanosecond(now.microsecond() * 1000)
                .map_err(|_| MutationError::Unavailable)?;
            Value::String(
                now.format(&time::format_description::well_known::Rfc3339)
                    .map_err(|_| MutationError::Unavailable)?,
            )
        }
        SystemValueSource::HumanIssuer => Value::String(human()?.issuer.clone()),
        SystemValueSource::HumanPrincipalClaim => Value::String(human()?.principal_claim.clone()),
        SystemValueSource::HumanSubject => Value::String(human()?.subject.clone()),
    })
}

#[derive(Eq, PartialEq)]
pub(super) struct ExpectedApproval {
    authority: String,
    accepted: ReviewRequestAccepted,
    result_id: Uuid,
    expires_after_seconds: Option<u32>,
    result_form: Option<Value>,
}

/// Keep the original typed envelope in the digest. A timed request and its
/// inner request have different identities, even for the same subject.
fn submission(
    bytes: &[u8],
    producer: &str,
    namespace: &str,
) -> Result<(ReviewCreateRequest, SubmissionDigest, Option<u32>), MutationError> {
    let raw = registry_platform_canonical_json::parse_json_strict(bytes)
        .map_err(|_| MutationError::InvalidRequest)?;
    if raw.get("request").is_some() {
        let timed: TimedReviewCreateRequest =
            serde_json::from_value(raw.clone()).map_err(|_| MutationError::InvalidRequest)?;
        if serde_json::to_value(&timed).map_err(|_| MutationError::InvalidRequest)? != raw {
            return Err(MutationError::InvalidRequest);
        }
        let digest = timed_submission_digest(producer, namespace, &timed)
            .map_err(|_| MutationError::InvalidRequest)?;
        Ok((timed.request, digest, Some(timed.expires_after_seconds)))
    } else {
        let request: ReviewCreateRequest =
            serde_json::from_value(raw.clone()).map_err(|_| MutationError::InvalidRequest)?;
        if serde_json::to_value(&request).map_err(|_| MutationError::InvalidRequest)? != raw {
            return Err(MutationError::InvalidRequest);
        }
        let digest = submission_digest(producer, namespace, &request)
            .map_err(|_| MutationError::InvalidRequest)?;
        Ok((request, digest, None))
    }
}

pub(super) struct Decision {
    pub(super) expected: ExpectedApproval,
    pub(super) evidence: Option<AcceptedReviewEvidence>,
}

impl Decision {
    pub(super) fn verify_fresh(&self) -> Result<(), MutationError> {
        if self.evidence.as_ref().is_some_and(|evidence| {
            evidence.result_id() == self.expected.result_id
                && evidence.fresh_at(&chrono::Utc::now().to_rfc3339())
        }) {
            Ok(())
        } else {
            Err(MutationError::PreconditionFailed)
        }
    }
}

impl MutationTransaction {
    /// Called only after releasing the preflight connection.
    pub(crate) async fn acquire_action_approval(
        &self,
        prepared: &mut PreparedEvidenceAction,
    ) -> Result<(), MutationError> {
        let Some(decision) = &mut prepared.approval else {
            return Ok(());
        };
        let authorities = self
            .review_authorities
            .as_deref()
            .ok_or(MutationError::Unavailable)?;
        let expected = &decision.expected;
        decision.evidence = Some(
            authorities
                .approved_action_evidence(
                    &expected.authority,
                    &expected.accepted,
                    expected.expires_after_seconds,
                    expected.result_form.as_ref(),
                )
                .await?,
        );
        decision.verify_fresh()
    }

    pub(super) fn expected_approval(
        &self,
        registry: &CompiledRegistry,
        action: &CompiledAction,
        inputs: &ActionInputs,
        bases: &BTreeMap<String, CurrentRow>,
    ) -> Result<Option<ExpectedApproval>, MutationError> {
        let Some(guard) = action.approval.as_ref() else {
            return Ok(None);
        };
        let (producer, _) = self
            .review_authorities
            .as_deref()
            .and_then(|registry| registry.submission_binding(&guard.authority))
            .ok_or(MutationError::Unavailable)?;
        let effect = action.effects.iter().find(|effect| matches!(
            &effect.target.binding, CompiledPlanTargetBinding::Existing {input} if input == &guard.target))
            .ok_or(MutationError::Unavailable)?;
        let row = bases
            .get(&effect.id)
            .ok_or(MutationError::PreconditionFailed)?;
        let entity = registry
            .entities()
            .get(&effect.target.entity_id)
            .ok_or(MutationError::Unavailable)?;
        let input = |id: &str| {
            inputs
                .get(id)
                .and_then(Value::as_str)
                .ok_or(MutationError::InvalidRequest)
        };
        let uuid =
            |id: &str| Uuid::parse_str(input(id)?).map_err(|_| MutationError::InvalidRequest);
        if uuid(&guard.target)? != row.record_uuid {
            return Err(MutationError::PreconditionFailed);
        }
        let (request, submission_digest, expires_after_seconds) = submission(
            input(&guard.submission)?.as_bytes(),
            producer,
            registry.registry_id(),
        )?;
        let policy = PolicyBinding {
            id: guard.policy.id.clone(),
            version: guard
                .policy
                .version
                .clone()
                .ok_or(MutationError::Unavailable)?,
            digest: ContentDigest::parse(
                guard
                    .policy
                    .digest
                    .as_ref()
                    .ok_or(MutationError::Unavailable)?
                    .as_str(),
            )
            .map_err(|_| MutationError::Unavailable)?,
        };
        let field = |id: &str| {
            row.data
                .get(id)
                .and_then(Value::as_str)
                .ok_or(MutationError::PreconditionFailed)
        };
        let initiator = HumanIdentity {
            issuer: field(&guard.initiator.issuer)?.to_owned(),
            principal_claim: field(&guard.initiator.principal_claim)?.to_owned(),
            subject: field(&guard.initiator.subject)?.to_owned(),
        };
        let first = chrono::DateTime::parse_from_rfc3339(field(&guard.first_submitted_at)?)
            .map_err(|_| MutationError::PreconditionFailed)?
            .to_utc();
        let mut document =
            serde_json::json!({"recordId":row.record_uuid,"revision":row.record_revision});
        let mut snapshot = serde_json::json!({});
        for id in &guard.subject_fields {
            let name = entity
                .api_field_name(id)
                .ok_or(MutationError::Unavailable)?;
            let value = row
                .data
                .get(id)
                .filter(|v| !v.is_null())
                .ok_or(MutationError::PreconditionFailed)?;
            document[name] = value.clone();
            if guard.context_fields.contains(id) {
                snapshot[name] = value.clone();
            }
        }
        for id in &guard.context_inputs {
            let item = action
                .inputs
                .iter()
                .find(|item| item.id == *id)
                .ok_or(MutationError::Unavailable)?;
            snapshot[&item.api_name] = inputs
                .get(id)
                .cloned()
                .ok_or(MutationError::PreconditionFailed)?;
        }
        let subject = SubjectBinding {
            source: registry.registry_id().to_owned(),
            subject_type: entity.id.clone(),
            id: row.record_uuid.to_string(),
            version: row.record_revision.to_string(),
            digest: ContentDigest::for_bytes(
                &canonical_bytes(&document).map_err(|_| MutationError::PreconditionFailed)?,
            ),
        };
        if request.policy.version.is_none()
            || !request.policy.matches(&policy)
            || request.subject != subject
            || !answers::matches(&request.context, &snapshot, &guard.required_answers)
            || request.initiator.as_ref() != Some(&initiator)
            || request.first_submitted_at != Some(first)
        {
            return Err(MutationError::PreconditionFailed);
        }
        let result_form = if guard.result_fields.is_empty() && guard.result_files.is_empty() {
            None
        } else {
            let mut form = serde_json::Map::new();
            let mut documents = BTreeSet::new();
            for id in guard.result_fields.iter().chain(&guard.result_files) {
                let item = action
                    .inputs
                    .iter()
                    .find(|f| f.id == *id)
                    .ok_or(MutationError::Unavailable)?;
                let value = inputs
                    .get(id)
                    .filter(|v| !v.is_null())
                    .ok_or(MutationError::InvalidRequest)?;
                let expected = if guard.result_files.contains(id) {
                    let bytes = value
                        .as_str()
                        .ok_or(MutationError::InvalidRequest)?
                        .as_bytes();
                    if bytes.len() > registry_review_protocol::MAXIMUM_RESULT_BYTES {
                        return Err(MutationError::InvalidRequest);
                    }
                    let files = registry_platform_canonical_json::parse_json_strict(bytes)
                        .map_err(|_| MutationError::InvalidRequest)?;
                    if canonical_bytes(&files).map_err(|_| MutationError::InvalidRequest)? != bytes
                        || !answers::valid_file_set(&files, &mut documents)
                    {
                        return Err(MutationError::PreconditionFailed);
                    }
                    files
                } else {
                    value.clone()
                };
                if form.insert(item.api_name.clone(), expected).is_some() {
                    return Err(MutationError::Unavailable);
                }
            }
            if canonical_bytes(&form)
                .map_err(|_| MutationError::InvalidRequest)?
                .len()
                > registry_review_protocol::MAXIMUM_RESULT_BYTES
            {
                return Err(MutationError::InvalidRequest);
            }
            Some(Value::Object(form))
        };
        let accepted = ReviewRequestAccepted {
            request_id: uuid(&guard.request)?,
            submission_digest,
            subject,
            policy,
        };
        Ok(Some(ExpectedApproval {
            result_form,
            authority: guard.authority.clone(),
            accepted,
            result_id: uuid(&guard.result)?,
            expires_after_seconds,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn the_original_envelope_and_interval_determine_approval_identity() {
        let original = json!({
            "policy": {"id": "check", "version": "1", "digest": ContentDigest::for_bytes(b"check")},
            "subject": {"source": "source", "type": "item", "id": "one", "version": "9", "digest": ContentDigest::for_bytes(b"item")},
            "requesterReference": "case-4",
            "initiator": {"issuer": "https://issuer.example.test", "principalClaim": "sub", "subject": "clerk"},
            "context": {"mode": "submitted", "snapshot": {"field":"value"}}
        });
        let parse =
            |body: &Value| submission(&serde_json::to_vec(body).unwrap(), "sender", "source");
        let (plain, direct, interval) = parse(&original).unwrap();
        assert_eq!(interval, None);
        let mut wrapper = json!({"request":original, "expiresAfterSeconds": 600});
        let (request, timed, interval) = parse(&wrapper).unwrap();
        assert_eq!(plain, request);
        assert_eq!(interval, Some(600));
        assert_ne!(direct, timed);
        wrapper["expiresAfterSeconds"] = json!(601);
        assert_ne!(parse(&wrapper).unwrap().1, timed);
        wrapper["expiresAfterSeconds"] = json!(0);
        assert!(parse(&wrapper).is_err());
        wrapper["expiresAfterSeconds"] = json!(600);
        wrapper["dueAt"] = json!("2028-01-02T00:00:00Z");
        assert!(parse(&wrapper).is_err());
        assert!(submission(br#"{"request":{},"request":{}}"#, "sender", "source").is_err());
    }
}
