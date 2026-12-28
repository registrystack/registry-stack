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
mod groups;

// The envelope may carry restricted form and file values. An Action caller
// gets the same refusal for a bad representation and an invalid binding.
fn invalid_envelope_json(_may_quote_submission: serde_json::Error) -> MutationError {
    MutationError::InvalidRequest
}

fn invalid_approval_input(
    _invalid_binding: registry_review_protocol::ProtocolError,
) -> MutationError {
    MutationError::InvalidRequest
}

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
                .map_err(|_unsupported_clock_precision| MutationError::Unavailable)?;
            Value::String(
                now.format(&time::format_description::well_known::Rfc3339)
                    .map_err(|_unsupported_clock_range| MutationError::Unavailable)?,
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
    membership: Vec<groups::Membership>,
}

/// ReviewWork permits an omitted first round. BReg reads can spell the
/// same UTC instant with a numeric offset. Compare these two fields losslessly
/// and require every other member to round-trip exactly. Neither the wire
/// submission nor the typed envelope used for the digest is rewritten.
fn check_envelope(raw: &Value, mut serialized: Value, request: &str) -> Result<(), MutationError> {
    let work = format!("{request}/work");
    if let (Some(given), Some(typed)) = (
        raw.pointer(&work).and_then(Value::as_object),
        serialized.pointer_mut(&work).and_then(Value::as_object_mut),
    ) {
        if !given.contains_key("round") && typed.get("round").and_then(Value::as_u64) == Some(1) {
            typed.remove("round");
        }
    }
    if *raw == serialized {
        return Ok(());
    }
    let filed_at = format!("{request}/firstSubmittedAt");
    let wire = raw
        .pointer(&filed_at)
        .and_then(Value::as_str)
        .ok_or(MutationError::InvalidRequest)?;
    // Chrono truncates digits beyond nanoseconds. Do not equate distinct instants.
    if wire
        .split_once('.')
        .is_some_and(|(_, tail)| tail.bytes().take_while(u8::is_ascii_digit).count() > 9)
    {
        return Err(MutationError::InvalidRequest);
    }
    let instant = chrono::DateTime::parse_from_rfc3339(wire)
        .map_err(|_invalid_filing_time| MutationError::InvalidRequest)?
        .to_utc();
    let field = serialized
        .pointer_mut(&filed_at)
        .ok_or(MutationError::InvalidRequest)?;
    if *field != serde_json::to_value(instant).map_err(invalid_envelope_json)? {
        return Err(MutationError::InvalidRequest);
    }
    *field = Value::String(wire.to_owned());
    if *raw != serialized {
        return Err(MutationError::InvalidRequest);
    }
    Ok(())
}

/// Keep the original typed envelope in the digest. A timed request and its
/// inner request have different identities, even for the same subject.
fn submission(
    bytes: &[u8],
    producer: &str,
    namespace: &str,
    grouped: bool,
) -> Result<(ReviewCreateRequest, SubmissionDigest, Option<u32>), MutationError> {
    let raw = registry_platform_canonical_json::parse_json_strict(bytes)
        .map_err(|_| MutationError::InvalidRequest)?;
    if grouped || raw.get("workId").is_some() {
        use registry_review_protocol::{
            work_submission_digest, ReviewContext, ReviewGroupSnapshot, ReviewWorkSubmission,
        };
        let work: ReviewWorkSubmission =
            serde_json::from_value(raw.clone()).map_err(|_| MutationError::InvalidRequest)?;
        check_envelope(
            &raw,
            serde_json::to_value(&work).map_err(|_| MutationError::InvalidRequest)?,
            "/request/firstSubmittedAt",
        )?;
        let ReviewContext::Submitted { snapshot } = &work.request.context else {
            return Err(MutationError::InvalidRequest);
        };
        match (grouped, ReviewGroupSnapshot::read(snapshot)) {
            // A well-formed submission with a missing or duplicated proof
            // fails the same guard as any other unsatisfied approval.
            (true, Err(_)) => return Err(MutationError::PreconditionFailed),
            (false, Ok(_)) => return Err(MutationError::InvalidRequest),
            _ => {}
        }
        let digest = work_submission_digest(producer, namespace, &work)
            .map_err(|_| MutationError::InvalidRequest)?;
        Ok((work.request, digest, work.expires_after_seconds))
    } else if raw.get("request").is_some() {
        let timed: TimedReviewCreateRequest =
            serde_json::from_value(raw.clone()).map_err(invalid_envelope_json)?;
        check_envelope(
            &raw,
            serde_json::to_value(&timed).map_err(invalid_envelope_json)?,
            "/request",
        )?;
        let digest =
            timed_submission_digest(producer, namespace, &timed).map_err(invalid_approval_input)?;
        Ok((timed.request, digest, Some(timed.expires_after_seconds)))
    } else {
        let request: ReviewCreateRequest =
            serde_json::from_value(raw.clone()).map_err(invalid_envelope_json)?;
        check_envelope(
            &raw,
            serde_json::to_value(&request).map_err(invalid_envelope_json)?,
            "",
        )?;
        let digest =
            submission_digest(producer, namespace, &request).map_err(invalid_approval_input)?;
        Ok((request, digest, None))
    }
}

/// Decode an Action input exactly once. A second spelling, repeated document
/// version or non-canonical encoding cannot identify another approved set.
fn file_input(
    value: &Value,
    limit: usize,
    seen: &mut BTreeSet<(Uuid, Uuid)>,
) -> Result<Value, MutationError> {
    let bytes = value
        .as_str()
        .ok_or(MutationError::InvalidRequest)?
        .as_bytes();
    if bytes.len() > limit {
        return Err(MutationError::InvalidRequest);
    }
    let files = registry_platform_canonical_json::parse_json_strict(bytes)
        .map_err(|_may_quote_file_reference| MutationError::InvalidRequest)?;
    if canonical_bytes(&files).map_err(invalid_approval_input)? != bytes
        || !answers::valid_file_set(&files, seen)
    {
        return Err(MutationError::PreconditionFailed);
    }
    Ok(files)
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

fn approved_display(
    request: &ReviewCreateRequest,
    expected: &Value,
    required: &std::collections::BTreeSet<String>,
) -> bool {
    // Compare the authenticated display to the locked row without rewriting
    // the signed submission or discarding its predecessor from the digest.
    if let Ok(formal) = registry_review_protocol::ReviewReturnSnapshot::read(request) {
        return required.is_empty() && formal.display == *expected;
    }
    answers::matches(&request.context, expected, required)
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
        let uuid = |id: &str| {
            Uuid::parse_str(input(id)?).map_err(|_invalid_target_id| MutationError::InvalidRequest)
        };
        if uuid(&guard.target)? != row.record_uuid {
            return Err(MutationError::PreconditionFailed);
        }
        let (request, submission_digest, expires_after_seconds) = submission(
            input(&guard.submission)?.as_bytes(),
            producer,
            registry.registry_id(),
            !guard.answer_groups.is_empty(),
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
            .map_err(|_invalid_compiled_digest| MutationError::Unavailable)?,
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
            .map_err(|_invalid_stored_filing_time| MutationError::PreconditionFailed)?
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
        let mut documents = BTreeSet::new();
        for id in guard.context_inputs.iter().chain(&guard.context_files) {
            let item = action
                .inputs
                .iter()
                .find(|item| item.id == *id)
                .ok_or(MutationError::Unavailable)?;
            let value = inputs.get(id).ok_or(MutationError::PreconditionFailed)?;
            snapshot[&item.api_name] = if guard.context_files.contains(id) {
                if guard.required_answers.is_empty() {
                    return Err(MutationError::PreconditionFailed);
                }
                file_input(
                    value,
                    registry_review_protocol::MAXIMUM_CONTEXT_BYTES,
                    &mut documents,
                )?
            } else if matches!(value, Value::Bool(_) | Value::Number(_) | Value::String(_)) {
                value.clone()
            } else {
                return Err(MutationError::PreconditionFailed);
            };
        }
        let subject = SubjectBinding {
            source: registry.registry_id().to_owned(),
            subject_type: entity.id.clone(),
            id: row.record_uuid.to_string(),
            version: row.record_revision.to_string(),
            digest: ContentDigest::for_bytes(
                &canonical_bytes(&document)
                    .map_err(|_uncanonicalizable_subject| MutationError::PreconditionFailed)?,
            ),
        };
        if request.policy.version.is_none()
            || !request.policy.matches(&policy)
            || request.subject != subject
            || request.initiator.as_ref() != Some(&initiator)
            || request.first_submitted_at != Some(first)
        {
            return Err(MutationError::PreconditionFailed);
        }
        let membership = if guard.answer_groups.is_empty() {
            if !approved_display(&request, &snapshot, &guard.required_answers) {
                return Err(MutationError::PreconditionFailed);
            }
            Vec::new()
        } else {
            groups::members(
                &request.context,
                &snapshot,
                &policy,
                &guard.required_answers,
                &guard.answer_groups,
            )?
        };
        let result_form = if guard.result_fields.is_empty() && guard.result_files.is_empty() {
            None
        } else {
            let mut form = serde_json::Map::new();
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
                    file_input(
                        value,
                        registry_review_protocol::MAXIMUM_RESULT_BYTES,
                        &mut documents,
                    )?
                } else {
                    value.clone()
                };
                if form.insert(item.api_name.clone(), expected).is_some() {
                    return Err(MutationError::Unavailable);
                }
            }
            if canonical_bytes(&form)
                .map_err(invalid_approval_input)?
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
            membership,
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

    fn approval_request() -> Value {
        json!({
            "policy": {"id": "check", "version": "1", "digest": ContentDigest::for_bytes(b"check")},
            "subject": {"source": "source", "type": "item", "id": "one", "version": "9", "digest": ContentDigest::for_bytes(b"item")},
            "requesterReference": "case-4",
            "initiator": {"issuer": "https://issuer.example.test", "principalClaim": "sub", "subject": "clerk"},
            "context": {"mode": "submitted", "snapshot": {"field":"value"}}
        })
    }

    #[test]
    fn omitted_work_round_matches_only_the_first_approval() {
        for timed in [false, true] {
            let envelope = |request: &Value| {
                if timed {
                    json!({"request": request, "expiresAfterSeconds": 600})
                } else {
                    request.clone()
                }
            };
            let parse = |request: &Value| {
                let bytes = serde_json::to_vec(&envelope(request)).unwrap();
                submission(&bytes, "sender", "source", false)
            };
            let mut request = approval_request();
            request["work"] = json!({"procedure": "filing", "step": "review"});
            for timestamp in [None, Some("2026-01-05T09:00:00.123400+01:00")] {
                if let Some(value) = timestamp {
                    request["firstSubmittedAt"] = json!(value);
                }
                let mut numbered = request.clone();
                numbered["work"]["round"] = json!(1);
                let first = parse(&numbered).unwrap();
                assert_eq!(parse(&request).unwrap(), first);
                numbered["work"]["round"] = json!(2);
                assert_ne!(parse(&numbered).unwrap().1, first.1);
                assert!(check_envelope(
                    &envelope(&request),
                    envelope(&numbered),
                    if timed { "/request" } else { "" },
                )
                .is_err());
                for bad in [Value::Null, json!(0), json!("1")] {
                    numbered["work"]["round"] = bad;
                    assert!(parse(&numbered).is_err());
                }
            }
        }
    }

    #[test]
    fn the_original_envelope_and_interval_determine_approval_identity() {
        let original = approval_request();
        let parse = |body: &Value| {
            submission(
                &serde_json::to_vec(body).unwrap(),
                "sender",
                "source",
                false,
            )
        };
        let filed = |timestamp: &str| {
            let mut request = original.clone();
            request["firstSubmittedAt"] = json!(timestamp);
            request
        };
        let timed = |body: Value| json!({"request":body, "expiresAfterSeconds":600});
        let canonical = filed("2026-01-05T08:00:00.123400Z");
        let later = filed("2026-01-05T08:00:00.123401Z");
        for wire in [
            "2026-01-05T08:00:00.123400+00:00",
            "2026-01-05T09:00:00.1234+01:00",
            "2026-01-05T05:30:00.123400000-02:30",
        ] {
            let equivalent = filed(wire);
            assert_eq!(parse(&equivalent).unwrap(), parse(&canonical).unwrap());
            assert_eq!(
                parse(&timed(equivalent)).unwrap(),
                parse(&timed(canonical.clone())).unwrap()
            );
        }
        assert_ne!(parse(&later).unwrap().1, parse(&canonical).unwrap().1);
        for bad in [
            "2026-01-05T08:00:00.1234000001Z",
            "2026-01-05T08:00:00",
            "2026-01-05T08:00:00+25:00",
        ] {
            assert!(parse(&filed(bad)).is_err());
            assert!(parse(&timed(filed(bad))).is_err());
        }
        let mut changed = filed("2026-01-05T08:00:00.123400+00:00");
        changed["initiator"] = Value::Null;
        assert!(parse(&changed).is_err());
        let mut changed = original.clone();
        changed["firstSubmittedAt"] = Value::Null;
        assert!(parse(&changed).is_err());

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
        assert!(submission(br#"{"request":{},"request":{}}"#, "sender", "source", false).is_err());
    }

    #[test]
    fn a_formal_review_compares_the_authenticated_display_and_keeps_the_original_digest() {
        let wire = json!({
            "workId":Uuid::from_u128(88),
            "request":{
                "subject":{"source":"source","type":"item","id":"one","version":"9","digest":ContentDigest::for_bytes(b"item")},
                "policy":{"id":"decide","version":"2","digest":ContentDigest::for_bytes(b"decision")},"requesterReference":"file",
                "work":{"procedure":"checks","step":"decide","round":1},
                "firstSubmittedAt":"2026-01-05T09:00:00+01:00",
                "initiator":{"issuer":"https://issuer.example.test","principalClaim":"sub","subject":"clerk"},
                "context":{"mode":"submitted","snapshot":{"display":{"label":"file"},"returnReview":{"version":1}}}
            }
        });
        let (request, original, _) = submission(
            &serde_json::to_vec(&wire).unwrap(),
            "sender",
            "source",
            false,
        )
        .unwrap();
        let fields = json!({"label":"file"});
        assert!(approved_display(&request, &fields, &BTreeSet::new()));
        assert!(!approved_display(
            &request,
            &json!({"label":"changed"}),
            &BTreeSet::new()
        ));
        assert!(!approved_display(
            &request,
            &fields,
            &BTreeSet::from(["inspection".into()])
        ));
        let mut plain = wire.clone();
        plain["request"]["context"]["snapshot"] = fields;
        assert_ne!(
            original,
            submission(
                &serde_json::to_vec(&plain).unwrap(),
                "sender",
                "source",
                false
            )
            .unwrap()
            .1
        );
    }

    #[test]
    fn grouped_approval_preserves_the_whole_work_submission() {
        use registry_review_protocol::{work_submission_digest, ReviewWorkSubmission};
        let policy =
            json!({"id":"decide","version":"2","digest":ContentDigest::for_bytes(b"decision")});
        let mut original = json!({
            "workId":Uuid::from_u128(88),
            "request":{
                "subject":{"source":"source","type":"item","id":"one","version":"9","digest":ContentDigest::for_bytes(b"item")},
                "policy":policy,"requesterReference":"file",
                "work":{"procedure":"checks","step":"decide","round":1},
                "firstSubmittedAt":"2026-01-05T09:00:00+01:00",
                "initiator":{"issuer":"https://issuer.example.test","principalClaim":"sub","subject":"clerk"},
                "context":{"mode":"submitted","snapshot":{
                    "display":{"label":"file"},"decisionPolicy":policy,"work":{"type":"decision","answers":{
                        "documents":{"entries":[{"proof":{"workId":Uuid::from_u128(1),"round":1,
                            "requestId":Uuid::from_u128(2),"resultId":Uuid::from_u128(3),
                            "submissionDigest":SubmissionDigest::for_bytes(b"answer")}}]}
                    }}
                }}
            }
        });
        let parse = |value: &Value| {
            submission(
                &serde_json::to_vec(value).unwrap(),
                "sender",
                "source",
                true,
            )
        };
        assert!(submission(
            &serde_json::to_vec(&original).unwrap(),
            "sender",
            "source",
            false
        )
        .is_err());
        let mut single = original.clone();
        single["request"]["context"]["snapshot"] = json!({"label":"file"});
        let single_wire: ReviewWorkSubmission = serde_json::from_value(single.clone()).unwrap();
        let (_, single_digest, _) = submission(
            &serde_json::to_vec(&single).unwrap(),
            "sender",
            "source",
            false,
        )
        .expect("an ordinary decision may also bind one independent work ID");
        assert_eq!(
            single_digest,
            work_submission_digest("sender", "source", &single_wire).unwrap()
        );
        assert!(parse(&single).is_err());
        assert!(parse(&original["request"]).is_err());
        assert!(parse(&json!({"request":original["request"], "expiresAfterSeconds":60})).is_err());
        let work: ReviewWorkSubmission = serde_json::from_value(original.clone()).unwrap();
        let digest = work_submission_digest("sender", "source", &work).unwrap();
        let (request, received, duration) = parse(&original).unwrap();
        assert_eq!(request, work.request);
        assert_eq!(duration, None);
        assert_eq!(digest, received);
        for (path, value) in [
            ("/workId", json!(Uuid::from_u128(89))),
            ("/request/work/step", json!("decide_later")),
            (
                "/request/context/snapshot/work/answers/documents/entries/0/proof/submissionDigest",
                json!(SubmissionDigest::for_bytes(b"replacement")),
            ),
        ] {
            let mut changed = original.clone();
            *changed.pointer_mut(path).unwrap() = value;
            assert_ne!(parse(&changed).unwrap().1, digest);
        }
        original["expiresAfterSeconds"] = json!(60);
        let (_, timed, duration) = parse(&original).unwrap();
        assert_eq!(duration, Some(60));
        assert_ne!(timed, digest);
        original["request"]["firstSubmittedAt"] = json!("2026-01-05T09:00:00.0000000001+01:00");
        assert!(parse(&original).is_err());
    }

    #[test]
    fn display_files_require_exact_canonical_typed_facts_and_answer_roles() {
        let file = || {
            json!({"documentId":Uuid::new_v4(),"versionId":Uuid::new_v4(),
            "digest":ContentDigest::for_bytes(b"report"),"mediaType":"application/pdf","byteSize":6})
        };
        let (a, b) = (file(), file());
        let pair = json!([a, b]);
        let encode = |value: &Value| {
            Value::String(String::from_utf8(canonical_bytes(value).unwrap()).unwrap())
        };
        let parse = |value: &Value| {
            file_input(
                value,
                registry_review_protocol::MAXIMUM_CONTEXT_BYTES,
                &mut BTreeSet::new(),
            )
        };
        assert_eq!(parse(&encode(&a)).unwrap(), a);
        assert_eq!(parse(&encode(&pair)).unwrap(), pair);
        assert!(parse(&pair).is_err());
        assert!(parse(&encode(&json!([a, a]))).is_err());
        assert!(parse(&json!(format!(" {} ", encode(&a).as_str().unwrap()))).is_err());
        assert!(parse(&json!(r#"{"digest":"abc","digest":"def"}"#)).is_err());
        let mut seen = BTreeSet::new();
        file_input(&encode(&a), 65536, &mut seen).unwrap();
        assert!(file_input(&encode(&pair), 65536, &mut seen).is_err());
        let reference = json!({"requestId":Uuid::new_v4(),"resultId":Uuid::new_v4(),
                             "submissionDigest":SubmissionDigest::for_bytes(b"inspection")});
        let display = json!({"siteReport":pair});
        let context = registry_review_protocol::ReviewContext::Submitted {
            snapshot: json!({"display":display,"answers":{"inspection":reference}}),
        };
        let roles = BTreeSet::from(["inspection".into()]);
        assert!(answers::matches(&context, &display, &roles));
        assert!(!answers::matches(&context, &display, &BTreeSet::new()));
        for wrong in [json!([b, a]), json!([a]), a.clone(), encode(&pair)] {
            assert!(!answers::matches(
                &context,
                &json!({"siteReport":wrong}),
                &roles
            ));
        }
        for (name, value) in [
            ("documentId", json!(Uuid::new_v4())),
            ("versionId", json!(Uuid::new_v4())),
            ("digest", json!(ContentDigest::for_bytes(b"another"))),
            ("mediaType", json!("text/plain")),
            ("byteSize", json!(9)),
        ] {
            let mut changed = display.clone();
            changed["siteReport"][0][name] = value;
            assert!(!answers::matches(&context, &changed, &roles));
        }
    }
}
