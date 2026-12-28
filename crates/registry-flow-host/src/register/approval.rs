// SPDX-License-Identifier: Apache-2.0
//! Reconstruct the complete reviewed display and its supporting answers from
//! the selected producers. BReg independently checks the live result and
//! reconstructs the binding from the locked row before it can commit.
use super::*;
use crate::human::Body;
use registry_flow_core::{export::Cardinality, Settlement};
use registry_review_protocol::{
    PolicyBinding, ReviewAcceptance, ReviewContext, ReviewGroupSnapshot, ReviewGroupWork,
    ReviewResultStatus, TimedReviewResult,
};

/// Derived only from the selected decision export. Never a second authored
/// mapping or a request to discover answers by policy.
pub(super) struct Group {
    answers: BTreeSet<String>,
    each: BTreeMap<String, Relationship>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Relationship {
    relationship: LocalId,
    maximum_items: u32,
}

impl Group {
    fn verify(&self, body: &Body, result: &TimedReviewResult, display: &Value) -> Result<()> {
        let Body::Work(work) = body else {
            return Err(Error::Invalid);
        };
        let ReviewContext::Submitted { snapshot } = &work.request.context else {
            return Err(Error::Invalid);
        };
        // The protocol checks canonical member order, unique proofs, positive
        // revisions and singleton cardinality. BReg checks live membership.
        let group = ReviewGroupSnapshot::read(snapshot).map_err(crate::invalid_review)?;
        let ReviewGroupWork::Decision { answers } = group.work else {
            return Err(Error::Invalid);
        };
        require(
            group.decision_policy == result.policy
                && &group.display == display
                && answers.keys().eq(&self.answers),
        )?;
        for (role, bound) in answers {
            match (self.each.get(&role), bound.relationship) {
                (None, None) => {}
                (Some(path), Some(name)) => require(
                    path.relationship.as_str() == name
                        && bound.entries.len() <= path.maximum_items as usize,
                )?,
                _ => return Err(Error::Invalid),
            }
            for entry in bound.entries {
                let proof = entry.proof;
                require(
                    proof.work_id != work.work_id
                        && proof.request_id != result.request_id
                        && proof.result_id != result.result_id
                        && proof.submission_digest != result.submission_digest,
                )?;
            }
        }
        Ok(())
    }
}

impl Approval {
    pub(super) fn group(&self, decision: &Operation, action: &Operation) -> Result<Option<Group>> {
        require(
            decision.activity == Activity::RequestDecision
                && decision.settings.get("policy").map(String::as_str)
                    == Some(self.policy.id.as_str())
                && decision.settings.get("version").map(String::as_str)
                    == Some(self.policy.version.as_str()),
        )?;
        let Some(native) = &decision.native else {
            return Ok(None);
        };
        let Some(roles) = &native.answer_roles else {
            return Ok(None);
        };
        require(
            native.revision == self.policy.digest
                && decision.recovery.settlement == Some(Settlement::ByKey)
                && action.recovery.settlement == Some(Settlement::ByKey)
                && self.answers.is_empty()
                && action.requires.iter().all(|proof| {
                    [&self.subject, &self.receipt].iter().any(|key| {
                        action
                            .origins
                            .get(key.as_str())
                            .is_some_and(|origin| origin.group == proof.group)
                    })
                }),
        )?;
        let mut each = BTreeMap::new();
        for (name, role) in roles {
            match (role.cardinality, &role.relationship, &role.maximum_items) {
                (Cardinality::One, None, None) => {}
                (Cardinality::Each, Some(path), Some(limit)) => {
                    each.insert(
                        name.clone(),
                        Relationship {
                            relationship: path.clone(),
                            maximum_items: limit.get(),
                        },
                    );
                }
                _ => return Err(Error::Incompatible),
            }
        }
        // BReg selects the grouped work contract only for a nonempty answerGroups.
        require(!each.is_empty())?;
        Ok(Some(Group {
            answers: roles.keys().cloned().collect(),
            each,
        }))
    }

    fn policy(&self) -> Result<PolicyBinding> {
        let pin = PolicyBinding {
            id: self.policy.id.to_string(),
            version: self.policy.version.to_string(),
            digest: ContentDigest::parse(self.policy.digest.as_str())
                .map_err(crate::invalid_review)?,
        };
        pin.check().map_err(crate::invalid_review)?;
        Ok(pin)
    }

    pub(super) fn check(&self, action: &Action, op: &Operation) -> Result<()> {
        self.policy()?;
        let internal = BTreeSet::from([&self.request, &self.result, &self.submission]);
        require(
            action.targets.contains_key(&self.target)
                && internal.len() == 3
                && internal.iter().all(|key| !action.inputs.contains_key(*key))
                && op.exclusive_key.as_deref() == Some(self.subject.as_str())
                && op
                    .inputs
                    .get(self.subject.as_str())
                    .is_some_and(|field| field.kind == Type::Reference && !field.optional)
                && op
                    .inputs
                    .get(self.receipt.as_str())
                    .is_some_and(|field| field.kind == Type::Reference && !field.optional)
                && !self.subject_fields.is_empty()
                && self
                    .context_fields
                    .iter()
                    .all(|name| self.subject_fields.contains(name))
                && self.context_inputs.iter().all(|name| {
                    action.inputs.contains_key(name)
                        && !action.targets.contains_key(name)
                        && !self.context_fields.contains(name)
                })
                && self
                    .result_fields
                    .iter()
                    .all(|n| action.inputs.contains_key(n) && !action.targets.contains_key(n))
                && self
                    .result_files
                    .iter()
                    .all(|n| !action.inputs.contains_key(n) && !internal.contains(n))
                && (self.context_files.is_empty() || !self.answers.is_empty())
                && self.context_files.iter().all(|name| {
                    !action.inputs.contains_key(name)
                        && !internal.contains(name)
                        && !self.context_fields.contains(name)
                        && !self.result_files.contains(name)
                })
                && action.inputs.keys().all(|name| {
                    name == &self.target
                        || self.context_inputs.contains(name)
                        || self.result_fields.contains(name)
                })
                && self.answers.values().collect::<BTreeSet<_>>().len() == self.answers.len(),
        )
    }

    pub(super) fn descriptor(&self, group: Option<&Group>) -> Result<ContentDigest> {
        let mut descriptor = json!({
            "version":1,"authority":self.authority,"policy":self.policy()?,
            "target":self.target,"request":self.request,"result":self.result,"submission":self.submission,
            "subjectFields":self.subject_fields.iter().collect::<BTreeSet<_>>(),
            "contextFields":self.context_fields.iter().collect::<BTreeSet<_>>(),
            "contextInputs":self.context_inputs.iter().collect::<BTreeSet<_>>(),
            "answers":self.answers.keys().collect::<BTreeSet<_>>()
        });
        if let Some(group) = group {
            descriptor["answers"] = json!(group.answers);
            descriptor["answerGroups"] = json!(group.each);
        }
        if !self.context_files.is_empty() {
            descriptor["contextFiles"] = json!(self.context_files.iter().collect::<BTreeSet<_>>());
        }
        if self.structured() {
            descriptor["resultFiles"] = json!(self.result_files.iter().collect::<BTreeSet<_>>());
            descriptor["resultFields"] = json!(self.result_fields.iter().collect::<BTreeSet<_>>());
        }
        digest(&descriptor)
    }

    fn structured(&self) -> bool {
        !self.result_files.is_empty() || !self.result_fields.is_empty()
    }

    pub(super) fn bind_form(
        &self,
        value: Option<&Value>,
        inputs: &mut Map<String, Value>,
    ) -> Result<()> {
        if !self.structured() {
            return require(value.is_none());
        }
        let result = value.and_then(Value::as_object).ok_or(Error::Invalid)?;
        require(result.len() == self.result_fields.len() + self.result_files.len())?;
        for name in &self.result_fields {
            let value = result
                .get(name.as_str())
                .filter(|v| !v.is_null())
                .ok_or(Error::Invalid)?;
            require(inputs.get(name.as_str()) == Some(value))?;
        }
        Self::bind_files(&self.result_files, result, inputs)
    }

    pub(super) fn bind_display_files(
        &self,
        snapshot: &Value,
        display: &mut Value,
        inputs: &mut Map<String, Value>,
    ) -> Result<()> {
        if self.context_files.is_empty() {
            return Ok(());
        }
        let source = snapshot["display"].as_object().ok_or(Error::Invalid)?;
        Self::bind_files(&self.context_files, source, inputs)?;
        for name in &self.context_files {
            require(display.get(name.as_str()).is_none())?;
            display[name.as_str()] = source[name.as_str()].clone();
        }
        Ok(())
    }

    fn bind_files(
        names: &UniqueList<ExternalId>,
        source: &Map<String, Value>,
        inputs: &mut Map<String, Value>,
    ) -> Result<()> {
        let mut documents = BTreeSet::new();
        for name in names {
            let files = source.get(name.as_str()).ok_or(Error::Invalid)?;
            let group = match files {
                Value::Array(values) => values.as_slice(),
                Value::Object(_) => std::slice::from_ref(files),
                _ => return Err(Error::Invalid),
            };
            require(!group.is_empty())?;
            for fact in group {
                let id = fact["documentId"].as_str().ok_or(Error::Invalid)?;
                let version = fact["versionId"].as_str().ok_or(Error::Invalid)?;
                check_id(id)?;
                check_id(version)?;
                require(
                    fact.as_object().is_some_and(|o| o.len() == 5)
                        && documents.insert((id, version))
                        && fact["digest"]
                            .as_str()
                            .is_some_and(|s| ContentDigest::parse(s).is_ok())
                        && fact["byteSize"]
                            .as_u64()
                            .is_some_and(|n| (1..=64 * 1024 * 1024).contains(&n))
                        && fact["mediaType"]
                            .as_str()
                            .is_some_and(|s| !s.is_empty() && s.len() <= 127 && s.contains('/')),
                )?;
            }
            let bytes = canonical_bytes(files).map_err(crate::invalid_review)?;
            let text =
                String::from_utf8(bytes).map_err(|_contains_file_metadata| Error::Invalid)?;
            require(
                inputs
                    .insert(name.to_string(), Value::String(text))
                    .is_none(),
            )?;
        }
        Ok(())
    }

    pub(super) fn display(&self, facts: &Value, inputs: &Map<String, Value>) -> Result<Value> {
        require(
            facts
                .as_object()
                .is_some_and(|m| m.len() == self.subject_fields.len())
                && self
                    .subject_fields
                    .iter()
                    .all(|n| !facts[n.as_str()].is_null()),
        )?;
        let mut display = json!({});
        for name in &self.context_fields {
            display[name.as_str()] = facts[name.as_str()].clone();
        }
        for name in &self.context_inputs {
            display[name.as_str()] = inputs.get(name.as_str()).ok_or(Error::Invalid)?.clone();
        }
        Ok(display)
    }

    fn review<'a>(
        &self,
        host: &Register,
        request: &'a Invocation,
        key: &str,
        filing: &Submission,
        status: ReviewResultStatus,
    ) -> Result<(Body, TimedReviewResult, &'a Value)> {
        let proof = host.proofs.get(key).ok_or(Error::Invalid)?;
        let prior = proof.selected(&request.protected)?;
        let accepted: Acceptance = serde_json::from_value(prior["acceptance"].clone())?;
        let receipt: ReviewAcceptance =
            serde_json::from_value(accepted.binding["receipt"].clone())?;
        receipt.check().map_err(crate::invalid_review)?;
        let raw = &prior["evidence"]["request"];
        let result: TimedReviewResult =
            serde_json::from_value(prior["evidence"]["result"].clone())?;
        let form = if status == ReviewResultStatus::Approved && self.structured() {
            Some(self.policy()?)
        } else {
            None
        };
        result
            .check_with_approval_form(form.as_ref())
            .map_err(crate::invalid_review)?;
        let producer = self.producer.as_str();
        let namespace = host.config.source.as_str();
        let envelope = Body::prior(prior)?;
        envelope.check_time(&receipt)?;
        let digest = envelope.submission_digest(producer, namespace)?;
        let body = envelope.request();
        if let Some(binding) = receipt.timed_binding() {
            result
                .check_for_with_approval_form(&binding, form.as_ref())
                .map_err(crate::invalid_review)?;
        }
        let expected = &receipt.accepted;
        require(
            accepted.created_at == receipt.created_at
                && accepted.due_at == receipt.due_at
                && accepted.available_until == receipt.recovery_deadline
                && result.completed_at >= receipt.created_at
                && receipt
                    .available_until
                    .is_none_or(|t| t == result.available_until)
                && expected.subject == filing.subject
                && body.subject == filing.subject
                && result.subject == filing.subject
                && expected.policy == result.policy
                && body.policy == expected.policy.clone().into()
                && body
                    .work
                    .as_ref()
                    .is_some_and(|work| work.step == proof.step && work.procedure == host.process)
                && expected.submission_digest == digest
                && result.submission_digest == digest
                && result.request_id == expected.request_id
                && result.status == status,
        )?;
        if status == ReviewResultStatus::Approved {
            require(
                result.policy == self.policy()?
                    && result.outcome.is_some()
                    && body.initiator.as_ref() == Some(&filing.initiator)
                    && body.first_submitted_at == Some(filing.first_submitted_at)
                    && request.call["values"][key] == json!(result.result_id)
                    && prior["output"][&proof.field] == json!(result.result_id),
            )?;
        }
        Ok((envelope, result, raw))
    }

    pub(super) fn attach(
        &self,
        host: &Register,
        request: &Invocation,
        inputs: &mut Map<String, Value>,
    ) -> Result<()> {
        let config = host.config.action.as_ref().ok_or(Error::Incompatible)?;
        let mapped = config
            .inputs
            .get(&self.target)
            .ok_or(Error::Invalid)?
            .as_str();
        let record = &host
            .proofs
            .get(mapped)
            .ok_or(Error::Invalid)?
            .selected(&request.protected)?["evidence"];
        let filing: Submission = serde_json::from_value(record["submission"].clone())?;
        let pin = host
            .proofs
            .get(self.subject.as_str())
            .ok_or(Error::Invalid)?;
        let prior = pin.selected(&request.protected)?;
        require(
            prior["output"][&pin.field] == json!(digest(&filing)?)
                && prior["output"][&pin.field] == request.call["values"][self.subject.as_str()],
        )?;
        filing.subject.check().map_err(crate::invalid_review)?;
        filing.initiator.check().map_err(crate::invalid_review)?;
        let subject = &filing.subject;
        let revision = record["revision"].as_u64().ok_or(Error::Invalid)?;
        let facts = &record["facts"];
        require(
            subject.source == host.config.source.as_str()
                && record["recordId"] == subject.id
                && record["recordType"] == subject.subject_type
                && subject.version == revision.to_string()
                && subject.digest == read::subject_digest(&subject.id, revision, facts)?,
        )?;
        let (body, result, envelope) = self.review(
            host,
            request,
            self.receipt.as_str(),
            &filing,
            ReviewResultStatus::Approved,
        )?;
        self.bind_form(result.result.as_ref(), inputs)?;
        let mut display = self.display(facts, inputs)?;
        if !self.answers.is_empty() {
            let ReviewContext::Submitted { snapshot } = &body.request().context else {
                return Err(Error::Invalid);
            };
            self.bind_display_files(snapshot, &mut display, inputs)?;
            let mut answers = json!({});
            let mut requests = BTreeSet::from([result.request_id]);
            let mut results = BTreeSet::from([result.result_id]);
            let mut digests = BTreeSet::from([result.submission_digest.as_str().to_owned()]);
            for (name, role) in &self.answers {
                let (_, answer, _) = self.review(
                    host,
                    request,
                    role.as_str(),
                    &filing,
                    ReviewResultStatus::Answered,
                )?;
                require(
                    requests.insert(answer.request_id)
                        && results.insert(answer.result_id)
                        && digests.insert(answer.submission_digest.as_str().to_owned()),
                )?;
                answers[name.as_str()] = json!({"requestId":answer.request_id,"resultId":answer.result_id,
                    "submissionDigest":answer.submission_digest});
            }
            display = json!({"display":display,"answers":answers});
        }
        if let Some(group) = &host.group {
            group.verify(&body, &result, &display)?;
        } else if let Ok(formal) =
            registry_review_protocol::ReviewReturnSnapshot::read(body.request())
        {
            require(self.answers.is_empty() && formal.display == display)?;
        } else {
            require(body.request().context == ReviewContext::Submitted { snapshot: display })?;
        }
        for (key, value) in [
            (&self.request, json!(result.request_id)),
            (&self.result, json!(result.result_id)),
            (&self.submission, json!(serde_json::to_string(envelope)?)),
        ] {
            require(inputs.insert(key.to_string(), value).is_none())?;
        }
        Ok(())
    }
}
