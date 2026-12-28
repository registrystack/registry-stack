// SPDX-License-Identifier: Apache-2.0
//! Membership is read outside the SQL transaction with Casework's own
//! credential. Admission and signature compare that observation to the same
//! immutable binding and check the owner-held answer receipts under lock.
use super::*;
use registry_casework_breg::GroupObservation;
use std::collections::BTreeMap;

type Error = ReviewRuntimeError;
type Findings = BTreeMap<String, Vec<ReviewFinding>>;

fn require(condition: bool) -> Result<(), Error> {
    condition.then_some(()).ok_or(Error::Invalid)
}

fn digest(value: &Value) -> Result<ContentDigest, Error> {
    Ok(ContentDigest::for_bytes(
        &canonical_bytes(value).map_err(invalid_review_input)?,
    ))
}

fn group_key(
    producer: &ReviewProducerPolicy,
    subject: &SubjectBinding,
    decision: &PolicyBinding,
) -> Result<ContentDigest, Error> {
    digest(&json!([
        REVIEW_GROUP_CONTRACT,
        producer.id,
        producer.issuer,
        producer.subject,
        subject.source,
        subject.subject_type,
        subject.id,
        subject.version,
        decision.id
    ]))
}

fn slot(role: &str, item: Option<ReviewMember>) -> Result<ContentDigest, Error> {
    digest(&json!(["answer", role, item]))
}

fn matches_step(role: &ReviewAnswerRole, work: &ReviewWork) -> bool {
    role.procedure.as_str() == work.procedure && role.step.as_str() == work.step
}

pub(crate) fn supports(service: &CaseworkService, policy: &ReviewPolicyClosure) -> bool {
    service.project.review_policies.iter().any(|decision| {
        service.group_sources.contains_key(&decision.id)
            && !decision.answer_roles.is_empty()
            && (decision.id == policy.identity.id
                || decision
                    .answer_roles
                    .values()
                    .any(|role| role.policy == policy.identity))
    })
}

/// Protected fields are stripped at retrieval, before any reviewer display,
/// routing, task grant or delegated read is constructed.
#[derive(Clone)]
pub(super) struct Stored {
    pub snapshot: ReviewGroupSnapshot,
    pub binding: ContentDigest,
}

impl Stored {
    pub fn read(value: &Value, binding: &str) -> Result<Self, Error> {
        Ok(Self {
            snapshot: ReviewGroupSnapshot::read(value)
                .map_err(|_invalid_stored_group_snapshot| Error::Corrupt)?,
            binding: ContentDigest::parse(binding)
                .map_err(|_invalid_stored_group_digest| Error::Corrupt)?,
        })
    }
}

pub(super) struct Admission {
    pub sealed: Stored,
    decision: ReviewPolicyClosure,
}

fn membership(
    group: &ReviewGroupSnapshot,
    policy: &ReviewPolicyClosure,
    source: &GroupObservation,
) -> Result<(), Error> {
    let members = |name: &str| source.relationships.get(name).ok_or(Error::Invalid);
    match &group.work {
        ReviewGroupWork::Answer { role, item, .. } => {
            let rule = policy.answer_roles.get(role).ok_or(Error::Invalid)?;
            match (rule.relationship.as_ref(), item) {
                (Some(path), Some(item)) => require(members(path.as_str())?.contains(item)),
                (None, None) => Ok(()),
                _ => Err(Error::Invalid),
            }
        }
        ReviewGroupWork::Decision { answers } => {
            require(answers.keys().eq(policy.answer_roles.keys()))?;
            for (name, rule) in &policy.answer_roles {
                let set = &answers[name];
                require(
                    set.relationship.as_deref() == rule.relationship.as_ref().map(|n| n.as_str()),
                )?;
                if let Some(path) = &set.relationship {
                    require(
                        set.entries
                            .iter()
                            .map(|e| e.item.as_ref())
                            .eq(members(path)?.iter().map(Some)),
                    )?;
                } else {
                    require(set.entries.len() == 1 && set.entries[0].item.is_none())?;
                }
            }
            Ok(())
        }
    }
}

async fn observe(
    service: &CaseworkService,
    policy: &ReviewPolicyClosure,
    group: &ReviewGroupSnapshot,
    producer: &ReviewProducerPolicy,
    subject: &SubjectBinding,
    initiator: &HumanIdentity,
    first: DateTime<Utc>,
) -> Result<ContentDigest, Error> {
    require(
        policy.binding() == group.decision_policy
            && producer.review_policies.contains(&policy.identity.id)
            && producer.source_namespaces.contains(&subject.source)
            && producer.trusted_initiator_issuer.as_deref() == Some(&initiator.issuer)
            && producer.trusted_initiator_principal_claim.as_deref()
                == Some(&initiator.principal_claim),
    )?;
    let reader = service
        .group_sources
        .get(&policy.identity.id)
        .ok_or(Error::SourceUnavailable)?;
    let source = tokio::time::timeout(service.page_deadline(), reader.read(subject, policy))
        .await
        .map_err(|_membership_read_timeout| Error::SourceUnavailable)?
        .map_err(|error| match error {
            ReviewContextError::Unavailable => Error::SourceUnavailable,
            _ => Error::Invalid,
        })?;
    let filed = DateTime::parse_from_rfc3339(&source.first_submitted_at)
        .map_err(|_invalid_filing_timestamp| Error::Invalid)?
        .to_utc();
    require(
        source.initiator == *initiator && first.timestamp_micros() == filed.timestamp_micros(),
    )?;
    membership(group, policy, &source)?;
    // A display may omit fields, but a filing fact cannot be substituted.
    for (name, fact) in source.facts.as_object().ok_or(Error::Invalid)? {
        require(group.display.get(name).is_none_or(|value| value == fact))?;
    }
    digest(&json!([
        REVIEW_GROUP_CONTRACT,
        source.authority,
        subject,
        initiator,
        filed,
        group.decision_policy,
        source.relationships
    ]))
}

pub(super) async fn prepare(
    service: &CaseworkService,
    producer: &ReviewProducerPolicy,
    request: &ReviewCreateRequest,
    work_id: Option<Uuid>,
) -> Result<Option<Admission>, Error> {
    // Only explicit decision policies and the exact named answer steps use
    // this envelope. An unrelated v1 display can have arbitrary field names.
    let grouped = service.project.review_policies.iter().any(|decision| {
        !decision.answer_roles.is_empty()
            && (decision.id == request.policy.id
                || work_id.is_some()
                    && decision.answer_roles.values().any(|role| {
                        role.policy.id == request.policy.id
                            && request
                                .work
                                .as_ref()
                                .is_some_and(|work| matches_step(role, work))
                    }))
    });
    if !grouped {
        return Ok(None);
    }
    let work = request.work.as_ref().ok_or(Error::Invalid)?;
    require(
        work_id.is_some()
            && work.round == 1
            && request.changed_inputs.is_none()
            && request.compared_submission_digest.is_none(),
    )?;
    let ReviewContext::Submitted { snapshot } = &request.context else {
        return Err(Error::Invalid);
    };
    let snapshot = ReviewGroupSnapshot::read(snapshot).map_err(invalid_review_input)?;
    let id = &snapshot.decision_policy.id;
    require(producer.review_policies.contains(id))?;
    let decision = service
        .project
        .compile_policy(id)
        .map_err(|_unavailable_decision_policy| Error::PolicyMismatch)?;
    require(!decision.answer_roles.is_empty() && snapshot.decision_policy == decision.binding())?;
    match &snapshot.work {
        ReviewGroupWork::Answer { role, .. } => {
            let rule = decision.answer_roles.get(role).ok_or(Error::Invalid)?;
            require(
                matches_step(rule, work)
                    && request.policy
                        == PolicySelection::from(PolicyBinding {
                            id: rule.policy.id.clone(),
                            version: rule.policy.version.clone(),
                            digest: rule.policy.digest.clone(),
                        }),
            )?;
        }
        ReviewGroupWork::Decision { .. } => {
            require(request.policy == decision.binding().into())?;
            require(
                service
                    .group_sources
                    .get(id)
                    .ok_or(Error::SourceUnavailable)?
                    .matches_work(work),
            )?;
        }
    }
    let binding = observe(
        service,
        &decision,
        &snapshot,
        producer,
        &request.subject,
        request.initiator.as_ref().ok_or(Error::InitiatorRequired)?,
        request.first_submitted_at.ok_or(Error::Invalid)?,
    )
    .await?;
    Ok(Some(Admission {
        sealed: Stored { snapshot, binding },
        decision,
    }))
}

struct Evidence<'a> {
    sealed: &'a Stored,
    producer: &'a ReviewProducerPolicy,
    subject: &'a SubjectBinding,
    initiator: &'a IssuerPrincipal,
    first: DateTime<Utc>,
}

struct Answer {
    outcome: String,
    result: Option<Value>,
    display: Value,
    until: DateTime<Utc>,
    pass: i32,
}

impl Answer {
    fn next_pass(&self, role: &ReviewAnswerRole) -> Result<i32, Error> {
        let allowance = role.revisit.as_ref().ok_or(Error::Invalid)?;
        require(
            self.outcome == allowance.outcome.as_str()
                && (1..allowance.maximum_passes.get() as i32).contains(&self.pass),
        )?;
        Ok(self.pass + 1)
    }

    fn project(
        &self,
        role: &ReviewAnswerRole,
        item: Option<ReviewMember>,
        display: &Value,
    ) -> Result<ReviewFinding, Error> {
        require(
            role.accepts(&self.outcome)
                && role.question.iter().all(|(source, target)| {
                    self.display
                        .get(source.as_str())
                        .is_some_and(|value| display.get(target.as_str()) == Some(value))
                }),
        )?;
        let mut result = BTreeMap::new();
        for (field, target) in &role.result {
            let value = self
                .result
                .as_ref()
                .and_then(|v| v.get(field.as_str()))
                .ok_or(Error::Invalid)?;
            result.insert(target.to_string(), value.clone());
        }
        Ok(ReviewFinding {
            item,
            outcome: self.outcome.clone(),
            result,
        })
    }
}

impl<'a> Evidence<'a> {
    fn key(&self) -> Result<ContentDigest, Error> {
        group_key(
            self.producer,
            self.subject,
            &self.sealed.snapshot.decision_policy,
        )
    }

    fn from_record(
        project: &'a CaseworkProject,
        record: &'a ReviewRequestRecord,
    ) -> Result<Self, Error> {
        let producer = project
            .trusted_producers
            .iter()
            .find(|p| p.id == record.producer_id)
            .ok_or(Error::Invalid)?;
        ensure_review_producer_access(record, producer)
            .map_err(|_concealed_group_producer| Error::Invalid)?;
        Ok(Self {
            sealed: record.group.as_ref().ok_or(Error::Corrupt)?,
            producer,
            subject: &record.subject,
            initiator: record.initiator.as_ref().ok_or(Error::Corrupt)?,
            first: record.first_submitted_at.ok_or(Error::Corrupt)?,
        })
    }

    /// The ledger keeps every validated predecessor link, including after
    /// request erasure. Only its last actual answer may be used. Lock the
    /// retained owner record so the result cannot be erased while checked.
    async fn answer(
        &self,
        tx: &Transaction<'_>,
        name: &str,
        rule: &ReviewAnswerRole,
        item: Option<ReviewMember>,
        proof: &ReviewAnswerProof,
    ) -> Result<Answer, Error> {
        let key = self.key()?;
        let slot = slot(name, item)?;
        let latest = tx
            .query_opt(
                "SELECT submission_digest,pass_number,binding_digest FROM casework_review_group_work
                 WHERE group_digest=$1 AND slot_digest=$2 AND NOT decision
                 ORDER BY pass_number DESC LIMIT 1",
                &[&key.as_str(), &slot.as_str()],
            )
            .await?
            .ok_or(Error::Invalid)?;
        require(
            latest.get::<_, String>(0) == proof.submission_digest.as_str()
                && latest.get::<_, String>(2) == self.sealed.binding.as_str(),
        )?;
        let row = tx
            .query_opt(
                &request_query(
                    "producer_id=$1 AND request_id=$2 AND work_id=$3 AND policy_id=$4
             AND lifecycle='answered' AND result_erased_at IS NULL FOR SHARE",
                ),
                &[
                    &self.producer.id,
                    &proof.request_id,
                    &proof.work_id,
                    &rule.policy.id,
                ],
            )
            .await?
            .ok_or(Error::Invalid)?;
        require(
            row.get::<_, String>("work_procedure") == rule.procedure.as_str()
                && row.get::<_, String>("work_step") == rule.step.as_str()
                && row.get::<_, i64>("work_round") == i64::from(proof.round),
        )?;
        let request = request_from_row(&row)?;
        ensure_review_producer_access(&request, self.producer)
            .map_err(|_concealed_answer_producer| Error::Invalid)?;
        let policy = request.policy.closure()?;
        let answer = request.group.as_ref().ok_or(Error::Invalid)?;
        require(
            policy.identity == rule.policy
                && policy.purpose == ReviewPurpose::Answer
                && request.submission_digest == proof.submission_digest
                && request.subject == *self.subject
                && request.initiator.as_ref() == Some(self.initiator)
                && request
                    .first_submitted_at
                    .map(|time| time.timestamp_micros())
                    == Some(self.first.timestamp_micros())
                && answer.binding == self.sealed.binding
                && answer.snapshot.decision_policy == self.sealed.snapshot.decision_policy
                && matches!(&answer.snapshot.work,ReviewGroupWork::Answer{role,item:bound,..}
                if role==name && *bound==item),
        )?;
        let result = load_result(tx, &request).await?;
        require(
            result.result_id == proof.result_id
                && result.status == ReviewResultStatus::Answered
                && request.result_available_until == Some(result.available_until),
        )?;
        Ok(Answer {
            outcome: result.outcome.ok_or(Error::Invalid)?,
            result: result.result,
            display: answer.snapshot.display.clone(),
            until: result.available_until,
            pass: latest.get(1),
        })
    }

    async fn findings(
        &self,
        tx: &Transaction<'_>,
        decision: &ReviewPolicyClosure,
    ) -> Result<(Findings, DateTime<Utc>), Error> {
        let ReviewGroupWork::Decision { answers } = &self.sealed.snapshot.work else {
            return Err(Error::Invalid);
        };
        require(
            self.sealed.snapshot.decision_policy == decision.binding()
                && answers.keys().eq(decision.answer_roles.keys()),
        )?;
        let mut findings = Findings::new();
        let mut until = DateTime::<Utc>::MAX_UTC;
        for (name, rule) in &decision.answer_roles {
            let mut projected = Vec::new();
            for entry in &answers[name].entries {
                let answer = self
                    .answer(tx, name, rule, entry.item, &entry.proof)
                    .await?;
                projected.push(answer.project(rule, entry.item, &self.sealed.snapshot.display)?);
                until = until.min(answer.until);
            }
            require(rule.validates_findings(&projected))?;
            findings.insert(name.clone(), projected);
        }
        require(
            canonical_bytes(&findings)
                .map_err(invalid_review_input)?
                .len()
                <= MAXIMUM_REVIEW_DISPLAY_BYTES,
        )?;
        Ok((findings, until))
    }
}

impl Admission {
    pub async fn reserve(
        &self,
        tx: &Transaction<'_>,
        producer: &ReviewProducerPolicy,
        request: &ReviewCreateRequest,
        initiator: &IssuerPrincipal,
        submission: &ContentDigest,
    ) -> Result<DateTime<Utc>, Error> {
        let evidence = Evidence {
            sealed: &self.sealed,
            producer,
            subject: &request.subject,
            initiator,
            first: request.first_submitted_at.ok_or(Error::Invalid)?,
        };
        let group = evidence.key()?;
        tx.query_one(
            "SELECT pg_advisory_xact_lock(hashtextextended($1,0))",
            &[&group.as_str()],
        )
        .await?;
        // A changed scope, member version, filing digest, decision pin or
        // initiator never creates a fresh slot on the same official version.
        let binding = self.sealed.binding.as_str();
        require(
            tx.query_opt(
                "SELECT 1 FROM casework_review_group_work WHERE group_digest=$1
             AND (binding_digest<>$2 OR decision) LIMIT 1",
                &[&group.as_str(), &binding],
            )
            .await?
            .is_none(),
        )?;
        let mut until = DateTime::<Utc>::MAX_UTC;
        let mut pass = 1_i32;
        let mut predecessor = None;
        let (decision, slot) = match &self.sealed.snapshot.work {
            ReviewGroupWork::Answer {
                role,
                item,
                previous,
            } => {
                let rule = self.decision.answer_roles.get(role).ok_or(Error::Invalid)?;
                let slot = slot(role, *item)?;
                if let Some(proof) = previous {
                    let prior = evidence.answer(tx, role, rule, *item, proof).await?;
                    pass = prior.next_pass(rule)?;
                    predecessor = Some(proof.submission_digest.as_str());
                    until = prior.until;
                } else {
                    let occupied = tx
                        .query_opt(
                            "SELECT 1 FROM casework_review_group_work
                             WHERE group_digest=$1 AND slot_digest=$2 LIMIT 1",
                            &[&group.as_str(), &slot.as_str()],
                        )
                        .await?;
                    require(occupied.is_none())?;
                }
                (false, slot)
            }
            ReviewGroupWork::Decision { .. } => {
                (_, until) = evidence.findings(tx, &self.decision).await?;
                (true, digest(&json!(["decision"]))?)
            }
        };
        tx.execute(
            "INSERT INTO casework_review_group_work(group_digest,binding_digest,slot_digest,
             pass_number,submission_digest,predecessor_digest,decision) VALUES($1,$2,$3,$4,$5,$6,$7)",
            &[&group.as_str(), &binding, &slot.as_str(), &pass, &submission.as_str(), &predecessor, &decision],
        ).await?;
        Ok(until)
    }
}

/// Do not retain a second copy of answer values. A claimed task receives
/// only the role-selected fields from still available, locked owner results.
pub(super) async fn reviewer_findings(
    service: &CaseworkService,
    actor: &ActorContext,
    task_id: Uuid,
    record: &ReviewRequestRecord,
) -> Result<Findings, Error> {
    if !record
        .group
        .as_ref()
        .is_some_and(|s| matches!(s.snapshot.work, ReviewGroupWork::Decision { .. }))
    {
        return Ok(Findings::new());
    }
    let mut client = service.store.client().await?;
    let tx = client.transaction().await?;
    let held = files::held_task(&tx, actor, task_id).await?;
    held.ensure_continues(&service.store.current_configuration()?)?;
    require(held.request_id == record.request_id)?;
    let evidence = Evidence::from_record(&service.project, &held)?;
    let (findings, until) = evidence.findings(&tx, held.policy.closure()?).await?;
    require(until > owner_time(&tx).await?)?;
    tx.commit().await?;
    Ok(findings)
}

/// Run the source check only for an authorized, current holder. Preserve the
/// result (including a refusal) for the transaction, where receipt recovery
/// and deadline settlement take precedence over a fresh signature.
pub(super) async fn recheck(
    service: &CaseworkService,
    actor: &ActorContext,
    record: &ReviewRequestRecord,
    task_id: Uuid,
    decision: &DecisionKind,
) -> Result<Option<ContentDigest>, Error> {
    let Some(stored) = &record.group else {
        return Ok(None);
    };
    if record.lifecycle != ReviewRequestLifecycle::Reviewing
        || !matches!(
            decision,
            DecisionKind::Answer { .. }
                | DecisionKind::Approve { .. }
                | DecisionKind::ApproveForm { .. }
        )
    {
        return Ok(None);
    }
    let task = service.store.review_task(actor, task_id).await?;
    require(task.request_id == record.request_id && task.held_by_caller)?;
    let evidence = Evidence::from_record(&service.project, record)?;
    let policy = match stored.snapshot.work {
        ReviewGroupWork::Answer { .. } => service
            .project
            .compile_policy(&stored.snapshot.decision_policy.id)
            .map_err(|_unavailable_decision_policy| Error::Invalid)?,
        ReviewGroupWork::Decision { .. } => record.policy.closure()?.clone(),
    };
    let initiator = HumanIdentity {
        issuer: evidence.initiator.issuer.clone(),
        subject: evidence.initiator.subject.clone(),
        principal_claim: evidence
            .producer
            .trusted_initiator_principal_claim
            .clone()
            .ok_or(Error::Invalid)?,
    };
    let fresh = observe(
        service,
        &policy,
        &stored.snapshot,
        evidence.producer,
        evidence.subject,
        &initiator,
        evidence.first,
    )
    .await?;
    require(fresh == stored.binding)?;
    Ok(Some(fresh))
}

pub(super) async fn before_signature(
    tx: &Transaction<'_>,
    project: &CaseworkProject,
    record: &ReviewRequestRecord,
    observation: Result<Option<ContentDigest>, Error>,
) -> Result<DateTime<Utc>, Error> {
    let evidence = Evidence::from_record(project, record)?;
    require(observation?.as_ref() == Some(&evidence.sealed.binding))?;
    let group = evidence.key()?;
    require(
        tx.query_opt(
            "SELECT 1 FROM casework_review_group_work WHERE group_digest=$1 AND binding_digest=$2
         AND submission_digest=$3",
            &[
                &group.as_str(),
                &evidence.sealed.binding.as_str(),
                &record.submission_digest.as_str(),
            ],
        )
        .await?
        .is_some(),
    )?;
    match &evidence.sealed.snapshot.work {
        ReviewGroupWork::Decision { .. } => {
            Ok(evidence.findings(tx, record.policy.closure()?).await?.1)
        }
        ReviewGroupWork::Answer { .. } => Ok(DateTime::<Utc>::MAX_UTC),
    }
}

#[cfg(test)]
mod tests;
