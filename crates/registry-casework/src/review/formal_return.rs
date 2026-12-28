// SPDX-License-Identifier: Apache-2.0
//! A formal return ends a review. Only an independently observed replacement
//! may open the next one. Its step can move, its case and work cannot.
use super::*;
use std::collections::BTreeSet;

type Error = ReviewRuntimeError;
type Resume = (usize, String, (Uuid, i32));

fn digest(value: Value) -> Result<ContentDigest, Error> {
    Ok(ContentDigest::for_bytes(
        &canonical_bytes(&value).map_err(invalid_review_input)?,
    ))
}

fn case_key(subject: &SubjectBinding, policy: &str) -> Result<ContentDigest, Error> {
    // Deliberately exclude the caller, opaque work ID, version and step. None
    // of them grants an additional round on this office's filing.
    digest(json!([
        REVIEW_RETURN_CONTRACT,
        subject.source,
        subject.subject_type,
        subject.id,
        policy
    ]))
}

pub(crate) fn supports(service: &CaseworkService, policy: &ReviewPolicyClosure) -> bool {
    policy.office_controls().is_some_and(|office| {
        office.formal_return.is_some()
            && service
                .group_sources
                .get(&policy.identity.id)
                .is_some_and(|reader| {
                    reader.matches_work(&ReviewWork {
                        procedure: office.procedure.to_string(),
                        step: office.step.to_string(),
                        round: 1,
                    })
                })
    })
}

pub(super) struct Admission {
    pub snapshot: ReviewReturnSnapshot,
    pub case: ContentDigest,
    pub binding: ContentDigest,
    pub inputs: ContentDigest,
    pub replaces: Option<i64>,
    work_id: Uuid,
}

struct Filing<'a> {
    policy: &'a ReviewPolicyClosure,
    producer: &'a ReviewProducerPolicy,
    subject: &'a SubjectBinding,
    initiator: &'a HumanIdentity,
    first: DateTime<Utc>,
    requester: &'a str,
    work_id: Uuid,
}

impl Filing<'_> {
    /// Read with the office credential. The Record reader pins the registry
    /// and filing descriptor, verifies the exact subject digest and revision,
    /// and requires the owner's previous-revision descriptor for the pointer.
    async fn observe(&self, service: &CaseworkService) -> Result<(ContentDigest, Value), Error> {
        let Self {
            policy,
            producer,
            subject,
            initiator,
            first,
            requester,
            work_id,
        } = *self;
        if !producer.review_policies.contains(&policy.identity.id)
            || !producer.source_namespaces.contains(&subject.source)
            || producer.trusted_initiator_issuer.as_deref() != Some(&initiator.issuer)
            || producer.trusted_initiator_principal_claim.as_deref()
                != Some(&initiator.principal_claim)
            || producer.initiator_profile.is_none()
            || !supports(service, policy)
        {
            return Err(Error::Invalid);
        }
        let reader = service
            .group_sources
            .get(&policy.identity.id)
            .ok_or(Error::SourceUnavailable)?;
        let source = tokio::time::timeout(service.page_deadline(), reader.read(subject, policy))
            .await
            .map_err(|_filing_read_timeout| Error::SourceUnavailable)?
            .map_err(|error| match error {
                ReviewContextError::Unavailable => Error::SourceUnavailable,
                _ => Error::Invalid,
            })?;
        let filed = DateTime::parse_from_rfc3339(&source.first_submitted_at)
            .map_err(|_invalid_filing_timestamp| Error::Invalid)?
            .to_utc();
        if source.initiator != *initiator
            || first != filed
            || !first.timestamp_subsec_nanos().is_multiple_of(1000)
        {
            return Err(Error::Invalid);
        }
        let binding = digest(json!([
            REVIEW_RETURN_CONTRACT,
            source.authority,
            producer.id,
            producer.issuer,
            producer.subject,
            producer.initiator_profile,
            requester,
            initiator,
            filed,
            policy.binding(),
            work_id,
            subject.source,
            subject.subject_type,
            subject.id
        ]))?;
        Ok((binding, source.facts))
    }
}

pub(super) async fn prepare(
    service: &CaseworkService,
    producer: &ReviewProducerPolicy,
    request: &ReviewCreateRequest,
    work_id: Option<Uuid>,
) -> Result<Option<Admission>, Error> {
    if !service.project.review_policies.iter().any(|p| {
        p.id == request.policy.id
            && p.office_controls()
                .is_some_and(|o| o.formal_return.is_some())
    }) {
        return Ok(None);
    }
    let work_id = work_id.ok_or(Error::Invalid)?;
    let policy = service
        .project
        .compile_policy(&request.policy.id)
        .map_err(|_unavailable_return_policy| Error::PolicyMismatch)?;
    let controls = policy.formal_return().ok_or(Error::Invalid)?;
    let snapshot = ReviewReturnSnapshot::read(request).map_err(invalid_review_input)?;
    if request.policy != policy.binding().into() {
        return Err(Error::PolicyMismatch);
    }
    let filing = Filing {
        policy: &policy,
        producer,
        subject: &request.subject,
        initiator: request.initiator.as_ref().ok_or(Error::InitiatorRequired)?,
        first: request.first_submitted_at.ok_or(Error::Invalid)?,
        requester: &request.requester_reference,
        work_id,
    };
    let (binding, mut facts) = filing.observe(service).await?;
    let fields = facts.as_object_mut().ok_or(Error::Invalid)?;
    let display = snapshot.display.as_object().ok_or(Error::Invalid)?;
    let replaces = snapshot
        .return_review
        .previous
        .as_ref()
        .map(|p| p.subject.version.parse::<i64>())
        .transpose()
        .map_err(|_invalid_replaced_revision| Error::Invalid)?;
    if fields.remove(controls.replacement_field.as_str()) != Some(json!(replaces))
        || display.iter().any(|(name, v)| {
            matches!(name.as_str(), "recordId" | "revision") || fields.get(name) != Some(v)
        })
        || controls
            .codes
            .values()
            .any(|rule| !display.contains_key(rule.input.as_str()))
    {
        return Err(Error::Invalid);
    }
    // Include non-displayed facts in the comparison. A changed input which
    // was deliberately omitted from the screen still invalidates approval.
    fields.remove("revision");
    for name in &policy.correctable {
        fields.remove(name);
    }
    Ok(Some(Admission {
        snapshot,
        case: case_key(&request.subject, &policy.identity.id)?,
        binding,
        inputs: digest(facts)?,
        replaces,
        work_id,
    }))
}

fn display(record: &ReviewRequestRecord) -> Result<&Value, Error> {
    match record.context.as_ref() {
        Some(ReviewContext::Submitted { snapshot }) => Ok(snapshot),
        _ => Err(Error::Corrupt),
    }
}

impl Admission {
    pub(super) async fn verify(
        &self,
        tx: &Transaction<'_>,
        config: &CurrentConfiguration<'_>,
        producer: &ReviewProducerPolicy,
        request: &ReviewCreateRequest,
        policy: &ReviewPolicyClosure,
        duration: Option<u32>,
    ) -> Result<Option<Resume>, Error> {
        tx.query_one(
            "SELECT pg_advisory_xact_lock(hashtextextended($1,3))",
            &[&self.case.as_str()],
        )
        .await?;
        let controls = policy.formal_return().ok_or(Error::Invalid)?;
        let round = request.work.as_ref().ok_or(Error::Invalid)?.round;
        let latest = tx
            .query_opt(
                "SELECT return_round FROM casework_review_work_keys
            WHERE return_case=$1 ORDER BY return_round DESC LIMIT 1",
                &[&self.case.as_str()],
            )
            .await?
            .map_or(0, |row| row.get::<_, i64>(0));
        if latest != i64::from(round) - 1
            || controls
                .limit
                .as_ref()
                .is_some_and(|l| round > l.maximum_returns.get() + 1)
        {
            return Err(Error::SubmissionConflict);
        }
        let Some(proof) = &self.snapshot.return_review.previous else {
            return Ok(None);
        };
        // Never take a lock on an in-progress request while holding the case
        // lock. A signer may itself be waiting for this case. A claimed ID
        // cannot cause a lock or disclose state in a different case.
        let row = tx
            .query_opt(
                &request_query(
                    "producer_id=$1 AND request_id=$2 AND work_id=$3 AND return_binding=$4
             AND lifecycle='changes-requested' AND result_erased_at IS NULL
             AND NOT EXISTS (SELECT 1 FROM casework_review_successors WHERE previous_request_id=$2)
             FOR UPDATE",
                ),
                &[
                    &producer.id,
                    &proof.request_id,
                    &self.work_id,
                    &self.binding.as_str(),
                ],
            )
            .await?
            .ok_or(Error::SubmissionConflict)?;
        let prior = request_from_row(&row)?;
        ensure_review_producer_access(&prior, producer)?;
        ensure_review_result_retained(&prior)?;
        let same_interval = match (prior.timed_binding(), duration) {
            (Some(bound), Some(seconds)) => bound.check_duration(seconds).is_ok(),
            (None, None) => true,
            _ => false,
        };
        if !same_interval
            || prior.work_round != round - 1
            || prior.subject != proof.subject
            || prior.submission_digest != proof.submission_digest
            || prior.policy.binding != policy.binding()
            || prior.policy.closure()?.formal_return().is_none()
            || prior.requester_reference != request.requester_reference
            || prior.first_submitted_at != request.first_submitted_at
            || !prior
                .initiator
                .as_ref()
                .zip(request.initiator.as_ref())
                .is_some_and(|(a, b)| a.issuer == b.issuer && a.subject == b.subject)
        {
            return Err(Error::SubmissionConflict);
        }
        let result = load_result(tx, &prior).await?;
        if result.result_id != proof.result_id
            || result.status
                != TimedReviewResultStatus::Review(ReviewResultStatus::ChangesRequested)
            || result.available_until <= owner_time(tx).await?
        {
            return Err(Error::SubmissionConflict);
        }
        let rows = tx
            .query(
                "SELECT stage_index,outcome,result,public_reason FROM casework_review_decisions
            WHERE request_id=$1 AND decision='changes-requested'",
                &[&prior.request_id],
            )
            .await?;
        let [decision] = rows.as_slice() else {
            return Err(Error::SubmissionConflict);
        };
        let stage_index = decision.get::<_, i32>(0);
        let index = usize::try_from(stage_index).map_err(|_| Error::Corrupt)?;
        let stage = policy.stages.get(index).ok_or(Error::Corrupt)?;
        if decision.get::<_, Option<String>>(1) != result.outcome
            || decision.get::<_, Option<Value>>(2) != result.result
            || decision.get::<_, Option<String>>(3) != result.public_reason
            || !stage.offers_outcome(result.outcome.as_deref().ok_or(Error::Corrupt)?)
        {
            return Err(Error::Corrupt);
        }
        let corrections = policy
            .validate_return(
                result.outcome.as_deref(),
                result.public_reason.as_deref(),
                result.result.as_ref(),
            )
            .map_err(|_invalid_stored_return| Error::Corrupt)?;
        let targets: BTreeSet<_> = controls
            .codes
            .iter()
            .filter(|(code, _)| {
                corrections
                    .corrections
                    .iter()
                    .any(|c| c.code == code.as_str())
            })
            .map(|(_, rule)| rule.input.as_str())
            .collect();
        let old = display(&prior)?.as_object().ok_or(Error::Corrupt)?;
        let new = self.snapshot.display.as_object().ok_or(Error::Invalid)?;
        let changed = |name: &str| old.get(name) != new.get(name);
        if !targets.iter().any(|name| changed(name)) {
            return Err(Error::Invalid);
        }
        // A gap can hide a change and reversal. Only a single replacement
        // changing exclusively the authorized correctable inputs may resume.
        if index == 0
            || policy.resubmission != ReviewResubmissionPolicy::ResumeAtReturningStage
            || controls.escalation_queue(round).is_some()
            || !policy.routing.is_empty()
            || prior.return_inputs.as_deref() != Some(self.inputs.as_str())
            || prior
                .subject
                .version
                .parse::<u64>()
                .map_err(|_invalid_prior_revision| Error::Invalid)?
                + 1
                != request
                    .subject
                    .version
                    .parse::<u64>()
                    .map_err(|_invalid_replacement_revision| Error::Invalid)?
            || old.keys().chain(new.keys()).any(|name| {
                changed(name)
                    && (!policy.correctable.contains(name) || !targets.contains(name.as_str()))
            })
            || tx
                .query_one(
                    "SELECT EXISTS(SELECT 1 FROM casework_review_asks WHERE request_id=$1
                UNION ALL SELECT 1 FROM casework_review_followups WHERE request_id=$1)",
                    &[&prior.request_id],
                )
                .await?
                .get::<_, bool>(0)
            || !eligible(tx, config, &prior, index).await?
        {
            return Ok(None);
        }
        Ok(Some((
            index,
            stage.id.clone(),
            (prior.request_id, stage_index),
        )))
    }
}

/// A carried approval is useful only while the original signed evidence is
/// retained and its signer could still serve this stage and queue today.
async fn eligible(
    tx: &Transaction<'_>,
    config: &CurrentConfiguration<'_>,
    record: &ReviewRequestRecord,
    until: usize,
) -> Result<bool, Error> {
    let policy = record.policy.closure()?;
    let approvals = "SELECT d.stage_index,d.actor_issuer,d.actor_subject,d.profile_id,t.queue_id
        FROM casework_review_decisions d JOIN casework_review_tasks t USING(task_id)
        JOIN casework_review_requests r ON r.request_id=d.request_id
        WHERE d.decision='approve' AND d.stage_index<$2 AND
          (d.request_id=$1 OR (r.result_erased_at IS NULL AND r.result_available_until>clock_timestamp()
            AND r.return_binding=$3 AND EXISTS(
              SELECT 1 FROM casework_review_carried_approvals c WHERE c.request_id=$1
              AND c.stage_index=d.stage_index AND c.from_request_id=d.request_id
              AND c.actor_issuer=d.actor_issuer AND c.actor_subject=d.actor_subject
              AND c.approved_digest=r.subject_digest AND c.carried_digest=$4)))
        ORDER BY d.stage_index FOR SHARE OF r";
    let rows = tx
        .query(
            approvals,
            &[
                &record.request_id,
                &i32::try_from(until).map_err(|_| Error::Corrupt)?,
                &record.return_binding,
                &record.subject.digest.as_str(),
            ],
        )
        .await?;
    let serves =
        "SELECT 1 FROM casework_queue_service q JOIN casework_memberships m ON m.team_id=q.team_id
        WHERE q.queue_id=$1 AND m.issuer=$2 AND m.subject=$3 AND m.membership_kind=ANY($4)
        LIMIT 1 FOR SHARE OF q,m";
    let mut totals = vec![0usize; until];
    let mut reviewers = BTreeSet::new();
    for row in rows {
        let index = usize::try_from(row.get::<_, i32>(0)).map_err(|_| Error::Corrupt)?;
        let stage = policy.stages.get(index).ok_or(Error::Corrupt)?;
        let issuer: String = row.get(1);
        let subject: String = row.get(2);
        let profile: String = row.get(3);
        let queue: String = row.get(4);
        let kinds = config.membership_kinds(std::slice::from_ref(&profile));
        if !stage.deciding_profiles.contains(&profile)
            || queue != stage.queue
            || record
                .initiator
                .as_ref()
                .is_some_and(|p| p.issuer == issuer && p.subject == subject)
            || (!reviewers.insert((issuer.clone(), subject.clone()))
                && stage.exclude_previous_stage_reviewers)
            || tx
                .query_opt(serves, &[&queue, &issuer, &subject, &kinds])
                .await?
                .is_none()
        {
            return Ok(false);
        }
        totals[index] += 1;
    }
    Ok(totals
        .iter()
        .zip(&policy.stages)
        .all(|(n, s)| *n == usize::from(s.required_approvals)))
}

pub(super) async fn recheck(
    service: &CaseworkService,
    actor: &ActorContext,
    record: &ReviewRequestRecord,
    task_id: Uuid,
) -> Result<Option<ContentDigest>, Error> {
    if record.lifecycle != ReviewRequestLifecycle::Reviewing {
        return Ok(None);
    }
    let task = service.store.review_task(actor, task_id).await?;
    if task.request_id != record.request_id || !task.held_by_caller {
        return Err(Error::Invalid);
    }
    let producer = service
        .project
        .trusted_producers
        .iter()
        .find(|p| p.id == record.producer_id)
        .ok_or(Error::Invalid)?;
    ensure_review_producer_access(record, producer)?;
    let policy = record.policy.closure()?;
    if service
        .project
        .compile_policy(&policy.identity.id)
        .map_err(|_unavailable_return_policy| Error::PolicyMismatch)?
        .binding()
        != policy.binding()
    {
        return Err(Error::PolicyMismatch);
    }
    let person = record.initiator.as_ref().ok_or(Error::Corrupt)?;
    let initiator = HumanIdentity {
        issuer: person.issuer.clone(),
        subject: person.subject.clone(),
        principal_claim: producer
            .trusted_initiator_principal_claim
            .clone()
            .ok_or(Error::Invalid)?,
    };
    let filing = Filing {
        policy,
        producer,
        subject: &record.subject,
        initiator: &initiator,
        first: record.first_submitted_at.ok_or(Error::Corrupt)?,
        requester: &record.requester_reference,
        work_id: record.work_id,
    };
    let (binding, facts) = filing.observe(service).await?;
    let field = policy
        .formal_return()
        .ok_or(Error::Corrupt)?
        .replacement_field;
    if facts.get(field.as_str()) != Some(&json!(record.return_replaces)) {
        return Err(Error::SubmissionConflict);
    }
    Ok(Some(binding))
}

pub(super) async fn before_signature(
    tx: &Transaction<'_>,
    config: &CurrentConfiguration<'_>,
    record: &ReviewRequestRecord,
    decision: &DecisionKind,
    observation: Result<Option<ContentDigest>, Error>,
) -> Result<DateTime<Utc>, Error> {
    let policy = record.policy.closure()?;
    let controls = policy.formal_return().ok_or(Error::Corrupt)?;
    let case = case_key(&record.subject, &policy.identity.id)?;
    tx.query_one(
        "SELECT pg_advisory_xact_lock(hashtextextended($1,3))",
        &[&case.as_str()],
    )
    .await?;
    let latest =
        "SELECT COALESCE(max(return_round),0) FROM casework_review_work_keys WHERE return_case=$1";
    let round: i64 = tx.query_one(latest, &[&case.as_str()]).await?.get(0);
    if observation?.as_ref().map(ContentDigest::as_str) != record.return_binding.as_deref()
        || round != i64::from(record.work_round)
    {
        return Err(Error::SubmissionConflict);
    }
    if matches!(decision, DecisionKind::ChangesRequested { .. })
        && controls.escalation_queue(record.work_round).is_some()
    {
        return Err(Error::SubmissionConflict);
    }
    let index = usize::from(record.active_stage.ok_or(Error::Corrupt)?);
    let resumed = "SELECT EXISTS(SELECT 1 FROM casework_review_history
        WHERE request_id=$1 AND kind='review-resumed-at-stage')";
    if index > 0
        && record.work_round > 1
        && tx
            .query_one(resumed, &[&record.request_id])
            .await?
            .get::<_, bool>(0)
        && !eligible(tx, config, record, index).await?
    {
        return Err(Error::Blocked(
            "an earlier approval is no longer eligible".into(),
        ));
    }
    Ok(DateTime::<Utc>::MAX_UTC)
}
