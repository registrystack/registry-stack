// SPDX-License-Identifier: Apache-2.0
//! A question belongs to its original task. Supplementary data never joins
//! the submitted facts, decision, work list, counters or producer result.
use super::*;
use registry_platform_yaml::LocalId;

type Result<T> = std::result::Result<T, ReviewRuntimeError>;

pub(super) async fn active(
    store: &PostgresStore,
    tx: &Transaction<'_>,
    record: &ReviewRequestRecord,
) -> Result<OfficeControls> {
    if record.lifecycle != ReviewRequestLifecycle::Reviewing || record.is_due(owner_time(tx).await?)
    {
        return Err(ReviewRuntimeError::NotFound);
    }
    ensure_review_result_retained(record)?;
    record.ensure_continues(&store.current_configuration()?)?;
    record
        .policy
        .closure()?
        .office_controls()
        .ok_or(ReviewRuntimeError::NotFound)
}

/// A declared requester profile admits a direct human. Check its current
/// authority and the exact original human binding before disclosing a row.
pub(super) async fn applicant(
    store: &PostgresStore,
    tx: &Transaction<'_>,
    actor: &ActorContext,
    id: Uuid,
) -> Result<(ReviewRequestRecord, OfficeControls)> {
    if actor.role != CaseworkActsAs::Requester {
        return Err(ReviewRuntimeError::NotFound);
    }
    let record = load_request_by_id(tx, id, true).await?;
    if record.initiator.as_ref() != Some(&actor.principal) {
        return Err(ReviewRuntimeError::NotFound);
    }
    let current = store.current_configuration()?;
    let producer = current
        .project
        .trusted_producers
        .iter()
        .find(|p| {
            p.id == record.producer_id
                && p.initiator_profile.as_ref() == Some(&actor.profile_id)
                && p.trusted_initiator_issuer.as_ref() == Some(&actor.principal.issuer)
        })
        .ok_or(ReviewRuntimeError::NotFound)?;
    ensure_review_producer_access(&record, producer)?;
    let controls = active(store, tx, &record).await?;
    let dependencies = &record.policy.closure()?.dependencies;
    let original = dependencies
        .trusted_producers
        .iter()
        .find(|p| p.id == producer.id)
        .ok_or(ReviewRuntimeError::NotFound)?;
    if original.initiator_profile != producer.initiator_profile
        || original.trusted_initiator_issuer != producer.trusted_initiator_issuer
        || original.trusted_initiator_principal_claim != producer.trusted_initiator_principal_claim
        || !current.initiator_claim_unchanged(&record.policy, &producer.id)
        || !dependencies
            .access_profiles
            .iter()
            .any(|p| p.id == actor.profile_id && current.project.access_profiles.contains(p))
    {
        return Err(ReviewRuntimeError::NotFound);
    }
    Ok((record, controls))
}

fn entry(
    record: &ReviewRequestRecord,
    controls: &OfficeControls,
    row: &tokio_postgres::Row,
) -> Result<ReviewFollowUp> {
    let question = LocalId::new(row.get::<_, String>("question"))
        .map_err(|_invalid_stored_question| ReviewRuntimeError::Corrupt)?;
    let rule = controls
        .questions
        .get(&question)
        .ok_or(ReviewRuntimeError::Corrupt)?;
    let reply = row
        .get::<_, Option<Value>>("reply")
        .map(serde_json::from_value)
        .transpose()?;
    if reply.as_ref().is_some_and(|r| !rule.accepts(r)) {
        return Err(ReviewRuntimeError::Corrupt);
    }
    Ok(ReviewFollowUp {
        request_id: record.request_id,
        followup_id: row.get("followup_id"),
        question,
        prompt: rule.prompt.clone(),
        optional: rule.optional,
        input: rule.input.clone(),
        asked_at: row.get("asked_at"),
        replied_at: row.get("replied_at"),
        reply,
    })
}

pub(super) async fn question(
    tx: &Transaction<'_>,
    record: &ReviewRequestRecord,
    controls: &OfficeControls,
    id: Uuid,
) -> Result<(Uuid, ReviewFollowUp)> {
    let stage = i32::from(record.active_stage.ok_or(ReviewRuntimeError::NotFound)?);
    let row = tx
        .query_opt(
            "SELECT q.* FROM casework_review_followups q
        JOIN casework_review_tasks t USING(task_id,request_id,stage_index)
        WHERE q.request_id=$1 AND q.followup_id=$2 AND q.stage_index=$3
          AND t.state IN ('open','claimed')",
            &[&record.request_id, &id, &stage],
        )
        .await?
        .ok_or(ReviewRuntimeError::NotFound)?;
    Ok((row.get("task_id"), entry(record, controls, &row)?))
}

pub(super) async fn ensure_answered(
    tx: &Transaction<'_>,
    policy: &ReviewPolicyClosure,
    request_id: Uuid,
    only_task: Option<Uuid>,
) -> Result<()> {
    let Some(office) = policy.office_controls() else {
        return Ok(());
    };
    for row in tx
        .query(
            "SELECT question FROM casework_review_followups
             WHERE request_id=$1 AND reply IS NULL AND ($2::uuid IS NULL OR task_id=$2)",
            &[&request_id, &only_task],
        )
        .await?
    {
        let key = LocalId::new(row.get::<_, String>(0))
            .map_err(|_invalid_stored_question| ReviewRuntimeError::Corrupt)?;
        if !office.questions.get(&key).is_some_and(|p| p.optional) {
            return Err(ReviewRuntimeError::ReviewAskAnswerRequired);
        }
    }
    Ok(())
}

async fn changed(
    tx: &Transaction<'_>,
    record: &ReviewRequestRecord,
    task_id: Uuid,
    actor: &ActorContext,
    question: &ReviewFollowUp,
    audit: &mut crate::audit::AuditOperation,
) -> Result<()> {
    let answered = question.reply.is_some();
    let time = question.replied_at.unwrap_or(question.asked_at);
    let kind = if answered {
        "follow-up-replied"
    } else {
        "follow-up-requested"
    };
    let event = Uuid::new_v4();
    tx.execute(
        "UPDATE casework_review_tasks SET revision=revision+1,updated_at=$2 WHERE task_id=$1",
        &[&task_id, &time],
    )
    .await?;
    tx.execute(
        "UPDATE casework_review_requests SET revision=revision+1,updated_at=$2 WHERE request_id=$1",
        &[&record.request_id, &time],
    )
    .await?;
    tx.execute("INSERT INTO casework_review_history(event_id,request_id,task_id,kind,actor_ref,detail,occurred_at)
        VALUES($1,$2,$3,$4,$5,$6,$7)", &[&event,&record.request_id,&task_id,&kind,&actor_reference(&actor.principal),
        &json!({"followupId":question.followup_id}),&time]).await?;
    audit.record(event,json!({"event":format!("casework.review-{kind}"),"reviewRequestId":record.request_id,
        "reviewTaskId":task_id,"reviewAskId":question.followup_id,"profileId":actor.profile_id,"actor":actor.principal}))?;
    Ok(())
}

impl CaseworkService {
    pub async fn task_followups(
        &self,
        actor: &ActorContext,
        task_id: Uuid,
    ) -> Result<ReviewFollowUps> {
        require_human_reviewer(actor)?;
        self.read_followups(actor, task_id, true).await
    }
    pub async fn applicant_followups(
        &self,
        actor: &ActorContext,
        request_id: Uuid,
    ) -> Result<ReviewFollowUps> {
        self.read_followups(actor, request_id, false).await
    }

    async fn read_followups(
        &self,
        actor: &ActorContext,
        id: Uuid,
        staff: bool,
    ) -> Result<ReviewFollowUps> {
        let mut audit = self
            .store
            .begin_audit(crate::audit::request_record(
                "review-follow-ups-read",
                Some(actor),
                &actor.profile_id,
                json!({}),
            ))
            .await?;
        let mut client = self.store.client().await?;
        let tx = client.transaction().await?;
        let (record, controls) = if staff {
            let record = files::held_task(&tx, actor, id).await?;
            let controls = active(&self.store, &tx, &record).await?;
            (record, controls)
        } else {
            applicant(&self.store, &tx, actor, id).await?
        };
        let stage = i32::from(record.active_stage.ok_or(ReviewRuntimeError::NotFound)?);
        let rows=tx.query("SELECT q.* FROM casework_review_followups q JOIN casework_review_tasks t USING(task_id,request_id,stage_index)
             WHERE q.request_id=$1 AND q.stage_index=$2 AND t.state IN ('open','claimed')
               AND ($3::uuid IS NULL OR q.task_id=$3) ORDER BY q.asked_at,q.followup_id",&[&record.request_id,&stage,&staff.then_some(id)]).await?;
        let items = rows
            .iter()
            .map(|r| entry(&record, &controls, r))
            .collect::<Result<Vec<_>>>()?;
        audit.record(
            Uuid::new_v4(),
            json!({"event":"casework.review-follow-ups-read","profileId":actor.profile_id,
            "actor":actor.principal,"reviewRequestId":record.request_id}),
        )?;
        audit.commit(tx).await?.settle(client).await?;
        Ok(ReviewFollowUps { items })
    }

    pub async fn request_followup(
        &self,
        actor: &ActorContext,
        task_id: Uuid,
        request: FollowUpRequest,
        revision: i64,
        key: &str,
    ) -> Result<ReviewFollowUp> {
        require_human_reviewer(actor)?;
        let mut audit = self
            .store
            .begin_audit(crate::audit::request_record(
                "review-follow-up-requested",
                Some(actor),
                &actor.profile_id,
                json!({"reviewTaskId":task_id}),
            ))
            .await?;
        let mut client = self.store.client().await?;
        let tx = client.transaction().await?;
        let record = files::held_task(&tx, actor, task_id).await?;
        let controls = active(&self.store, &tx, &record).await?;
        let stage = record.active_stage.ok_or(ReviewRuntimeError::NotFound)?;
        let rule = controls
            .questions
            .get(&request.question)
            .ok_or(ReviewRuntimeError::ReviewAskNotOffered)?;
        if record
            .policy
            .closure()?
            .stages
            .get(usize::from(stage))
            .is_none_or(|s| {
                s.id != rule.stage.as_str() || !s.deciding_profiles.contains(&actor.profile_id)
            })
        {
            return Err(ReviewRuntimeError::ReviewAskNotOffered);
        }
        let resource = format!("review-task:{task_id}");
        let hash = review_request_hash(&(revision, &request))?;
        let operation = "review.task.follow-up";
        if let Some(replay) =
            review_idempotent_response(&tx, actor, operation, &resource, key, &hash).await?
        {
            audit.record_outcome(crate::audit::AuditOutcome::Replayed);
            audit.commit(tx).await?.settle(client).await?;
            return Ok(serde_json::from_value(replay)?);
        }
        if tx
            .query_one(
                "SELECT revision FROM casework_review_tasks WHERE task_id=$1",
                &[&task_id],
            )
            .await?
            .get::<_, i64>(0)
            != revision
        {
            return Err(ReviewRuntimeError::RevisionConflict);
        }
        let now = owner_time(&tx).await?;
        if record.is_due(now) {
            return Err(ReviewRuntimeError::NotFound);
        }
        let row = tx
            .query_opt(
                "INSERT INTO casework_review_followups
            (followup_id,request_id,task_id,stage_index,question,asked_at)
            VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT(request_id,question) DO NOTHING RETURNING *",
                &[
                    &Uuid::new_v4(),
                    &record.request_id,
                    &task_id,
                    &i32::from(stage),
                    &request.question.as_str(),
                    &now,
                ],
            )
            .await?
            .ok_or(ReviewRuntimeError::ReviewAskAlreadyOpen)?;
        let opened = entry(&record, &controls, &row)?;
        changed(&tx, &record, task_id, actor, &opened, &mut audit).await?;
        insert_review_idempotency(
            &tx,
            record.request_id,
            actor,
            operation,
            &resource,
            key,
            &hash,
            &json!(opened),
        )
        .await?;
        audit.commit(tx).await?.settle(client).await?;
        Ok(opened)
    }

    pub async fn reply_followup(
        &self,
        actor: &ActorContext,
        request_id: Uuid,
        id: Uuid,
        reply: FollowUpReply,
        key: &str,
    ) -> Result<ReviewFollowUp> {
        let mut audit = self
            .store
            .begin_audit(crate::audit::request_record(
                "review-follow-up-replied",
                Some(actor),
                &actor.profile_id,
                json!({"reviewRequestId":request_id}),
            ))
            .await?;
        let resource = format!("review-follow-up:{id}");
        let hash = review_request_hash(&(request_id, &reply))?;
        let operation = "review.follow-up.reply";
        // Never hold the request lock across provider I/O. Only a file on
        // this question can be queried; repeat the authority and slot check.
        let mut verified = None;
        loop {
            let mut client = self.store.client().await?;
            let tx = client.transaction().await?;
            let (record, controls) = applicant(&self.store, &tx, actor, request_id).await?;
            let (task_id, prompt) = question(&tx, &record, &controls, id).await?;
            if let Some(replay) =
                review_idempotent_response(&tx, actor, operation, &resource, key, &hash).await?
            {
                audit.record_outcome(crate::audit::AuditOutcome::Replayed);
                audit.commit(tx).await?.settle(client).await?;
                return Ok(serde_json::from_value(replay)?);
            }
            if prompt.reply.is_some() {
                return Err(ReviewRuntimeError::ReviewAskNotOpen);
            }
            if !controls.questions[&prompt.question].accepts(&reply) {
                return Err(ReviewRuntimeError::Invalid);
            }
            if let FollowUpReply::File { file } = &reply {
                let current = files::check_supplement(&tx, task_id, id, file).await?;
                if let Some(expected) = verified {
                    if current != expected {
                        return Err(ReviewRuntimeError::FileNotAttached);
                    }
                } else {
                    tx.commit().await?;
                    drop(client);
                    self.verify_supplement(file).await?;
                    verified = Some(current);
                    continue;
                }
            }
            let now = owner_time(&tx).await?.max(prompt.asked_at);
            if record.is_due(now) {
                return Err(ReviewRuntimeError::NotFound);
            }
            if matches!(
                (&prompt.input, &reply),
                (FollowUpInput::File { .. }, FollowUpReply::Decline {})
            ) {
                files::discard_supplement(&tx, &record, task_id, id, actor, &mut audit).await?;
            }
            tx.execute(
                "UPDATE casework_review_followups SET reply=$2,replied_at=$3 WHERE followup_id=$1",
                &[&id, &json!(reply), &now],
            )
            .await?;
            let answered = ReviewFollowUp {
                reply: Some(reply),
                replied_at: Some(now),
                ..prompt
            };
            changed(&tx, &record, task_id, actor, &answered, &mut audit).await?;
            insert_review_idempotency(
                &tx,
                request_id,
                actor,
                operation,
                &resource,
                key,
                &hash,
                &json!(answered),
            )
            .await?;
            audit.commit(tx).await?.settle(client).await?;
            return Ok(answered);
        }
    }
}
