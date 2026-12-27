// SPDX-License-Identifier: Apache-2.0
//! Close and every path that can accept a key take the same transaction
//! lock. The key may have no receipt yet, so locking a receipt is insufficient.
use super::*;

pub(super) async fn lock_key(
    tx: &Transaction<'_>,
    producer: &str,
    key: &str,
) -> Result<ContentDigest, ReviewRuntimeError> {
    if key.is_empty() || key.len() > MAXIMUM_CASEWORK_IDEMPOTENCY_KEY_BYTES {
        return Err(ReviewRuntimeError::Invalid);
    }
    let digest = review_submission_key_digest(producer, key);
    tx.query_one(
        "SELECT pg_advisory_xact_lock(hashtextextended($1,1))",
        &[&digest.as_str()],
    )
    .await?;
    Ok(digest)
}

/// A closed, admitted key can still recover its original receipt. No new
/// receipt (including an alias of another key's reservation) may use it.
pub(super) async fn refuse_closed_key(
    tx: &Transaction<'_>,
    key: &ContentDigest,
) -> Result<(), ReviewRuntimeError> {
    if tx
        .query_opt(
            "SELECT 1 FROM casework_review_submission_closures WHERE key_digest=$1
           UNION SELECT 1 FROM casework_review_work_keys WHERE key_digest=$1",
            &[&key.as_str()],
        )
        .await?
        .is_some()
    {
        return Err(ReviewRuntimeError::IdempotencyConflict);
    }
    Ok(())
}

impl CaseworkService {
    /// Withdraw this producer's submission by the original key, without
    /// creating any work or reading its source. Existing results win.
    pub async fn close_review_submission(
        &self,
        actor: &ActorContext,
        key: &str,
        digest: &SubmissionDigest,
        selector: ReviewCloseRequest,
    ) -> Result<(String, ReviewSubmissionClosure), ReviewRuntimeError> {
        selector.check().map_err(|_| ReviewRuntimeError::Invalid)?;
        let producer = self.producer_for_actor(actor)?.producer;
        if producer.id != selector.producer
            || !producer.review_policies.contains(&selector.policy.id)
            || !producer.source_namespaces.contains(&selector.source)
        {
            return Err(ReviewRuntimeError::Forbidden(FailedCheck::Operation));
        }
        let mut audit = self
            .store
            .begin_audit(crate::audit::request_record(
                "review-submission-closed",
                Some(actor),
                &actor.profile_id,
                json!({}),
            ))
            .await?;
        let mut client = self.store.client().await?;
        let tx = client.transaction().await?;
        let key_digest = lock_key(&tx, &producer.id, key).await?;
        let binding = review_request_hash(&(
            &actor.principal.issuer,
            &actor.principal.subject,
            &actor.profile_id,
            &selector,
            digest,
        ))?;
        let receipt = if let Some(row) = tx
            .query_opt(
                "SELECT binding_digest,disposition,request_id
               FROM casework_review_submission_closures WHERE key_digest=$1",
                &[&key_digest.as_str()],
            )
            .await?
        {
            if row.get::<_, String>(0) != binding {
                return Err(ReviewRuntimeError::IdempotencyConflict);
            }
            audit.record_outcome(crate::audit::AuditOutcome::Replayed);
            match row.get::<_, String>(1).as_str() {
                "prevented" => ReviewSubmissionClosure::Prevented {
                    key_digest,
                    submission_digest: digest.clone(),
                },
                disposition @ ("cancelled" | "already-terminal") => {
                    let id = row
                        .get::<_, Option<Uuid>>(2)
                        .ok_or(ReviewRuntimeError::ResultExpired)?;
                    let record = load_request(&tx, &producer, id, true).await?;
                    ensure_review_result_retained(&record)?;
                    if record.lifecycle == ReviewRequestLifecycle::Reviewing
                        || record.submission_digest != *digest
                    {
                        return Err(ReviewRuntimeError::Corrupt);
                    }
                    let result = load_result(&tx, &record).await?;
                    admitted_receipt(&tx, key_digest, &record, result, disposition == "cancelled")
                        .await?
                }
                _ => return Err(ReviewRuntimeError::Corrupt),
            }
        } else {
            // Search the original producer namespace before treating absence
            // as prevention. A profile change must not conceal live work.
            let rows = tx
                .query(
                    "SELECT review_request_id,request_hash,response,
                        issuer=$3 AND subject=$4 AND profile_id=$5
                   FROM casework_idempotency
                  WHERE operation='review.create' AND resource=$1 AND idempotency_key=$2
                  LIMIT 2",
                    &[
                        &format!("review-producer:{}", producer.id),
                        &key,
                        &actor.principal.issuer,
                        &actor.principal.subject,
                        &actor.profile_id,
                    ],
                )
                .await?;
            let (disposition, request_id, receipt) = match rows.as_slice() {
                [] => {
                    if tx
                        .query_opt(
                            "SELECT 1 FROM casework_review_work_keys WHERE key_digest=$1",
                            &[&key_digest.as_str()],
                        )
                        .await?
                        .is_some()
                    {
                        return Err(ReviewRuntimeError::ResultExpired);
                    }
                    let current = self.review_policy_description(actor, &selector.policy.id)?;
                    if !selector.policy.matches(&current.binding()) {
                        return Err(ReviewRuntimeError::PolicyMismatch);
                    }
                    (
                        "prevented",
                        None,
                        ReviewSubmissionClosure::Prevented {
                            key_digest: key_digest.clone(),
                            submission_digest: digest.clone(),
                        },
                    )
                }
                [row] if row.get::<_, bool>(3) => {
                    if row.get::<_, String>(1) != digest.as_str() {
                        return Err(ReviewRuntimeError::IdempotencyConflict);
                    }
                    let id = row
                        .get::<_, Option<Uuid>>(0)
                        .ok_or(ReviewRuntimeError::Corrupt)?;
                    let evidence = row
                        .get::<_, Option<Value>>(2)
                        .ok_or(ReviewRuntimeError::IdempotencyExpired)?;
                    let record = load_request(&tx, &producer, id, true).await?;
                    ensure_review_result_retained(&record)?;
                    if record.submission_digest != *digest
                        || evidence != serde_json::to_value(accepted(&record))?
                        || record.subject.source != selector.source
                        || !selector.policy.matches(&record.policy.binding)
                    {
                        return Err(ReviewRuntimeError::SubmissionConflict);
                    }
                    let withdrawal = settle_withdrawal(
                        &tx,
                        &record,
                        actor,
                        "producer withdrew this submission",
                        &mut audit,
                    )
                    .await?;
                    let (disposition, result) = match withdrawal {
                        ReviewCancelResponse::Cancelled { result } => ("cancelled", result),
                        ReviewCancelResponse::AlreadyTerminal { result } => {
                            ("already-terminal", result)
                        }
                    };
                    let receipt = admitted_receipt(
                        &tx,
                        key_digest.clone(),
                        &record,
                        result,
                        disposition == "cancelled",
                    )
                    .await?;
                    (disposition, Some(id), receipt)
                }
                _ => return Err(ReviewRuntimeError::NotFound),
            };
            let event = Uuid::new_v4();
            tx.execute(
                "INSERT INTO casework_review_submission_closures
                    (key_digest,binding_digest,disposition,request_id,event_id)
                 VALUES($1,$2,$3,$4,$5)",
                &[
                    &key_digest.as_str(),
                    &binding,
                    &disposition,
                    &request_id,
                    &event,
                ],
            )
            .await?;
            audit.record(
                event,
                json!({
                    "event":"casework.review-submission-closed", "eventId":event,
                    "profileId":actor.profile_id,"outcome":disposition,
                }),
            )?;
            receipt
        };
        audit.commit(tx).await?.settle(client).await?;
        Ok((producer.id, receipt))
    }
}

async fn admitted_receipt(
    tx: &Transaction<'_>,
    key_digest: ContentDigest,
    record: &ReviewRequestRecord,
    result: TimedReviewResult,
    cancelled: bool,
) -> Result<ReviewSubmissionClosure, ReviewRuntimeError> {
    let mut acceptance = expiry::read_acceptance(tx, record).await?;
    // The pinned row was read before withdrawal. The result is the owner
    // value committed alongside it, including on the expiry path.
    if acceptance
        .available_until
        .is_some_and(|until| until != result.available_until)
        || (cancelled && result.status != ReviewResultStatus::Cancelled)
    {
        return Err(ReviewRuntimeError::Corrupt);
    }
    acceptance.available_until = Some(result.available_until);
    let acceptance = Box::new(acceptance);
    let result = Box::new(result);
    let submission_digest = record.submission_digest.clone();
    Ok(if cancelled {
        ReviewSubmissionClosure::Cancelled {
            key_digest,
            submission_digest,
            acceptance,
            result,
        }
    } else {
        ReviewSubmissionClosure::AlreadyTerminal {
            key_digest,
            submission_digest,
            acceptance,
            result,
        }
    })
}
