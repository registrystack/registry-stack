// SPDX-License-Identifier: Apache-2.0
//! An elapsed deadline belongs to the whole review. The admission interval is
//! immutable, independent of staffing, policy clocks and the producer's clock.
use super::*;

impl ReviewRequestRecord {
    pub(super) fn timed_binding(&self) -> Option<TimedReviewRequestAccepted> {
        Some(TimedReviewRequestAccepted {
            accepted: accepted(self),
            created_at: self.created_at,
            due_at: self.expires_at?,
        })
    }

    pub(super) fn is_due(&self, now: DateTime<Utc>) -> bool {
        self.expires_at.is_some_and(|due_at| now >= due_at)
    }

    pub(super) fn check_result(
        &self,
        result: &TimedReviewResult,
    ) -> Result<(), ReviewRuntimeError> {
        if self.return_binding.is_some()
            && result.status
                == TimedReviewResultStatus::Review(ReviewResultStatus::ChangesRequested)
        {
            self.policy
                .closure()?
                .validate_return(
                    result.outcome.as_deref(),
                    result.public_reason.as_deref(),
                    result.result.as_ref(),
                )
                .map_err(|_invalid_stored_return| ReviewRuntimeError::Corrupt)?;
        }
        let form = if result.status == TimedReviewResultStatus::Review(ReviewResultStatus::Approved)
            && (result.result.is_some()
                || self.policy.readable().is_some_and(|policy| {
                    policy.outcomes.iter().any(|outcome| {
                        outcome.result_required && Some(&outcome.id) == result.outcome.as_ref()
                    })
                })) {
            self.policy
                .closure()?
                .validate_approval(
                    result
                        .outcome
                        .as_deref()
                        .ok_or(ReviewRuntimeError::Corrupt)?,
                    result.public_reason.as_deref(),
                    result.result.as_ref(),
                    self.result_constraints.as_ref(),
                )
                .map_err(|_invalid_stored_approval| ReviewRuntimeError::Corrupt)?;
            Some(&self.policy.binding)
        } else {
            None
        };
        match self.timed_binding() {
            Some(expected) => result.check_for_with_approval_form(&expected, form),
            None if result.status == TimedReviewResultStatus::Expired => {
                return Err(ReviewRuntimeError::Corrupt)
            }
            None => result.check_with_approval_form(form),
        }
        .map_err(|_inconsistent_stored_result| ReviewRuntimeError::Corrupt)
    }
}

/// Read the database wall clock after waiting for the request lock. Neither
/// transaction_timestamp() nor the HTTP arrival time accounts for that wait.
pub(super) async fn owner_time(tx: &Transaction<'_>) -> Result<DateTime<Utc>, ReviewRuntimeError> {
    Ok(tx.query_one("SELECT clock_timestamp()", &[]).await?.get(0))
}

pub(super) async fn read_acceptance(
    tx: &Transaction<'_>,
    record: &ReviewRequestRecord,
) -> Result<ReviewAcceptance, ReviewRuntimeError> {
    let reservation = tx
        .query_opt(
            "SELECT recovery_deadline FROM casework_review_submission_reservations
             WHERE request_id=$1 AND producer_id=$2 AND submission_digest=$3",
            &[
                &record.request_id,
                &record.producer_id,
                &record.submission_digest.as_str(),
            ],
        )
        .await?
        .ok_or(ReviewRuntimeError::ResultExpired)?;
    let value = ReviewAcceptance {
        accepted: accepted(record),
        created_at: record.created_at,
        due_at: record.expires_at,
        recovery_deadline: reservation.get(0),
        available_until: record.result_available_until,
    };
    value
        .check()
        .map_err(|_invalid_stored_binding| ReviewRuntimeError::Corrupt)?;
    Ok(value)
}

impl CaseworkService {
    pub async fn create_timed_review_request(
        &self,
        actor: &ActorContext,
        timed: TimedReviewCreateRequest,
        idempotency_key: &str,
    ) -> Result<ReviewCreateOutcome<TimedReviewRequestAccepted>, ReviewRuntimeError> {
        timed.check().map_err(invalid_review_input)?;
        let admission = self.producer_for_create(actor, &timed.request)?;
        let producer = &admission.producer;
        let digest = timed_submission_digest(&producer.id, &timed.request.subject.source, &timed)
            .map_err(invalid_review_input)?;
        let seconds = timed.expires_after_seconds;
        let outcome = self
            .create_bound_review(
                actor,
                producer,
                timed.request,
                digest,
                Some(seconds),
                None,
                None,
                idempotency_key,
            )
            .await?;
        // Never reconstruct a due time on recovery, even under a different key.
        let record = load_request_client(
            &self.store.client().await?,
            producer,
            outcome.accepted.request_id,
        )
        .await?;
        ensure_review_result_retained(&record)?;
        let accepted = record.timed_binding().ok_or(ReviewRuntimeError::Corrupt)?;
        if accepted.accepted != outcome.accepted || accepted.check_duration(seconds).is_err() {
            return Err(ReviewRuntimeError::Corrupt);
        }
        Ok(ReviewCreateOutcome {
            accepted,
            producer_id: outcome.producer_id,
            recovered: outcome.recovered,
        })
    }

    /// A receipt does not yet know how long a future result will be retained.
    /// Read both clocks under one lock to avoid combining two different states.
    pub async fn review_acceptance(
        &self,
        actor: &ActorContext,
        request_id: Uuid,
    ) -> Result<ReviewAcceptance, ReviewRuntimeError> {
        let admission = self.producer_for_actor(actor)?;
        let mut client = self.store.client().await?;
        let tx = client.transaction().await?;
        let record = load_request(&tx, &admission.producer, request_id, true).await?;
        ensure_review_result_retained(&record)?;
        let value = read_acceptance(&tx, &record).await?;
        tx.commit().await?;
        Ok(value)
    }

    /// Recover an already committed acceptance after a lost acknowledgement.
    /// A miss cannot establish that a concurrent submission did not commit.
    pub async fn lookup_review_acceptance(
        &self,
        actor: &ActorContext,
        idempotency_key: &str,
        digest: &SubmissionDigest,
    ) -> Result<(String, ReviewAcceptance), ReviewRuntimeError> {
        let audit = self
            .store
            .begin_audit(crate::audit::request_record(
                "review-acceptance-read",
                Some(actor),
                &actor.profile_id,
                json!({}),
            ))
            .await?;
        let outcome = self
            .read_recorded_acceptance(actor, idempotency_key, digest)
            .await;
        audit
            .conclude_without_change(crate::audit::review_read_outcome(&outcome))
            .await?;
        outcome
    }

    async fn read_recorded_acceptance(
        &self,
        actor: &ActorContext,
        idempotency_key: &str,
        digest: &SubmissionDigest,
    ) -> Result<(String, ReviewAcceptance), ReviewRuntimeError> {
        let producer = self.producer_for_actor(actor)?.producer;
        let resource = format!("review-producer:{}", producer.id);
        let mut client = self.store.client().await?;
        // Match one retained receipt, request and reservation in a single
        // read-only snapshot. Never run the creation or settlement path.
        let tx = client
            .build_transaction()
            .read_only(true)
            .isolation_level(tokio_postgres::IsolationLevel::RepeatableRead)
            .start()
            .await?;
        let row = tx
            .query_opt(
                "SELECT review_request_id,response FROM casework_idempotency
             WHERE issuer=$1 AND subject=$2 AND profile_id=$3 AND operation='review.create'
               AND resource=$4 AND idempotency_key=$5 AND request_hash=$6
               AND response IS NOT NULL AND review_request_id IS NOT NULL",
                &[
                    &actor.principal.issuer,
                    &actor.principal.subject,
                    &actor.profile_id,
                    &resource,
                    &idempotency_key,
                    &digest.as_str(),
                ],
            )
            .await?
            .ok_or(ReviewRuntimeError::NotFound)?;
        let record = load_request(&tx, &producer, row.get(0), false).await?;
        if record.result_erased_at.is_some()
            || &record.submission_digest != digest
            || row.get::<_, Value>(1) != serde_json::to_value(accepted(&record))?
        {
            return Err(ReviewRuntimeError::NotFound);
        }
        let value = read_acceptance(&tx, &record).await?;
        let now = owner_time(&tx).await?;
        if value.recovery_deadline <= now
            || (record.lifecycle != ReviewRequestLifecycle::Reviewing
                && value.available_until.is_none_or(|end| end <= now))
        {
            return Err(ReviewRuntimeError::ResultExpired);
        }
        tx.commit().await?;
        Ok((producer.id, value))
    }

    /// The caller can only present the original acceptance. It cannot provide
    /// the current time, change the interval, or select a terminal status.
    pub async fn settle_review_expiry(
        &self,
        actor: &ActorContext,
        request_id: Uuid,
        expected: TimedReviewRequestAccepted,
    ) -> Result<ReviewResultRead, ReviewRuntimeError> {
        let admission = self.producer_for_actor(actor)?;
        expected.check().map_err(invalid_review_input)?;
        if expected.accepted.request_id != request_id {
            return Err(ReviewRuntimeError::NotFound);
        }
        let mut audit = self
            .store
            .begin_audit(crate::audit::request_record(
                "review-expiry-checked",
                Some(actor),
                &actor.profile_id,
                json!({"reviewRequestId":request_id}),
            ))
            .await?;
        let mut client = self.store.client().await?;
        let tx = client.transaction().await?;
        let record = load_request(&tx, &admission.producer, request_id, true).await?;
        let response = if ensure_review_result_retained(&record).is_err() {
            audit.record_outcome(crate::audit::AuditOutcome::Unchanged);
            ReviewResultRead::Expired
        } else if record.timed_binding() != Some(expected) {
            return Err(ReviewRuntimeError::NotFound);
        } else if record.lifecycle != ReviewRequestLifecycle::Reviewing {
            let result = load_result(&tx, &record).await?;
            audit.record_outcome(crate::audit::AuditOutcome::Replayed);
            ReviewResultRead::Available(Box::new(result))
        } else {
            let now = owner_time(&tx).await?;
            if record.is_due(now) {
                let result = expire_review(&tx, &record, now, &mut audit).await?;
                ReviewResultRead::Available(Box::new(result))
            } else {
                audit.record_outcome(crate::audit::AuditOutcome::Unchanged);
                ReviewResultRead::Pending
            }
        };
        audit.commit(tx).await?.settle(client).await?;
        Ok(response)
    }
}

/// Caller holds the request for update. Use the same terminal result, outbox,
/// ask closure and audit path as a decision, without creating any decision.
pub(super) async fn expire_review(
    tx: &Transaction<'_>,
    record: &ReviewRequestRecord,
    now: DateTime<Utc>,
    audit: &mut crate::audit::AuditOperation,
) -> Result<TimedReviewResult, ReviewRuntimeError> {
    if record.lifecycle != ReviewRequestLifecycle::Reviewing || !record.is_due(now) {
        return Err(ReviewRuntimeError::Corrupt);
    }
    let result = settle_review(
        tx,
        record,
        TimedReviewResultStatus::Expired,
        None,
        None,
        None,
        now,
    )
    .await?;
    let event_id = Uuid::new_v4();
    tx.execute(
        "INSERT INTO casework_review_history(event_id,request_id,task_id,kind,actor_ref,detail,occurred_at)
         VALUES($1,$2,NULL,'review-expired',NULL,'{}'::jsonb,$3)",
        &[&event_id,&record.request_id,&now],
    ).await?;
    audit.record(
        event_id,
        json!({
            "event":"casework.review-expired", "profileId":"system:clocks",
            "reviewRequestId":record.request_id, "resultId":result.result_id,
        }),
    )?;
    ask_clocks::audit_events(tx, record.request_id, audit).await?;
    Ok(result)
}

impl PostgresStore {
    /// A bounded pass uses the existing maintenance worker. An early, lost or
    /// delayed producer wake cannot keep an unanswered review open forever.
    pub(super) async fn expire_due_reviews(
        &self,
        maximum: usize,
        stop: MaintenanceStop<'_>,
    ) -> Result<usize, ReviewRuntimeError> {
        let limit =
            i64::try_from(maximum.clamp(1, 100)).map_err(|_| ReviewRuntimeError::Invalid)?;
        let candidates = self
            .client()
            .await?
            .query(
                "SELECT request_id FROM casework_review_requests
             WHERE lifecycle='reviewing' AND expires_at <= statement_timestamp()
             ORDER BY expires_at,request_id LIMIT $1",
                &[&limit],
            )
            .await?;
        let mut expired = 0;
        for row in stop.pending(candidates) {
            let id: Uuid = row.get(0);
            let mut audit = self.begin_background_audit().await?;
            let mut client = self.client().await?;
            let tx = client.transaction().await?;
            let query =
                request_query("request_id=$1 AND lifecycle='reviewing' FOR UPDATE SKIP LOCKED");
            if let Some(row) = tx.query_opt(&query, &[&id]).await? {
                let record = request_from_row(&row)?;
                let now = owner_time(&tx).await?;
                if record.is_due(now) {
                    expire_review(&tx, &record, now, &mut audit).await?;
                    expired += 1;
                }
            }
            audit.commit(tx).await?.settle(client).await?;
        }
        Ok(expired)
    }
}
