// SPDX-License-Identifier: Apache-2.0
//! Deployment-wide observation of retained metadata and single-wake recovery.
//! No context provider, subject binding, result payload or receiver address is read.
use super::*;
use crate::audit::{request_record, AuditOutcome};

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct RequestQuery {
    state: Option<OperatorReviewState>,
    min_age_seconds: Option<u32>,
    cursor: Option<Uuid>,
    pub(crate) limit: Option<usize>,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct DeliveryQuery {
    request_id: Option<Uuid>,
    state: Option<CompletionDeliveryState>,
    min_age_seconds: Option<u32>,
    cursor: Option<Uuid>,
    pub(crate) limit: Option<usize>,
}

impl CaseworkService {
    async fn operator_read<T>(
        &self,
        actor: &ActorContext,
        event: &str,
        identifiers: Value,
        read: impl std::future::Future<Output = Result<T, ReviewRuntimeError>>,
    ) -> Result<T, ReviewRuntimeError> {
        if !matches!(
            actor.role,
            CaseworkActsAs::Operator | CaseworkActsAs::Recovery
        ) {
            return Err(ReviewRuntimeError::Forbidden(FailedCheck::Operation));
        }
        let audit = self
            .store
            .begin_audit(request_record(
                event,
                Some(actor),
                &actor.profile_id,
                identifiers,
            ))
            .await?;
        let result = read.await;
        let outcome = match &result {
            Ok(_) => AuditOutcome::Succeeded,
            Err(ReviewRuntimeError::NotFound) => AuditOutcome::Refused,
            Err(_) => AuditOutcome::Failed,
        };
        audit.conclude_without_change(outcome).await?;
        result
    }

    pub(crate) async fn operator_review_requests(
        &self,
        actor: &ActorContext,
        query: RequestQuery,
        limit: usize,
    ) -> Result<OperatorReviewRequestPage, ReviewRuntimeError> {
        self.operator_read(actor, "operator-review-requests-read", json!({}), async {
            let mut items = self.store.operator_request_rows(None, query, limit).await?;
            let next_cursor = next_cursor(&mut items, limit, |row| row.request_id);
            Ok(OperatorReviewRequestPage { items, next_cursor })
        })
        .await
    }

    pub(crate) async fn operator_review_request(
        &self,
        actor: &ActorContext,
        id: Uuid,
    ) -> Result<OperatorReviewRequest, ReviewRuntimeError> {
        self.operator_read(
            actor,
            "operator-review-request-read",
            json!({"reviewRequestId": id}),
            async {
                self.store
                    .operator_request_rows(Some(id), RequestQuery::default(), 1)
                    .await?
                    .pop()
                    .ok_or(ReviewRuntimeError::NotFound)
            },
        )
        .await
    }

    pub(crate) async fn completion_deliveries(
        &self,
        actor: &ActorContext,
        query: DeliveryQuery,
        limit: usize,
    ) -> Result<CompletionDeliveryPage, ReviewRuntimeError> {
        let identifiers = match query.request_id {
            Some(id) => json!({"reviewRequestId": id}),
            None => json!({}),
        };
        self.operator_read(
            actor,
            "operator-completion-deliveries-read",
            identifiers,
            async {
                let mut items = self
                    .store
                    .operator_delivery_rows(None, query, limit, &[])
                    .await?;
                let next_cursor = next_cursor(&mut items, limit, |row| row.event_id);
                Ok(CompletionDeliveryPage { items, next_cursor })
            },
        )
        .await
    }

    pub(crate) async fn completion_delivery(
        &self,
        actor: &ActorContext,
        id: Uuid,
    ) -> Result<CompletionDelivery, ReviewRuntimeError> {
        self.operator_read(
            actor,
            "operator-completion-delivery-read",
            json!({"completionEventId": id}),
            async {
                self.store
                    .operator_delivery_rows(
                        Some(id),
                        DeliveryQuery::default(),
                        1,
                        if actor.role == CaseworkActsAs::Recovery {
                            &self.completion_destinations
                        } else {
                            &[]
                        },
                    )
                    .await?
                    .pop()
                    .ok_or(ReviewRuntimeError::NotFound)
            },
        )
        .await
    }
}

fn next_cursor<T>(items: &mut Vec<T>, limit: usize, id: impl Fn(&T) -> Uuid) -> Option<Uuid> {
    if items.len() <= limit {
        return None;
    }
    items.truncate(limit);
    items.last().map(id)
}

impl PostgresStore {
    async fn operator_request_rows(
        &self,
        id: Option<Uuid>,
        query: RequestQuery,
        limit: usize,
    ) -> Result<Vec<OperatorReviewRequest>, ReviewRuntimeError> {
        let rows = self
            .client()
            .await?
            .query(
                "SELECT request_id,lifecycle='reviewing',created_at
                 FROM casework_review_requests r
                 WHERE ($1::uuid IS NULL OR request_id=$1)
                   AND ($2::uuid IS NULL OR request_id>$2)
                   AND ($3::boolean IS NULL OR (lifecycle='reviewing')=$3)
                   AND ($4::float8 IS NULL OR created_at<=now()-make_interval(secs => $4))
                   AND result_erased_at IS NULL
                   AND (lifecycle='reviewing' OR (result_available_until>now() AND EXISTS (
                       SELECT 1 FROM casework_review_results s
                       WHERE s.request_id=r.request_id AND s.available_until>now()
                   )))
                 ORDER BY request_id LIMIT $5",
                &[
                    &id,
                    &query.cursor,
                    &query.state.map(|s| s == OperatorReviewState::Reviewing),
                    &query.min_age_seconds.map(f64::from),
                    &i64::try_from(limit + 1).map_err(|_| ReviewRuntimeError::Invalid)?,
                ],
            )
            .await?;
        Ok(rows
            .into_iter()
            .map(|row| OperatorReviewRequest {
                request_id: row.get(0),
                state: if row.get(1) {
                    OperatorReviewState::Reviewing
                } else {
                    OperatorReviewState::Closed
                },
                created_at: row.get(2),
            })
            .collect())
    }

    async fn operator_delivery_rows(
        &self,
        id: Option<Uuid>,
        query: DeliveryQuery,
        limit: usize,
        recovery_destinations: &[String],
    ) -> Result<Vec<CompletionDelivery>, ReviewRuntimeError> {
        // The dispatcher stores retries as pending jobs with an attempt.
        // Filter on that public state before taking the page, including the
        // single look-ahead row used to decide whether there is a next page.
        let rows = self
            .client()
            .await?
            .query(
                "WITH deliveries AS (
                     SELECT d.event_id,d.request_id,
                            CASE WHEN d.state='pending' AND d.attempt>0 THEN 'retrying'
                                 ELSE d.state END AS delivery_state,
                            d.attempt,d.last_failure_class,e.completed_at,d.updated_at,
                            CASE WHEN d.state='dead-lettered' AND d.destination_id=ANY($7)
                                      AND d.generation<9223372036854775807
                                 THEN d.generation END AS redelivery_generation
                     FROM casework_review_completion_outbox d
                     JOIN casework_review_terminal_events e USING (event_id,request_id)
                     JOIN casework_review_requests r USING (request_id)
                     JOIN casework_review_results s USING (request_id,result_id)
                     WHERE ($1::uuid IS NULL OR d.event_id=$1)
                       AND ($2::uuid IS NULL OR d.event_id>$2)
                       AND ($3::uuid IS NULL OR d.request_id=$3)
                       AND ($4::float8 IS NULL OR e.completed_at<=now()-make_interval(secs => $4))
                       AND d.retained_until>now() AND e.retained_until>now()
                       AND r.result_erased_at IS NULL AND r.result_available_until>now()
                       AND s.available_until>now()
                 )
                 SELECT event_id,request_id,delivery_state,attempt,last_failure_class,
                        completed_at,updated_at,redelivery_generation
                 FROM deliveries
                 WHERE ($5::text IS NULL OR delivery_state=$5)
                 ORDER BY event_id LIMIT $6",
                &[
                    &id,
                    &query.cursor,
                    &query.request_id,
                    &query.min_age_seconds.map(f64::from),
                    &query.state.map(CompletionDeliveryState::as_str),
                    &i64::try_from(limit + 1).map_err(|_| ReviewRuntimeError::Invalid)?,
                    &recovery_destinations,
                ],
            )
            .await?;
        rows.into_iter()
            .map(|row| {
                let state = CompletionDeliveryState::deserialize(Value::String(row.get(2)))
                    .map_err(|_| ReviewRuntimeError::Corrupt)?;
                Ok(CompletionDelivery {
                    event_id: row.get(0),
                    request_id: row.get(1),
                    state,
                    attempts: u16::try_from(row.get::<_, i16>(3))
                        .map_err(|_| ReviewRuntimeError::Corrupt)?,
                    last_failure_class: row
                        .get::<_, Option<&str>>(4)
                        .map(CompletionFailureClass::from_stored),
                    completed_at: row.get(5),
                    updated_at: row.get(6),
                    redelivery_generation: row.get(7),
                })
            })
            .collect()
    }
}

impl CaseworkService {
    pub(crate) async fn redeliver_completion(
        &self,
        actor: &ActorContext,
        id: Uuid,
        generation: i64,
        key: &str,
        reason: CompletionRedeliveryReason,
    ) -> Result<(), ReviewRuntimeError> {
        if actor.role != CaseworkActsAs::Recovery {
            return Err(ReviewRuntimeError::Forbidden(FailedCheck::Operation));
        }
        let mut audit = self
            .store
            .begin_audit_for(
                Some(actor),
                "completion-redelivery",
                json!({"completionEventId": id, "redeliveryReasonCode":reason.as_str(),
                   "redeliveryGeneration":generation}),
            )
            .await?;
        let mut client = self.store.client().await?;
        let transaction = client.transaction().await?;
        let result = self
            .queue_redelivery(&transaction, actor, id, generation, key, reason)
            .await;
        match result {
            Ok(outcome) => {
                audit.record_outcome(outcome);
                audit.commit(transaction).await?.settle(client).await?;
                Ok(())
            }
            Err(error) => {
                transaction.rollback().await?;
                let outcome = match error {
                    ReviewRuntimeError::Store(_) | ReviewRuntimeError::Corrupt => {
                        AuditOutcome::Failed
                    }
                    _ => AuditOutcome::Refused,
                };
                audit.conclude_without_change(outcome).await?;
                Err(error)
            }
        }
    }

    async fn queue_redelivery(
        &self,
        transaction: &Transaction<'_>,
        actor: &ActorContext,
        id: Uuid,
        generation: i64,
        key: &str,
        reason: CompletionRedeliveryReason,
    ) -> Result<AuditOutcome, ReviewRuntimeError> {
        const OPERATION: &str = "review.completion-redelivery";
        // Lock the request before its outbox row, as retention does. Check
        // the window after waiting for either lock, even on an exact retry.
        let row = transaction
            .query_opt(
                "WITH locked AS MATERIALIZED (
                SELECT r.request_id, LEAST(d.retained_until, e.retained_until,
                        r.result_available_until, s.available_until) AS live_until
                FROM casework_review_requests r
                JOIN casework_review_completion_outbox d USING (request_id)
                JOIN casework_review_terminal_events e USING (event_id,request_id)
                JOIN casework_review_results s USING (request_id,result_id)
                WHERE d.event_id=$1 AND r.result_erased_at IS NULL
                  AND r.result_available_until IS NOT NULL
                FOR UPDATE OF r,d
             ) SELECT request_id,live_until FROM locked WHERE live_until>clock_timestamp()",
                &[&id],
            )
            .await?
            .ok_or(ReviewRuntimeError::NotFound)?;
        let request_id: Uuid = row.get(0);
        let live_until: DateTime<Utc> = row.get(1);
        let resource = id.to_string();
        let hash = review_request_hash(&(generation.to_string(), reason.as_str()))?;
        if review_idempotent_response(transaction, actor, OPERATION, &resource, key, &hash)
            .await?
            .is_some()
        {
            return Ok(AuditOutcome::Replayed);
        }
        // Reset one dispatch generation inside the receipt transaction. A
        // dead letter has no lease or next attempt. Neither the wake identity
        // nor any of its original recipient and retention bindings change.
        let changed = transaction
            .execute(
                "UPDATE casework_review_completion_outbox
                SET generation=generation+1, state='pending', attempt=0,
                    next_attempt_at=statement_timestamp(), updated_at=statement_timestamp(),
                    dead_lettered_at=NULL, expired_at=NULL, last_failure_class=NULL
              WHERE event_id=$1 AND generation=$2 AND generation<9223372036854775807
                AND state='dead-lettered' AND destination_id=ANY($3)
                AND $4::timestamptz>statement_timestamp()",
                &[
                    &id,
                    &generation,
                    &self.completion_destinations.as_ref(),
                    &live_until,
                ],
            )
            .await?;
        if changed != 1 {
            return Err(ReviewRuntimeError::RevisionConflict);
        }
        insert_review_idempotency(
            transaction,
            request_id,
            actor,
            OPERATION,
            &resource,
            key,
            &hash,
            &json!({}),
        )
        .await?;
        Ok(AuditOutcome::Queued)
    }
}
