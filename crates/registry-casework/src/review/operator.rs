// SPDX-License-Identifier: Apache-2.0
//! Deployment-wide observation of retained Casework metadata. No context
//! provider, subject binding, result payload or delivery destination is read.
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
        if actor.role != CaseworkActsAs::Operator {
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
                    .operator_delivery_rows(None, query, limit)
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
                    .operator_delivery_rows(Some(id), DeliveryQuery::default(), 1)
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
                            d.attempt,d.last_failure_class,e.completed_at,d.updated_at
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
                        completed_at,updated_at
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
                })
            })
            .collect()
    }
}
