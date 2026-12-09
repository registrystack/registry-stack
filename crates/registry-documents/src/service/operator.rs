// SPDX-License-Identifier: Apache-2.0

//! Operator reads: the content verification jobs, erasure jobs, and hook
//! deliveries of the document policies whose `operatorProfiles` list the
//! caller's access profile.
//!
//! The scope is the caller's profile, never a request value, and every
//! query filters on it before the page is cut, so a page never carries,
//! counts, or skips another policy's work. A caller that operates no
//! policy, an item under a policy it does not operate, an unknown item, and
//! a malformed id answer the same `resource.not-found`. The views carry
//! identifiers, states, counts, and times: never content, a label, a
//! custodian, a grant recipient, a digest, a payload, or a URL.
//!
//! The reads change nothing and write no audit entry, like every other
//! metadata read; only a content release and a change are audited.

use chrono::{DateTime, Utc};
use registry_documents_core::{
    Caller, ErasureJobPage, ErasureJobView, HookDeliveryPage, HookDeliveryView, JobFailureClass,
    VerificationJobPage, VerificationJobView, WorkState,
};
use registry_platform_authcommon::FailedCheck;
use registry_platform_hooks::delivery::DeliveryFailureReason;
use registry_platform_yaml::LocalId;
use tokio_postgres::types::ToSql;
use tokio_postgres::Row;
use uuid::Uuid;

use super::{
    next_cursor, timestamp, unavailable, Cursor, DocumentService, PageRequest, ServiceError,
};
use crate::hooks::{
    grant_reference_pattern, version_reference_pattern, GRANT_ENTITY, VERSION_ENTITY,
};

/// The policies one caller operates, by id. Never empty: a caller that
/// operates none has no scope at all.
#[derive(Clone, Debug)]
pub struct OperatorScope {
    policies: Vec<String>,
}

/// Which items a query reads: one page of a list, or one item.
enum Selection<'a, K> {
    Page {
        state: Option<WorkState>,
        page: &'a PageRequest,
    },
    Item(K),
}

/// Why a dead-lettered job of a family whose policy allows `maximum`
/// attempts stopped, read from the attempts it used.
fn failure_class(state: WorkState, attempt: i16, maximum: i16) -> Option<JobFailureClass> {
    (state == WorkState::DeadLettered).then_some(if attempt >= maximum {
        JobFailureClass::AttemptsExhausted
    } else {
        JobFailureClass::FailedPermanently
    })
}

/// The columns both job families read, by position.
struct JobRow {
    version_id: Uuid,
    document_id: Uuid,
    policy_id: LocalId,
    state: WorkState,
    generation: u64,
    attempt: i16,
    updated_at: DateTime<Utc>,
    next_attempt_at: Option<DateTime<Utc>>,
    dead_lettered_at: Option<DateTime<Utc>>,
    reserved_at: DateTime<Utc>,
}

impl JobRow {
    fn from_row(row: &Row) -> Result<Self, String> {
        fn get<'a, T: tokio_postgres::types::FromSql<'a>>(
            row: &'a Row,
            index: usize,
        ) -> Result<T, String> {
            row.try_get(index).map_err(|error| error.to_string())
        }
        let state: String = get(row, 3)?;
        let generation: i64 = get(row, 4)?;
        let policy_id: String = get(row, 2)?;
        Ok(Self {
            version_id: get(row, 0)?,
            document_id: get(row, 1)?,
            policy_id: LocalId::new(policy_id).map_err(|error| error.to_string())?,
            state: WorkState::from_str_exact(&state).ok_or("an unknown job state")?,
            generation: u64::try_from(generation).map_err(|error| error.to_string())?,
            attempt: get(row, 5)?,
            updated_at: get(row, 6)?,
            next_attempt_at: get(row, 7)?,
            dead_lettered_at: get(row, 8)?,
            reserved_at: get(row, 9)?,
        })
    }

    fn cursor(&self) -> Cursor {
        Cursor {
            at: self.reserved_at,
            id: self.version_id,
        }
    }

    fn attempt(&self) -> Result<u32, String> {
        u32::try_from(self.attempt).map_err(|error| error.to_string())
    }

    fn verification_view(&self) -> Result<VerificationJobView, String> {
        Ok(VerificationJobView {
            version_id: self.version_id.to_string(),
            document_id: self.document_id.to_string(),
            policy_id: self.policy_id.clone(),
            state: self.state,
            generation: self.generation,
            attempt: self.attempt()?,
            failure_class: failure_class(
                self.state,
                self.attempt,
                crate::verification::MAXIMUM_ATTEMPTS,
            ),
            updated_at: timestamp(self.updated_at),
            next_attempt_at: self.next_attempt_at.map(timestamp),
            dead_lettered_at: self.dead_lettered_at.map(timestamp),
        })
    }

    fn erasure_view(&self, due_at: Option<DateTime<Utc>>) -> Result<ErasureJobView, String> {
        Ok(ErasureJobView {
            version_id: self.version_id.to_string(),
            document_id: self.document_id.to_string(),
            policy_id: self.policy_id.clone(),
            state: self.state,
            generation: self.generation,
            attempt: self.attempt()?,
            failure_class: failure_class(
                self.state,
                self.attempt,
                crate::erasure::MAXIMUM_ATTEMPTS,
            ),
            updated_at: timestamp(self.updated_at),
            next_attempt_at: self.next_attempt_at.map(timestamp),
            dead_lettered_at: self.dead_lettered_at.map(timestamp),
            due_at: due_at.map(timestamp),
        })
    }
}

/// The job columns [`JobRow::from_row`] reads, for a job `j` of version
/// `v` of document `d`.
const JOB_COLUMNS: &str = "j.version_id, d.document_id, d.policy_id, j.state, j.generation,
     j.attempt, j.updated_at, j.next_attempt_at, j.dead_lettered_at, v.reserved_at";

/// The scope, state, cursor, and item conditions every job query shares,
/// over parameters `$1` to `$5`, and its order and limit over `$6`. A
/// family's own value, if any, is `$7`.
const JOB_FILTER: &str = "d.policy_id = ANY($1)
     AND ($2::text IS NULL OR j.state = $2)
     AND ($3::timestamptz IS NULL OR (v.reserved_at, v.version_id) > ($3, $4))
     AND ($5::uuid IS NULL OR j.version_id = $5)
   ORDER BY v.reserved_at, v.version_id
   LIMIT $6";

/// The values of `$1` to `$6` of [`JOB_FILTER`] for `selection`.
struct JobParameters {
    state: Option<&'static str>,
    after: Option<DateTime<Utc>>,
    after_id: Uuid,
    item: Option<Uuid>,
    fetch: i64,
}

impl JobParameters {
    fn of(selection: &Selection<'_, Uuid>) -> Self {
        match selection {
            Selection::Page { state, page } => {
                let (after, after_id) = Cursor::bounds(page.cursor);
                Self {
                    state: state.map(WorkState::as_str),
                    after,
                    after_id,
                    item: None,
                    fetch: page.fetch(),
                }
            }
            Selection::Item(id) => Self {
                state: None,
                after: None,
                after_id: Uuid::nil(),
                item: Some(*id),
                fetch: 1,
            },
        }
    }
}

impl DocumentService {
    /// The policies `caller` operates. A caller whose profile no policy
    /// lists in `operatorProfiles` is answered as if the route named
    /// nothing, before anything of its request but its credential is read.
    pub fn operator_scope(&self, caller: &Caller) -> Result<OperatorScope, ServiceError> {
        let policies: Vec<String> = self
            .project
            .document_policies
            .iter()
            .filter(|(_, policy)| policy.operator_profiles.contains(&caller.profile_id))
            .map(|(id, _)| id.as_str().to_owned())
            .collect();
        if policies.is_empty() {
            return Err(ServiceError::concealed(FailedCheck::Visibility));
        }
        Ok(OperatorScope { policies })
    }

    /// The rows of one job family's query, read in one statement.
    async fn job_rows(
        &self,
        stage: &'static str,
        sql: &str,
        scope: &OperatorScope,
        selection: &Selection<'_, Uuid>,
        extra: &[&(dyn ToSql + Sync)],
    ) -> Result<Vec<Row>, ServiceError> {
        let parameters = JobParameters::of(selection);
        let mut values: Vec<&(dyn ToSql + Sync)> = vec![
            &scope.policies,
            &parameters.state,
            &parameters.after,
            &parameters.after_id,
            &parameters.item,
            &parameters.fetch,
        ];
        values.extend_from_slice(extra);
        let client = self.client().await?;
        client
            .query(sql, &values)
            .await
            .map_err(|error| unavailable(stage, &error))
    }

    async fn verification_rows(
        &self,
        scope: &OperatorScope,
        selection: &Selection<'_, Uuid>,
    ) -> Result<Vec<JobRow>, ServiceError> {
        let sql = format!(
            "SELECT {JOB_COLUMNS}
               FROM documents_verification_jobs AS j
               JOIN documents_versions AS v ON v.version_id = j.version_id
               JOIN documents_documents AS d ON d.document_id = v.document_id
              WHERE {current} AND {JOB_FILTER}",
            current = crate::verification::current_part_condition("$7"),
        );
        let rows = self
            .job_rows(
                "verification job read",
                &sql,
                scope,
                selection,
                &[&crate::verification::JOB_DOMAIN],
            )
            .await?;
        rows.iter()
            .map(JobRow::from_row)
            .collect::<Result<_, _>>()
            .map_err(|error| unavailable("verification job decode", &error))
    }

    /// One page of the verification jobs of the policies `scope` names, in
    /// `state` when one is given, in version reservation order. Only the
    /// job under each version's current verifier binding is listed.
    pub async fn verification_jobs(
        &self,
        scope: &OperatorScope,
        state: Option<WorkState>,
        page: &PageRequest,
    ) -> Result<VerificationJobPage, ServiceError> {
        let rows = self
            .verification_rows(scope, &Selection::Page { state, page })
            .await?;
        let next_cursor = next_cursor(&rows, page.limit, JobRow::cursor);
        let items = rows
            .iter()
            .take(page.limit as usize)
            .map(JobRow::verification_view)
            .collect::<Result<_, _>>()
            .map_err(|error| unavailable("verification job decode", &error))?;
        Ok(VerificationJobPage { items, next_cursor })
    }

    /// The verification job of `version_id` under its current verifier
    /// binding, when the version is held under a policy `scope` names.
    pub async fn verification_job(
        &self,
        scope: &OperatorScope,
        version_id: Uuid,
    ) -> Result<VerificationJobView, ServiceError> {
        let rows = self
            .verification_rows(scope, &Selection::Item(version_id))
            .await?;
        rows.first()
            .ok_or_else(|| ServiceError::concealed(FailedCheck::Visibility))?
            .verification_view()
            .map_err(|error| unavailable("verification job decode", &error))
    }

    async fn erasure_rows(
        &self,
        scope: &OperatorScope,
        selection: &Selection<'_, Uuid>,
    ) -> Result<Vec<(JobRow, Option<DateTime<Utc>>)>, ServiceError> {
        let sql = format!(
            "SELECT {JOB_COLUMNS}, v.erasure_due_at
               FROM documents_erasure_jobs AS j
               JOIN documents_versions AS v ON v.version_id = j.version_id
               JOIN documents_documents AS d ON d.document_id = v.document_id
              WHERE j.part = $7 AND {JOB_FILTER}"
        );
        let rows = self
            .job_rows(
                "erasure job read",
                &sql,
                scope,
                selection,
                &[&crate::erasure::JOB_PART],
            )
            .await?;
        rows.iter()
            .map(|row| {
                let due_at = row.try_get(10).map_err(|error| error.to_string())?;
                Ok((JobRow::from_row(row)?, due_at))
            })
            .collect::<Result<_, String>>()
            .map_err(|error| unavailable("erasure job decode", &error))
    }

    /// One page of the erasure jobs of the policies `scope` names, in
    /// `state` when one is given, in version reservation order.
    pub async fn erasure_jobs(
        &self,
        scope: &OperatorScope,
        state: Option<WorkState>,
        page: &PageRequest,
    ) -> Result<ErasureJobPage, ServiceError> {
        let rows = self
            .erasure_rows(scope, &Selection::Page { state, page })
            .await?;
        let next_cursor = next_cursor(&rows, page.limit, |(row, _)| row.cursor());
        let items = rows
            .iter()
            .take(page.limit as usize)
            .map(|(row, due_at)| row.erasure_view(*due_at))
            .collect::<Result<_, _>>()
            .map_err(|error| unavailable("erasure job decode", &error))?;
        Ok(ErasureJobPage { items, next_cursor })
    }

    /// The erasure job of `version_id`, when the version is held under a
    /// policy `scope` names.
    pub async fn erasure_job(
        &self,
        scope: &OperatorScope,
        version_id: Uuid,
    ) -> Result<ErasureJobView, ServiceError> {
        let rows = self
            .erasure_rows(scope, &Selection::Item(version_id))
            .await?;
        let (row, due_at) = rows
            .first()
            .ok_or_else(|| ServiceError::concealed(FailedCheck::Visibility))?;
        row.erasure_view(*due_at)
            .map_err(|error| unavailable("erasure job decode", &error))
    }

    /// The hook delivery rows `selection` names under `scope`. A delivery
    /// belongs to the policy of the document its event is about: the
    /// version a version event names, or the version of the grant a grant
    /// event names, read from the record reference the capture wrote. A
    /// delivery whose reference names no such record is shown to nobody.
    async fn hook_rows(
        &self,
        scope: &OperatorScope,
        selection: &Selection<'_, (Uuid, LocalId)>,
    ) -> Result<Vec<HookRow>, ServiceError> {
        let (state, after, after_id, event, delivery, fetch) = match selection {
            Selection::Page { state, page } => {
                let (after, after_id) = Cursor::bounds(page.cursor);
                (
                    state.map(WorkState::as_str),
                    after,
                    after_id,
                    None,
                    None,
                    page.fetch(),
                )
            }
            Selection::Item((event, delivery)) => (
                None,
                None,
                Uuid::nil(),
                Some(*event),
                Some(delivery.as_str().to_owned()),
                1,
            ),
        };
        // Each capture writes one event per delivery, so the event id alone
        // orders deliveries captured in the same instant.
        let sql = "SELECT state.event_id, state.compiled_delivery_id, outbox.event_type,
                          outbox.trigger, delivery.logical_destination_id, document.policy_id,
                          state.state, state.generation, state.attempt,
                          state.dead_letter_reason, delivery.created_at, state.updated_at,
                          state.next_attempt_at, state.dead_lettered_at
                     FROM registry_webhook_delivery_state AS state
                     JOIN registry_webhook_deliveries AS delivery
                       ON delivery.event_id = state.event_id
                      AND delivery.compiled_delivery_id = state.compiled_delivery_id
                     JOIN registry_outbox AS outbox ON outbox.event_id = state.event_id
                     LEFT JOIN documents_grants AS document_grant
                       ON outbox.entity_id = $8
                      AND document_grant.grant_id =
                          substring(outbox.record_reference FROM $9)::uuid
                     JOIN documents_versions AS version
                       ON version.version_id = CASE outbox.entity_id
                              WHEN $10 THEN substring(outbox.record_reference FROM $11)::uuid
                              WHEN $8 THEN document_grant.version_id
                          END
                     JOIN documents_documents AS document
                       ON document.document_id = version.document_id
                    WHERE document.policy_id = ANY($1)
                      AND ($2::text IS NULL OR state.state = $2)
                      AND ($3::timestamptz IS NULL
                           OR (delivery.created_at, state.event_id) > ($3, $4))
                      AND ($5::uuid IS NULL
                           OR (state.event_id = $5 AND state.compiled_delivery_id = $6))
                    ORDER BY delivery.created_at, state.event_id
                    LIMIT $7";
        let grant_pattern = grant_reference_pattern();
        let version_pattern = version_reference_pattern();
        let client = self.client().await?;
        let rows = client
            .query(
                sql,
                &[
                    &scope.policies,
                    &state,
                    &after,
                    &after_id,
                    &event,
                    &delivery,
                    &fetch,
                    &GRANT_ENTITY,
                    &grant_pattern,
                    &VERSION_ENTITY,
                    &version_pattern,
                ],
            )
            .await
            .map_err(|error| unavailable("hook delivery read", &error))?;
        rows.iter()
            .map(HookRow::from_row)
            .collect::<Result<_, _>>()
            .map_err(|error| unavailable("hook delivery decode", &error))
    }

    /// One page of the hook deliveries of the policies `scope` names, in
    /// `state` when one is given, in capture order.
    pub async fn hook_deliveries(
        &self,
        scope: &OperatorScope,
        state: Option<WorkState>,
        page: &PageRequest,
    ) -> Result<HookDeliveryPage, ServiceError> {
        let rows = self
            .hook_rows(scope, &Selection::Page { state, page })
            .await?;
        let next_cursor = next_cursor(&rows, page.limit, HookRow::cursor);
        let items = rows
            .into_iter()
            .take(page.limit as usize)
            .map(HookRow::into_view)
            .collect();
        Ok(HookDeliveryPage { items, next_cursor })
    }

    /// One hook delivery, when its event is about a document held under a
    /// policy `scope` names.
    pub async fn hook_delivery(
        &self,
        scope: &OperatorScope,
        event_id: Uuid,
        delivery_id: LocalId,
    ) -> Result<HookDeliveryView, ServiceError> {
        self.hook_rows(scope, &Selection::Item((event_id, delivery_id)))
            .await?
            .into_iter()
            .next()
            .map(HookRow::into_view)
            .ok_or_else(|| ServiceError::concealed(FailedCheck::Visibility))
    }
}

/// One hook delivery row, decoded.
struct HookRow {
    view: HookDeliveryView,
    event_id: Uuid,
    created_at: DateTime<Utc>,
}

impl HookRow {
    fn from_row(row: &Row) -> Result<Self, String> {
        fn get<'a, T: tokio_postgres::types::FromSql<'a>>(
            row: &'a Row,
            index: usize,
        ) -> Result<T, String> {
            row.try_get(index).map_err(|error| error.to_string())
        }
        let event_id: Uuid = get(row, 0)?;
        let policy_id: String = get(row, 5)?;
        let state: String = get(row, 6)?;
        let generation: i64 = get(row, 7)?;
        let attempt: i16 = get(row, 8)?;
        let created_at: DateTime<Utc> = get(row, 10)?;
        let destination_id: Option<String> = get(row, 4)?;
        let state = WorkState::from_str_exact(&state).ok_or("an unknown delivery state")?;
        // A replay keeps the previous dead letter's reason on the row; it
        // describes the delivery only while it is dead-lettered.
        let reason: Option<String> = get(row, 9)?;
        let next_attempt_at: Option<DateTime<Utc>> = get(row, 12)?;
        let dead_lettered_at: Option<DateTime<Utc>> = get(row, 13)?;
        Ok(Self {
            view: HookDeliveryView {
                event_id: event_id.to_string(),
                delivery_id: get(row, 1)?,
                hook_id: get(row, 2)?,
                trigger: get(row, 3)?,
                destination_id: destination_id.ok_or("a delivery without a URL destination")?,
                policy_id: LocalId::new(policy_id).map_err(|error| error.to_string())?,
                state,
                generation: u64::try_from(generation).map_err(|error| error.to_string())?,
                attempt: u32::try_from(attempt).map_err(|error| error.to_string())?,
                failure_class: hook_failure_class(reason, state)?,
                created_at: timestamp(created_at),
                updated_at: timestamp(get(row, 11)?),
                next_attempt_at: next_attempt_at.map(timestamp),
                dead_lettered_at: dead_lettered_at.map(timestamp),
            },
            event_id,
            created_at,
        })
    }

    fn cursor(&self) -> Cursor {
        Cursor {
            at: self.created_at,
            id: self.event_id,
        }
    }

    fn into_view(self) -> HookDeliveryView {
        self.view
    }
}

/// The reason a hook delivery was dead-lettered, decoded through the shared
/// delivery vocabulary and shown only while the delivery is dead-lettered.
/// Only a dead-lettered row's reason is decoded, so a reason kept on any
/// other row is never read. A dead-lettered row's spelling outside that
/// vocabulary is refused, never shown.
fn hook_failure_class(
    reason: Option<String>,
    state: WorkState,
) -> Result<Option<String>, &'static str> {
    if state != WorkState::DeadLettered {
        return Ok(None);
    }
    reason
        .map(|spelling| {
            DeliveryFailureReason::from_spelling(&spelling)
                .map(|reason| reason.as_str().to_owned())
                .map_err(|_| "a dead-letter reason outside the delivery vocabulary")
        })
        .transpose()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_hook_failure_class_is_decoded_through_the_delivery_vocabulary() {
        assert_eq!(
            hook_failure_class(Some("http-non-success".to_owned()), WorkState::DeadLettered),
            Ok(Some("http-non-success".to_owned()))
        );
        // A replayed delivery keeps the earlier reason on its row.
        assert_eq!(
            hook_failure_class(Some("http-non-success".to_owned()), WorkState::Pending),
            Ok(None)
        );
        assert_eq!(hook_failure_class(None, WorkState::DeadLettered), Ok(None));
        // An unknown spelling is refused on a dead-lettered row and never
        // read on any other, so it cannot fail a page of other deliveries.
        for unknown in ["http_non_success", "unknown-reason", ""] {
            assert!(
                hook_failure_class(Some(unknown.to_owned()), WorkState::DeadLettered).is_err(),
                "{unknown:?}"
            );
            assert_eq!(
                hook_failure_class(Some(unknown.to_owned()), WorkState::Pending),
                Ok(None),
                "{unknown:?}"
            );
        }
    }
}
