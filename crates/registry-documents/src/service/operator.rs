// SPDX-License-Identifier: Apache-2.0

//! Operator reads: the content verification jobs, erasure jobs, and hook
//! deliveries of the document policies whose `operatorProfiles` list the
//! caller's access profile.
//!
//! The scope is the caller's profile, never a request value, and every
//! query filters on it before the page is cut, so a page never carries,
//! counts, or skips another policy's work. A caller that operates no
//! policy, an item under a policy it does not operate, an unknown item, and
//! a malformed id answer the same `resource.not-found`. Work under a policy
//! the project no longer declares names no operator, so only a profile that
//! every declared policy lists reads it, and only while the version it is
//! about is held: a policy dropped once its documents are erased opens
//! nothing. The views carry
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
use crate::erasure::held_condition;
use crate::hooks::{
    grant_reference_pattern, version_reference_pattern, GRANT_ENTITY, VERSION_ENTITY,
};

/// The policies one caller operates, by id. Never empty: a caller that
/// operates none has no scope at all.
#[derive(Clone, Debug)]
pub struct OperatorScope {
    policies: Vec<String>,
    undeclared: Undeclared,
}

/// What a scope covers of the policies the project no longer declares.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Undeclared {
    /// Nothing: a declared policy does not list the caller.
    Hidden,
    /// Work about a version that is still held.
    Held,
    /// Work about any version. Only for reading back an item the caller
    /// acted on while it was held.
    Any,
}

impl OperatorScope {
    /// Whether this scope covers held work under undeclared policies, so
    /// that `policies` is every policy the project declares.
    pub(super) fn covers_undeclared(&self) -> bool {
        self.undeclared != Undeclared::Hidden
    }

    /// This scope for reading back an item it admitted to an action. The
    /// version may have been erased since, and the item then still answers
    /// as it stands instead of as a missing one.
    pub(super) fn for_read_back(&self) -> Self {
        Self {
            policies: self.policies.clone(),
            undeclared: match self.undeclared {
                Undeclared::Hidden => Undeclared::Hidden,
                Undeclared::Held | Undeclared::Any => Undeclared::Any,
            },
        }
    }

    /// The condition that keeps a query to this scope, over the documents
    /// row `document` and the versions row `version`, with `$1` as
    /// `policies`. A policy outside `policies` is an undeclared one when the
    /// scope covers those.
    fn condition(&self, document: &str, version: &str) -> String {
        let listed = format!("{document}.policy_id = ANY($1)");
        match self.undeclared {
            Undeclared::Hidden => listed,
            Undeclared::Held => format!("({listed} OR ({}))", held_condition(version)),
            // Holds for each row and only gives `$1` its type.
            Undeclared::Any => "$1::text[] IS NOT NULL".to_owned(),
        }
    }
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

/// Build a sargable job query with no `$param IS NULL OR` disjunctions:
/// `$1` is `scope.policies` and the next `family_params` placeholders are the
/// family's own parameters (none for verification jobs, `JOB_PART` for
/// erasure jobs). Item lookups bind `j.version_id` directly with `LIMIT 1`
/// and no sort; page queries append only the active state and cursor clauses.
fn job_query_sql(
    scope: &OperatorScope,
    columns: &str,
    table: &str,
    family_condition: &str,
    family_params: usize,
    selection: &Selection<'_, Uuid>,
) -> String {
    let scoped = scope.condition("d", "v");
    let mut next = 2 + family_params;
    let mut sql = format!(
        "SELECT {columns}
           FROM {table} AS j
           JOIN documents_versions AS v ON v.version_id = j.version_id
           JOIN documents_documents AS d ON d.document_id = v.document_id
          WHERE {family_condition}
            AND {scoped}"
    );
    match selection {
        Selection::Item(_) => {
            sql.push_str(&format!(
                "\n            AND j.version_id = ${next}\n          LIMIT 1"
            ));
        }
        Selection::Page { state, page } => {
            if state.is_some() {
                sql.push_str(&format!("\n            AND j.state = ${next}"));
                next += 1;
            }
            if page.cursor.is_some() {
                sql.push_str(&format!(
                    "\n            AND (v.reserved_at, v.version_id) > (${next}, ${})",
                    next + 1
                ));
                next += 2;
            }
            sql.push_str(&format!(
                "\n          ORDER BY v.reserved_at, v.version_id\n          LIMIT ${next}"
            ));
        }
    }
    sql
}

/// Build a sargable hook delivery query with no `$param IS NULL OR`
/// disjunctions: `$1` is `scope.policies`, `$2` is `GRANT_ENTITY`, `$3` is
/// `grant_pattern`, `$4` is `VERSION_ENTITY`, and `$5` is `version_pattern`.
fn hook_query_sql(scope: &OperatorScope, selection: &Selection<'_, (Uuid, LocalId)>) -> String {
    let scoped = scope.condition("document", "version");
    // Each capture writes one event per delivery, so the event id alone
    // orders deliveries captured in the same instant.
    let mut sql = format!(
        "SELECT state.event_id, state.compiled_delivery_id, outbox.event_type,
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
             ON outbox.entity_id = $2
            AND document_grant.grant_id =
                substring(outbox.record_reference FROM $3)::uuid
           JOIN documents_versions AS version
             ON version.version_id = CASE outbox.entity_id
                    WHEN $4 THEN substring(outbox.record_reference FROM $5)::uuid
                    WHEN $2 THEN document_grant.version_id
                END
           JOIN documents_documents AS document
             ON document.document_id = version.document_id
          WHERE {scoped}",
    );
    match selection {
        Selection::Item(_) => {
            sql.push_str(
                "\n            AND state.event_id = $6\n            AND state.compiled_delivery_id = $7\n          LIMIT 1",
            );
        }
        Selection::Page { state, page } => {
            let mut next = 6_usize;
            if state.is_some() {
                sql.push_str(&format!("\n            AND state.state = ${next}"));
                next += 1;
            }
            if page.cursor.is_some() {
                sql.push_str(&format!(
                    "\n            AND (delivery.created_at, state.event_id) > (${next}, ${})",
                    next + 1
                ));
                next += 2;
            }
            sql.push_str(&format!(
                "\n          ORDER BY delivery.created_at, state.event_id\n          LIMIT ${next}"
            ));
        }
    }
    sql
}

impl DocumentService {
    /// The policies `caller` operates. A caller whose profile no policy
    /// lists in `operatorProfiles` is answered as if the route named
    /// nothing, before anything of its request but its credential is read.
    /// Nobody can say who operated a policy the project no longer declares,
    /// so its work is shown only to a profile that every policy lists, and
    /// only while the version it is about is held.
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
        let undeclared = if policies.len() == self.project.document_policies.len() {
            Undeclared::Held
        } else {
            Undeclared::Hidden
        };
        Ok(OperatorScope {
            policies,
            undeclared,
        })
    }

    /// The rows of one job family's query, read in one statement.
    async fn job_rows(
        &self,
        stage: &'static str,
        sql: &str,
        scope: &OperatorScope,
        family_params: &[&(dyn ToSql + Sync)],
        selection: &Selection<'_, Uuid>,
    ) -> Result<Vec<Row>, ServiceError> {
        let mut values: Vec<&(dyn ToSql + Sync)> = vec![&scope.policies];
        values.extend_from_slice(family_params);
        let state_str;
        let cursor_at;
        let cursor_id;
        let fetch;
        match selection {
            Selection::Item(id) => {
                values.push(id);
            }
            Selection::Page { state, page } => {
                if let Some(state) = state {
                    state_str = state.as_str();
                    values.push(&state_str);
                }
                if let Some(cursor) = page.cursor {
                    cursor_at = cursor.at;
                    cursor_id = cursor.id;
                    values.push(&cursor_at);
                    values.push(&cursor_id);
                }
                fetch = page.fetch();
                values.push(&fetch);
            }
        }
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
        let sql = job_query_sql(
            scope,
            JOB_COLUMNS,
            "documents_verification_jobs",
            crate::verification::CURRENT_PART_CONDITION,
            0,
            selection,
        );
        let rows = self
            .job_rows("verification job read", &sql, scope, &[], selection)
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
        let sql = job_query_sql(
            scope,
            &format!("{JOB_COLUMNS}, v.erasure_due_at"),
            "documents_erasure_jobs",
            "j.part = $2",
            1,
            selection,
        );
        let rows = self
            .job_rows(
                "erasure job read",
                &sql,
                scope,
                &[&crate::erasure::JOB_PART],
                selection,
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
        let sql = hook_query_sql(scope, selection);
        let grant_pattern = grant_reference_pattern();
        let version_pattern = version_reference_pattern();
        let mut values: Vec<&(dyn ToSql + Sync)> = vec![
            &scope.policies,
            &GRANT_ENTITY,
            &grant_pattern,
            &VERSION_ENTITY,
            &version_pattern,
        ];
        let delivery_str;
        let state_str;
        let cursor_at;
        let cursor_id;
        let fetch;
        match selection {
            Selection::Item((event, delivery)) => {
                delivery_str = delivery.as_str();
                values.push(event);
                values.push(&delivery_str);
            }
            Selection::Page { state, page } => {
                if let Some(state) = state {
                    state_str = state.as_str();
                    values.push(&state_str);
                }
                if let Some(cursor) = page.cursor {
                    cursor_at = cursor.at;
                    cursor_id = cursor.id;
                    values.push(&cursor_at);
                    values.push(&cursor_id);
                }
                fetch = page.fetch();
                values.push(&fetch);
            }
        }
        let client = self.client().await?;
        let rows = client
            .query(&sql, &values)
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

    #[test]
    fn operator_queries_omit_nullable_or_predicates_and_specialize_item_lookups() {
        let one_policy = OperatorScope {
            policies: vec!["citizen-delivery".to_owned()],
            undeclared: Undeclared::Hidden,
        };
        let cursor = Cursor {
            at: DateTime::from_timestamp_micros(1_790_000_000_000_000).unwrap(),
            id: Uuid::nil(),
        };
        let empty_page = PageRequest {
            cursor: None,
            limit: 50,
        };
        let cursor_page = PageRequest {
            cursor: Some(cursor),
            limit: 50,
        };

        // Job item lookup hits version_id directly with no sort or IS NULL OR.
        let job_item = job_query_sql(
            &one_policy,
            JOB_COLUMNS,
            "documents_erasure_jobs",
            "j.part = $2",
            1,
            &Selection::Item(Uuid::nil()),
        );
        assert!(!job_item.contains("IS NULL"));
        assert!(!job_item.contains("ORDER BY"));
        assert!(job_item.contains("d.policy_id = ANY($1)"));
        assert!(job_item.contains("j.version_id = $3"));
        assert!(job_item.ends_with("LIMIT 1"));

        // A scope of every policy reaches past them only for held versions.
        let every_policy = OperatorScope {
            undeclared: Undeclared::Held,
            ..one_policy.clone()
        };
        let held_item = job_query_sql(
            &every_policy,
            JOB_COLUMNS,
            "documents_erasure_jobs",
            "j.part = $2",
            1,
            &Selection::Item(Uuid::nil()),
        );
        assert!(held_item.contains(&format!(
            "(d.policy_id = ANY($1) OR ({}))",
            held_condition("v")
        )));

        // Job page queries emit only active predicates with sequential placeholders.
        let job_plain = job_query_sql(
            &one_policy,
            JOB_COLUMNS,
            "documents_erasure_jobs",
            "j.part = $2",
            1,
            &Selection::Page {
                state: None,
                page: &empty_page,
            },
        );
        assert!(!job_plain.contains("IS NULL"));
        assert!(!job_plain.contains("j.state ="));
        assert!(!job_plain.contains("v.reserved_at, v.version_id) >"));
        assert!(job_plain.ends_with("LIMIT $3"));

        let job_state_and_cursor = job_query_sql(
            &one_policy,
            JOB_COLUMNS,
            "documents_erasure_jobs",
            "j.part = $2",
            1,
            &Selection::Page {
                state: Some(WorkState::DeadLettered),
                page: &cursor_page,
            },
        );
        assert!(!job_state_and_cursor.contains("IS NULL"));
        assert!(job_state_and_cursor.contains("j.state = $3"));
        assert!(job_state_and_cursor.contains("(v.reserved_at, v.version_id) > ($4, $5)"));
        assert!(job_state_and_cursor.ends_with("LIMIT $6"));

        // The verification family binds no parameter of its own, so its
        // placeholders start right after the policies.
        let verification_item = job_query_sql(
            &one_policy,
            JOB_COLUMNS,
            "documents_verification_jobs",
            crate::verification::CURRENT_PART_CONDITION,
            0,
            &Selection::Item(Uuid::nil()),
        );
        assert!(verification_item.contains("j.version_id = $2"));
        assert!(!verification_item.contains("sha256("));
        let verification_page = job_query_sql(
            &one_policy,
            JOB_COLUMNS,
            "documents_verification_jobs",
            crate::verification::CURRENT_PART_CONDITION,
            0,
            &Selection::Page {
                state: Some(WorkState::DeadLettered),
                page: &cursor_page,
            },
        );
        assert!(verification_page.contains("j.state = $2"));
        assert!(verification_page.contains("(v.reserved_at, v.version_id) > ($3, $4)"));
        assert!(verification_page.ends_with("LIMIT $5"));

        // Hook item lookup hits primary key directly with no sort or IS NULL OR.
        let hook_item = hook_query_sql(
            &one_policy,
            &Selection::Item((Uuid::nil(), LocalId::new("notify").unwrap())),
        );
        assert!(!hook_item.contains("IS NULL"));
        assert!(!hook_item.contains("ORDER BY"));
        assert!(hook_item.contains("document.policy_id = ANY($1)"));
        assert!(hook_item.contains("state.event_id = $6"));
        assert!(hook_item.contains("state.compiled_delivery_id = $7"));
        assert!(hook_item.ends_with("LIMIT 1"));

        // Hook page query with state + cursor binds $6..$9 cleanly.
        let hook_state_and_cursor = hook_query_sql(
            &one_policy,
            &Selection::Page {
                state: Some(WorkState::DeadLettered),
                page: &cursor_page,
            },
        );
        assert!(!hook_state_and_cursor.contains("IS NULL"));
        assert!(hook_state_and_cursor.contains("state.state = $6"));
        assert!(hook_state_and_cursor.contains("(delivery.created_at, state.event_id) > ($7, $8)"));
        assert!(hook_state_and_cursor.ends_with("LIMIT $9"));
    }
}
