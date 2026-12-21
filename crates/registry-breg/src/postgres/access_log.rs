// SPDX-License-Identifier: Apache-2.0

use super::*;

impl PostgresRecordReadService {
    async fn begin_access_log_audit(
        &self,
        request: &mut RecordReadRequest,
        claims: &ClaimContext,
    ) -> Result<AuditRequest, ReadServiceError> {
        // A distinct operation identity keeps the operational audit truthful:
        // this endpoint reads access metadata and does not read the record body.
        request.operation_id.push_str(":access-log");
        begin_pre_io_audit(
            &self.audit,
            &self.expected,
            claims,
            PreIoAudit {
                kind: PreIoAuditKind::Attempt,
                method: request.method,
                operation_id: &request.operation_id,
                target_record: target_record(&request.kind),
                refusal_reason: None,
                correlation: &request.correlation,
            },
        )
        .await
        .map_err(|_| ReadServiceError::Unavailable)
    }

    pub(super) async fn read_access_log(
        &self,
        mut request: RecordReadRequest,
        cursor: Option<String>,
        limit: u16,
    ) -> Result<Option<HeldReadResponse>, ReadServiceError> {
        if !profile_is_keyed(self.audit.profile()) || !(1..=100).contains(&limit) {
            return Err(ReadServiceError::Unavailable);
        }
        let plan = ReadPlan::from_request(&self.registry, &self.expected, &self.cursors, &request)
            .map_err(|_| ReadServiceError::Unavailable)?;
        let policy = plan
            .entity
            .access_log
            .as_ref()
            .ok_or(ReadServiceError::Unavailable)?;
        let record_uuid = match &request.kind {
            RecordReadKind::Get { id } if valid_canonical_uuid(id) => {
                uuid::Uuid::parse_str(id).map_err(|_| ReadServiceError::Unavailable)?
            }
            _ => return Err(ReadServiceError::Unavailable),
        };
        let cursor_uuid = match cursor.as_deref() {
            None => None,
            Some(value) if valid_canonical_uuid(value) => {
                Some(uuid::Uuid::parse_str(value).map_err(|_| ReadServiceError::CursorInvalid)?)
            }
            Some(_) => return Err(ReadServiceError::CursorInvalid),
        };
        let claims = strict_claim_context(&self.registry, &request.context, &request.entity_id)?;
        let principal = claims
            .principal()
            .filter(|value| !value.trim().is_empty())
            .ok_or(ReadServiceError::Unavailable)?;
        let _attempt = self.begin_access_log_audit(&mut request, &claims).await?;
        let client = self
            .pool
            .get()
            .await
            .map_err(|_| ReadServiceError::Unavailable)?;
        // A read abandoned at its deadline stops its statement and gives up
        // the session rather than leaving the backend running.
        let mut session = QueryCancellationGuard::new(self.pool.clone(), client);
        let read = async {
            let mut transaction = begin_record_transaction(
                session.client(),
                self.lock_key,
                self.lock_timeout,
                &self.expected,
                &claims,
            )
            .await
            .map_err(|_| ReadServiceError::Unavailable)?;
            #[cfg(feature = "postgres-test")]
            self.outrun_request_deadline_for_test(transaction.transaction())
                .await?;
            transaction
                .switch_policy_role(
                    crate::generated_ddl::PolicyRoleKind::Record,
                    claims.access_profile(),
                )
                .await
                .map_err(|_| ReadServiceError::Unavailable)?;
            if let Some(party) = claims.acting_for() {
                let held = super::super::verify_record_acting_for_held(
                    transaction.transaction(),
                    &plan.entity,
                    claims.access_profile(),
                    party,
                )
                .await
                .map_err(|_| ReadServiceError::Unavailable)?;
                if !held {
                    return Err(ReadServiceError::ActingForNotHeld);
                }
            }
            let subject_field = plan
                .entity
                .fields
                .get(&policy.subject_field)
                .ok_or(ReadServiceError::Unavailable)?;
            let subject_column = quote_identifier(&subject_field.physical_name);
            let owner_sql = access_log_owner_check_sql(&plan.entity.physical_table, &subject_column);
            // Under READ COMMITTED, ownership and access-log reads cannot share
            // one SQL statement because the derived Record role holds no access
            // to registry_internal. Capture the monotonic record_revision before
            // reading the log, then re-check the same Record under the policy
            // role afterwards so concurrent ownership transfers, boundary edits,
            // or tombstones (including A -> B -> A flips) withhold the entries.
            let initial_revision: Option<i64> = transaction
                .transaction()
                .query_opt(&owner_sql, &[&record_uuid, &principal])
                .await
                .map_err(|_| ReadServiceError::Unavailable)?
                .map(|row| row.get(0));
            // Reset to the runtime login role before reading registry_internal.
            transaction
                .reset_policy_role()
                .await
                .map_err(|_| ReadServiceError::Unavailable)?;
            let Some(initial_revision) = initial_revision else {
                transaction
                    .commit()
                    .await
                    .map_err(|_| ReadServiceError::Unavailable)?;
                return Ok(None);
            };
            let sql = access_log_entries_sql(cursor_uuid.is_some());
            let maximum = i64::from(limit) + 1;
            let rows = match cursor_uuid {
                None => transaction
                    .transaction()
                    .query_typed(
                        &sql,
                        &[
                            (&plan.entity.id, Type::TEXT),
                            (&record_uuid, Type::UUID),
                            (&maximum, Type::INT8),
                        ],
                    )
                    .await
                    .map_err(|_| ReadServiceError::Unavailable)?,
                Some(cursor_uuid) => transaction
                    .transaction()
                    .query_typed(
                        &sql,
                        &[
                            (&plan.entity.id, Type::TEXT),
                            (&record_uuid, Type::UUID),
                            (&cursor_uuid, Type::UUID),
                            (&maximum, Type::INT8),
                        ],
                    )
                    .await
                    .map_err(|_| ReadServiceError::Unavailable)?,
            };
            transaction
                .switch_policy_role(
                    crate::generated_ddl::PolicyRoleKind::Record,
                    claims.access_profile(),
                )
                .await
                .map_err(|_| ReadServiceError::Unavailable)?;
            let verified_revision: Option<i64> = transaction
                .transaction()
                .query_opt(&owner_sql, &[&record_uuid, &principal])
                .await
                .map_err(|_| ReadServiceError::Unavailable)?
                .map(|row| row.get(0));
            transaction
                .reset_policy_role()
                .await
                .map_err(|_| ReadServiceError::Unavailable)?;
            if verified_revision != Some(initial_revision) {
                transaction
                    .commit()
                    .await
                    .map_err(|_| ReadServiceError::Unavailable)?;
                return Ok(None);
            }
            let has_more = rows.len() > usize::from(limit);
            let events = rows.iter().take(usize::from(limit)).map(|row| {
                json!({"id":row.get::<_,String>(0), "accessedAt":row.get::<_,String>(1),
                    "requester":row.get::<_,String>(2), "serviceClient":row.get::<_,Option<String>>(3),
                    "purpose":row.get::<_,Option<String>>(4), "operationId":row.get::<_,String>(5),
                    "visibleAfter":row.get::<_,String>(6), "exemptionReason":row.get::<_,Option<String>>(7),
                    "accessReason":row.get::<_,Option<String>>(8), "accessKind":row.get::<_,String>(9)})
            }).collect::<Vec<_>>();
            let next_cursor = has_more.then(|| events.last().expect("nonempty page")["id"].clone());
            let held = HeldReadResponse::from_json(&json!({"events":events,"nextCursor":next_cursor}))?;
            transaction
                .commit()
                .await
                .map_err(|_| ReadServiceError::Unavailable)?;
            Ok::<_, ReadServiceError>(Some((held, events.len())))
        }
        .await;
        session.disarm();
        self.finish_access_log(&request, &claims, &plan, read).await
    }

    async fn finish_access_log(
        &self,
        request: &RecordReadRequest,
        claims: &ClaimContext,
        plan: &ReadPlan,
        read: Result<Option<(HeldReadResponse, usize)>, ReadServiceError>,
    ) -> Result<Option<HeldReadResponse>, ReadServiceError> {
        let (held, outcome, returned) = match read {
            Ok(Some((held, returned))) => {
                self.fault.fail_at(ReadFaultPoint::BeforeTerminalAudit)?;
                (Some(held), TerminalAuditOutcome::Returned, returned)
            }
            Ok(None) => (None, TerminalAuditOutcome::Refused, 0),
            Err(error) if stated_not_held(claims, error) => {
                return Err(self.refused_read(request, claims, plan, error).await);
            }
            Err(error) => return Err(error),
        };
        self.record_read_terminal_audit(
            request,
            self.terminal(request, claims, plan, outcome, returned, None)?,
        )
        .await
        .map_err(|_| ReadServiceError::Unavailable)?;
        Ok(held)
    }
}

/// Build the subject access-log ownership check executed under the Record
/// policy role before resetting to the login role to read `registry_internal`.
fn access_log_owner_check_sql(physical_table: &str, subject_column: &str) -> String {
    let table = quote_identifier(physical_table);
    format!(
        "SELECT record_revision FROM registry_data.{table}
          WHERE record_id = $1::uuid
            AND {subject_column} IS NOT NULL
            AND {subject_column} !~ '^[[:space:]]*$'
            AND {subject_column} = $2::text
            AND record_lifecycle = 'active'
          LIMIT 1"
    )
}

/// Build the subject access-log page query for either the cursor-less first
/// page or a cursor continuation page, executed after resetting to the runtime
/// login role.
///
/// Splitting the two forms avoids an `($3 IS NULL OR ...)` predicate that
/// prevents PostgreSQL from seeking directly on `(entity_id, record_id,
/// accessed_at DESC, event_id DESC)`. The continuation form keeps the
/// canonical UUID `event_id` wire cursor and lets PostgreSQL plan a 1-row
/// primary-key `InitPlan` on `event_id = $3::uuid`.
fn access_log_entries_sql(has_cursor: bool) -> String {
    let (limit_param, cursor_predicate) = if has_cursor {
        (
            "$4",
            "\n                  AND (accessed_at, event_id) < (\n                    SELECT accessed_at, event_id FROM registry_internal.registry_subject_access_log\n                    WHERE event_id = $3::uuid AND entity_id = $1 AND record_id = $2::uuid\n                      AND visible_after <= transaction_timestamp() AND expires_at > transaction_timestamp())",
        )
    } else {
        ("$3", "")
    };
    format!(
        "SELECT entry.event_id::text,
                    to_char(accessed_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"'),
                    requester, service_client, purpose, operation_id,
                    to_char(visible_after AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"'),
                    exemption_reason, access_reason, access_kind
                FROM registry_internal.registry_subject_access_log AS entry
                WHERE entity_id = $1 AND record_id = $2::uuid
                  AND visible_after <= transaction_timestamp() AND expires_at > transaction_timestamp(){cursor_predicate}
                ORDER BY accessed_at DESC, event_id DESC LIMIT {limit_param}"
    )
}

#[cfg(test)]
mod tests {
    use super::super::tests::refusal_fixture;
    use super::*;
    use tracing::instrument::WithSubscriber;

    async fn prepare_access_log(
        service: &PostgresRecordReadService,
        request: &mut RecordReadRequest,
    ) -> (ClaimContext, ReadPlan, AuditRequest) {
        let claims =
            strict_claim_context(&service.registry, &request.context, &request.entity_id).unwrap();
        let plan = ReadPlan::from_request(
            &service.registry,
            &service.expected,
            &service.cursors,
            request,
        )
        .unwrap();
        let attempt = service
            .begin_access_log_audit(request, &claims)
            .await
            .unwrap();
        (claims, plan, attempt)
    }

    #[tokio::test]
    async fn access_log_refusal_records_stated_not_held_before_answering() {
        let (service, capture, mut request) = refusal_fixture();
        let (claims, plan, attempt) = prepare_access_log(&service, &mut request).await;
        let error = ReadServiceError::ActingForNotHeld;
        let answer = service
            .finish_access_log(&request, &claims, &plan, Err(error))
            .await;
        drop(attempt);
        assert_eq!(answer.err(), Some(error));
        let entries = capture.entries();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0]["correlation"], entries[1]["correlation"]);
        let attempt = &entries[0]["record"];
        let terminal = &entries[1]["record"];
        assert_eq!(attempt["operationId"], "records.person.get:access-log");
        assert_eq!(terminal["operationId"], attempt["operationId"]);
        assert_eq!(terminal["phase"], "terminal");
        assert_eq!(terminal["outcome"], "refused");
        assert_eq!(terminal["basis"], "service-stated");
        assert_eq!(terminal["selectedAccessProfile"], "guardian");
        assert_eq!(terminal["sourceLabel"], "lookup");
        assert_eq!(
            terminal["principalReference"],
            attempt["principalReference"]
        );
        assert_eq!(terminal["clientReference"], attempt["clientReference"]);
        assert!(terminal["actorReference"].is_string());
        assert!(!terminal.to_string().contains("actor-canary"));
    }

    #[tokio::test]
    async fn access_log_refusal_withholds_only_stated_not_held_when_the_writer_fails() {
        use ReadServiceError::{ActingForNotHeld, Unavailable};

        for (stated, error, expected) in [
            (false, ActingForNotHeld, ActingForNotHeld),
            (true, Unavailable, Unavailable),
            (true, ActingForNotHeld, Unavailable),
        ] {
            let (service, capture, mut request) = refusal_fixture();
            if !stated {
                let party = request.context.acting_for();
                request.context = request.context.with_acting_for(party);
            }
            let (claims, plan, _attempt) = prepare_access_log(&service, &mut request).await;
            capture.fail_on(crate::audit::AUDIT_SCHEMA, "terminal");
            let logs = registry_platform_testing::CapturedDiagnosticLogs::default();
            let answer = service
                .finish_access_log(&request, &claims, &plan, Err(error))
                .with_subscriber(logs.subscriber())
                .await;
            assert_eq!(answer.err(), Some(expected));
            let attempted = stated && error == ActingForNotHeld;
            assert_eq!(capture.matched_refusal_count(), usize::from(attempted));
            assert_eq!(
                logs.text()
                    .contains("terminal audit entry was not recorded"),
                attempted
            );
            assert!(!logs.text().contains("actor-canary"));
        }
    }

    #[test]
    fn access_log_query_splits_first_page_and_uuid_cursor_initplan() {
        let subject_column = quote_identifier("breg_f_subject");
        let owner_check = access_log_owner_check_sql("breg_e_person", &subject_column);
        assert!(owner_check.contains("SELECT record_revision FROM registry_data.\"breg_e_person\""));
        assert!(owner_check.contains("WHERE record_id = $1::uuid"));
        assert!(owner_check.contains("AND \"breg_f_subject\" = $2::text"));
        assert!(owner_check.contains("AND record_lifecycle = 'active'"));

        let first_page = access_log_entries_sql(false);
        assert!(first_page.contains("WHERE entity_id = $1 AND record_id = $2::uuid"));
        assert!(first_page.contains("ORDER BY accessed_at DESC, event_id DESC LIMIT $3"));
        assert!(!first_page.contains("IS NULL OR"));
        assert!(!first_page.contains("(accessed_at, event_id) <"));
        assert!(!first_page.contains("event_id = $3::uuid"));
        assert!(!first_page.contains("$4"));

        let next_page = access_log_entries_sql(true);
        assert!(next_page.contains("WHERE entity_id = $1 AND record_id = $2::uuid"));
        assert!(next_page.contains("ORDER BY accessed_at DESC, event_id DESC LIMIT $4"));
        assert!(!next_page.contains("IS NULL OR"));
        assert!(next_page.contains("AND (accessed_at, event_id) < ("));
        assert!(next_page
            .contains("WHERE event_id = $3::uuid AND entity_id = $1 AND record_id = $2::uuid"));
    }
}
