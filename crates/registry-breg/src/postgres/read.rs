// SPDX-License-Identifier: Apache-2.0

//! Concrete PostgreSQL record read service with durable audit release gates.

#[path = "access_log.rs"]
mod access_log;
#[path = "record_attachment_read.rs"]
mod record_attachment_read;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use registry_platform_audit::{AuditProfile, AuditRequest};
use registry_platform_canonical_json::canonicalize_json;
use registry_platform_oidc::mandate::{Mandate, MandateCheckAnswer};
use serde::Serialize;
use serde_json::{json, Map, Value};
use tokio_postgres::types::Type;
use uuid::Uuid;

use crate::api::{
    has_value_guards_elsewhere, target_value_guards, valid_text_search_term,
    AuthorizedRequestContext, ExactReadSelection, HeldReadResponse, LookupSelectorValue,
    ReadFilterExpr, ReadFilterOperator, ReadFilterPredicate, ReadLogicalOp, ReadOrderClause,
    ReadProjectionField, ReadServiceError, ReadSpatialQuery, RecordReadKind, RecordReadRequest,
    RecordReadService, RowBoundaryOperator as ApiRowBoundaryOperator, ServiceFuture,
};
use crate::audit::{
    begin_pre_io_audit, profile_is_keyed, read_terminal_entry, record_pre_io_audit, PreIoAudit,
    PreIoAuditKind, ReadTerminalAudit, RegistryAudit, TerminalAudit, TerminalAuditOutcome,
};
use crate::contract::{FieldTypeSource, Operation};
use crate::cursor::{
    now_unix_seconds, CursorAdapter, CursorBboxQuery, CursorCodec, CursorContinuation,
    CursorFilterExpr, CursorFilterOperator, CursorLogicalOp, CursorOrderClause,
    CursorProjectionField, CursorQueryScope, CursorRepresentation, CursorSpatialQuery,
};
use crate::field_encryption::{open_member_value, FieldEncryptionService};
use crate::history_schema::HistorySchemaCompatibility;
use crate::model::{
    record_target_input, CompiledEntity, CompiledQueryKind, CompiledQueryOperation,
    CompiledQuerySortDirection, CompiledReadPath, CompiledRegistry,
};
use crate::mutation::{strong_record_etag_for_representation, BoundValue};
use crate::query_binding::{CursorBindingQuery, CursorBindingReferences};
use crate::record_profile::{self, RecordRepresentation};

use super::cancellation::QueryCancellationGuard;
use super::context::{
    begin_record_read_transaction, begin_registry_transaction, install_record_claims,
};
use super::{
    begin_record_transaction, install_spatial_bbox_context, validate_field_value, ClaimContext,
    ExpectedRegistryIdentity, RegistryLockKey, RowBoundaryContext, RuntimePool, SpatialBboxContext,
};

const MAX_SQL_LIMIT: usize = 1000;
const MAX_SPATIAL_RESPONSE_BYTES: usize = 2 * 1024 * 1024;
const MEMBERSHIP_STATEMENT_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_PARTIES_LIMIT: u16 = 50;
/// Runtime PostgreSQL implementation of the read-only record surface.
#[derive(Clone)]
pub struct PostgresRecordReadService {
    pool: RuntimePool,
    registry: Arc<CompiledRegistry>,
    expected: ExpectedRegistryIdentity,
    lock_key: RegistryLockKey,
    lock_timeout: Duration,
    audit: RegistryAudit,
    cursors: Arc<CursorCodec>,
    fault: ReadFaultControl,
    field_encryption: Option<Arc<FieldEncryptionService>>,
    read_alerts: Option<crate::outbox::ReadAlerts>,
    attachment_storage: crate::attachment_storage::AttachmentStorage,
    #[cfg(feature = "postgres-test")]
    query_plan: Option<Arc<std::sync::Mutex<Vec<Value>>>>,
}

impl PostgresRecordReadService {
    #[must_use]
    pub fn new(
        pool: RuntimePool,
        registry: Arc<CompiledRegistry>,
        expected: ExpectedRegistryIdentity,
        lock_key: RegistryLockKey,
        lock_timeout: Duration,
        audit: RegistryAudit,
        cursors: Arc<CursorCodec>,
    ) -> Self {
        Self {
            pool,
            registry,
            expected,
            lock_key,
            lock_timeout,
            audit,
            cursors,
            fault: ReadFaultControl::Disabled,
            field_encryption: None,
            read_alerts: None,
            attachment_storage: crate::attachment_storage::AttachmentStorage::Database,
            #[cfg(feature = "postgres-test")]
            query_plan: None,
        }
    }

    /// Bind the field-encryption key state encrypted members open under at the
    /// response edge. Absent key state is only acceptable for entities without
    /// encrypted fields.
    #[must_use]
    pub fn with_field_encryption(mut self, service: Arc<FieldEncryptionService>) -> Self {
        self.field_encryption = Some(service);
        self
    }

    /// Bind the destinations read alerts are captured under, and the runtime
    /// instance they name as their source. A read by a profile a `read` hook
    /// names is refused when this is not bound.
    #[must_use]
    pub fn with_event_destinations(
        mut self,
        destinations: Option<Arc<crate::event_destination::ActivatedEventDestinationRegistry>>,
        instance_id: &str,
    ) -> Self {
        self.read_alerts = Some(crate::outbox::ReadAlerts::new(
            destinations,
            &self.expected.package_id,
            instance_id,
        ));
        self
    }

    /// Bind the storage record attachment bytes are read from. It must be the
    /// binding the mutation service writes under, or every stored file reads
    /// as unavailable.
    #[must_use]
    pub fn with_attachment_storage(
        mut self,
        storage: crate::attachment_storage::AttachmentStorage,
    ) -> Self {
        self.attachment_storage = storage;
        self
    }

    #[cfg(feature = "postgres-test")]
    #[must_use]
    #[doc(hidden)]
    pub fn with_fault_for_test(mut self, fault: ReadFaultPoint) -> Self {
        self.fault = ReadFaultControl::At(fault);
        self
    }

    /// Observe the executed read plan under its runtime role and transaction
    /// context. Only node/index names, row counts, and spatial-index use leave
    /// the probe. The test-only probe executes the read once before release.
    #[cfg(feature = "postgres-test")]
    #[must_use]
    #[doc(hidden)]
    pub fn with_query_plan_for_test(
        mut self,
        query_plan: Arc<std::sync::Mutex<Vec<Value>>>,
    ) -> Self {
        self.query_plan = Some(query_plan);
        self
    }

    async fn execute(&self, request: RecordReadRequest) -> Result<ReadResult, ReadServiceError> {
        let client = self
            .pool
            .get()
            .await
            .map_err(|_| ReadServiceError::Unavailable)?;
        let Some((claims, plan, _attempt)) = self.prepare_read(&request).await? else {
            return Ok(ReadResult::empty_get());
        };
        // A read abandoned at its deadline stops its statement and gives up
        // the session rather than leaving the backend running. The guard is
        // armed only once the read reaches its I/O: a read refused or failed
        // before then hands its idle session back to the pool.
        let mut session = QueryCancellationGuard::new(self.pool.clone(), client);
        let materialized = self
            .read_rows(session.client(), &request, &claims, &plan)
            .await;
        session.disarm();
        let materialized = match materialized {
            Ok(materialized) => materialized,
            Err(error) => return Err(self.refused_read(&request, &claims, &plan, error).await),
        };
        let held = self
            .project_read(&request, &claims, &plan, materialized)
            .await?;
        self.finish_read(&request, &claims, &plan, &held).await?;
        Ok(held)
    }

    async fn prepare_read(
        &self,
        request: &RecordReadRequest,
    ) -> Result<Option<(ClaimContext, ReadPlan, AuditRequest)>, ReadServiceError> {
        if !profile_is_keyed(self.audit.profile()) {
            return Err(ReadServiceError::Unavailable);
        }
        let operation = request_operation(&request.kind);
        let target_record = target_record(&request.kind);
        let claims = strict_claim_context(&self.registry, &request.context, &request.entity_id)?;
        let plan = match ReadPlan::from_request(
            &self.registry,
            &self.expected,
            self.cursors.as_ref(),
            request,
        ) {
            Ok(plan) => plan,
            Err(()) => {
                record_pre_io_audit(
                    &self.audit,
                    &self.expected,
                    &claims,
                    PreIoAudit {
                        kind: PreIoAuditKind::Refusal,
                        method: request.method,
                        operation_id: &request.operation_id,
                        target_record,
                        refusal_reason: None,
                        correlation: &request.correlation,
                    },
                )
                .await
                .map_err(|_| ReadServiceError::Unavailable)?;
                return Ok(None);
            }
        };
        if operation == Operation::Get && !target_record.is_some_and(valid_canonical_uuid) {
            record_pre_io_audit(
                &self.audit,
                &self.expected,
                &claims,
                PreIoAudit {
                    kind: PreIoAuditKind::Refusal,
                    method: request.method,
                    operation_id: &request.operation_id,
                    target_record,
                    refusal_reason: None,
                    correlation: &request.correlation,
                },
            )
            .await
            .map_err(|_| ReadServiceError::Unavailable)?;
            return Ok(None);
        }

        let attempt = begin_pre_io_audit(
            &self.audit,
            &self.expected,
            &claims,
            PreIoAudit {
                kind: PreIoAuditKind::Attempt,
                method: request.method,
                operation_id: &request.operation_id,
                target_record,
                refusal_reason: None,
                correlation: &request.correlation,
            },
        )
        .await
        .map_err(|_| ReadServiceError::Unavailable)?;

        Ok(Some((claims, plan, attempt)))
    }

    async fn project_read(
        &self,
        request: &RecordReadRequest,
        claims: &ClaimContext,
        plan: &ReadPlan,
        materialized: MaterializedRead,
    ) -> Result<ReadResult, ReadServiceError> {
        let target_record = target_record(&request.kind);
        let mut held = match ReadResult::from_materialized(
            &self.registry,
            request,
            plan,
            materialized,
            self.field_encryption.as_deref(),
        )
        .and_then(|result| result.enforce_spatial_response_budget(request))
        {
            Ok(held) => held,
            Err(error) => return Err(self.refused_read(request, claims, plan, error).await),
        };
        if plan.operation == Operation::Get
            && request.representation != CursorRepresentation::GeoJson
            && held.response.is_some()
        {
            if let Err(error) = self.attach_strong_etag(&mut held, request, claims, target_record) {
                return Err(self.refused_read(request, claims, plan, error).await);
            }
        }
        Ok(held)
    }

    async fn finish_read(
        &self,
        request: &RecordReadRequest,
        claims: &ClaimContext,
        plan: &ReadPlan,
        held: &ReadResult,
    ) -> Result<(), ReadServiceError> {
        self.fault.fail_at(ReadFaultPoint::BeforeTerminalAudit)?;
        let outcome = match (plan.operation, held.result_count) {
            (Operation::Lookup, 0) => TerminalAuditOutcome::Unresolved,
            (_, 0) => TerminalAuditOutcome::Empty,
            _ => TerminalAuditOutcome::Returned,
        };
        self.record_read_terminal_audit(
            request,
            self.terminal(
                request,
                claims,
                plan,
                outcome,
                held.result_count,
                held.record_revision,
            )?,
        )
        .await
        .map_err(|_| ReadServiceError::Unavailable)
    }

    async fn execute_exact_group(
        &self,
        requests: Vec<RecordReadRequest>,
        mut retain: ExactReadSelection<'_>,
    ) -> Result<bool, ReadServiceError> {
        if requests
            .iter()
            .any(|request| !matches!(request.kind, RecordReadKind::Get { .. }))
        {
            return Err(ReadServiceError::Unavailable);
        }
        let client = self
            .pool
            .get()
            .await
            .map_err(|_| ReadServiceError::Unavailable)?;
        let mut session = QueryCancellationGuard::new(self.pool.clone(), client);
        // Keep the package lock and the ordinary read transaction semantics
        // until all retained projections have been access logged.
        let mut transaction = begin_registry_transaction(
            session.client(),
            self.lock_key,
            self.lock_timeout,
            &self.expected,
        )
        .await
        .map_err(|_| ReadServiceError::Unavailable)?;
        let source_view_has_revision = transaction.source_view_has_revision();
        let mut reads = Vec::new();
        let mut retained = true;
        for (index, request) in requests.iter().enumerate() {
            let Some((claims, plan, attempt)) = self.prepare_read(request).await? else {
                if !(retain.0)(index, None)? {
                    retained = false;
                    break;
                }
                continue;
            };
            transaction
                .install_record_claims_as_role(&self.expected, &claims)
                .await
                .map_err(|_| ReadServiceError::Unavailable)?;
            let materialized = match self
                .read_rows_in(
                    transaction.transaction(),
                    source_view_has_revision,
                    request,
                    &claims,
                    &plan,
                )
                .await
            {
                Ok(value) => value,
                Err(error) => return Err(self.refused_read(request, &claims, &plan, error).await),
            };
            let mut held = self
                .project_read(request, &claims, &plan, materialized)
                .await?;
            retained = (retain.0)(index, held.response.as_ref())?;
            // Only the terminal metadata and authority are needed after selection.
            held.response = None;
            reads.push((request, claims, plan, attempt, held));
            if !retained {
                break;
            }
        }
        if retained {
            transaction
                .reset_policy_role()
                .await
                .map_err(|_| ReadServiceError::Unavailable)?;
            for (request, claims, plan, _, read) in &reads {
                if read.result_count != 0 {
                    let id = target_record(&request.kind).ok_or(ReadServiceError::Unavailable)?;
                    install_record_claims(transaction.transaction(), &self.expected, claims)
                        .await
                        .map_err(|_| ReadServiceError::Unavailable)?;
                    if let Err(error) = self
                        .log_reads(transaction.transaction(), request, plan, &[id.to_owned()])
                        .await
                    {
                        return Err(self.refused_read(request, claims, plan, error).await);
                    }
                }
            }
        }
        transaction
            .commit()
            .await
            .map_err(|_| ReadServiceError::Unavailable)?;
        session.disarm();
        for (request, claims, plan, _attempt, held) in reads {
            let result = if retained {
                held
            } else {
                ReadResult::empty_get()
            };
            self.finish_read(request, &claims, &plan, &result).await?;
        }
        Ok(retained)
    }

    #[cfg(feature = "postgres-test")]
    async fn outrun_request_deadline_for_test(
        &self,
        transaction: &tokio_postgres::Transaction<'_>,
    ) -> Result<(), ReadServiceError> {
        if matches!(
            self.fault,
            ReadFaultControl::At(ReadFaultPoint::OutrunRequestDeadline)
        ) {
            transaction
                .execute("SELECT pg_sleep(30)", &[])
                .await
                .map_err(|_| ReadServiceError::Unavailable)?;
        }
        Ok(())
    }

    #[cfg(feature = "postgres-test")]
    async fn observe_query_plan(
        &self,
        transaction: &tokio_postgres::Transaction<'_>,
        sql: &str,
        parameters: &[(&(dyn tokio_postgres::types::ToSql + Sync), Type)],
    ) -> Result<(), ReadServiceError> {
        let Some(probe) = &self.query_plan else {
            return Ok(());
        };
        let explained: Value = transaction
            .query_typed_one(
                &format!(
                    "EXPLAIN (ANALYZE, FORMAT JSON, COSTS OFF, TIMING OFF, SUMMARY OFF) {sql}"
                ),
                parameters,
            )
            .await
            .map_err(|_| ReadServiceError::Unavailable)?
            .get(0);
        let mut nodes = probe.lock().map_err(|_| ReadServiceError::Unavailable)?;
        if let Some(plan) = explained.get(0).and_then(|entry| entry.get("Plan")) {
            summarize_query_plan_for_test(plan, &mut nodes);
        }
        Ok(())
    }

    /// Record the Refused terminal of a read that failed after its attempt.
    /// Log a missing terminal and leave the attempt to write an unfinished response.
    async fn refused_read(
        &self,
        request: &RecordReadRequest,
        claims: &ClaimContext,
        plan: &ReadPlan,
        error: ReadServiceError,
    ) -> ReadServiceError {
        let recorded = match self.terminal(
            request,
            claims,
            plan,
            TerminalAuditOutcome::Refused,
            0,
            None,
        ) {
            Ok(terminal) => self
                .record_read_terminal_audit(request, terminal)
                .await
                .map_err(|_| ()),
            Err(_) => Err(()),
        };
        if recorded.is_err() {
            tracing::error!("the refused read's terminal audit entry was not recorded");
            return unaudited_read_error(claims, error);
        }
        error
    }

    /// Bind the strong entity tag of a single-record read to its response.
    fn attach_strong_etag(
        &self,
        held: &mut ReadResult,
        request: &RecordReadRequest,
        claims: &ClaimContext,
        target_record: Option<&str>,
    ) -> Result<(), ReadServiceError> {
        self.fault.fail_at(ReadFaultPoint::StrongEtag)?;
        let response = held.response.take().ok_or(ReadServiceError::Unavailable)?;
        let record_id = target_record.ok_or(ReadServiceError::Unavailable)?;
        let record_revision = held.record_revision.ok_or(ReadServiceError::Unavailable)?;
        let representation = match request.representation {
            CursorRepresentation::Json => RecordRepresentation::Json,
            CursorRepresentation::JsonLd => RecordRepresentation::JsonLd,
            CursorRepresentation::GeoJson => return Err(ReadServiceError::Unavailable),
        };
        let etag = strong_record_etag_for_representation(
            self.audit.profile(),
            claims,
            &self.expected.activation_id,
            record_id,
            record_revision,
            &request.selected_fields,
            representation,
        )
        .map_err(|_| ReadServiceError::Unavailable)?;
        held.response = Some(response.with_strong_etag(etag));
        Ok(())
    }

    /// Append the read's `response` entry. The caller releases the result
    /// only after this returns `Ok`.
    async fn record_read_terminal_audit(
        &self,
        request: &RecordReadRequest,
        terminal: TerminalAudit,
    ) -> Result<(), crate::audit::RegistryAuditError> {
        let entry = read_terminal_entry(
            self.audit.profile(),
            ReadTerminalAudit {
                terminal,
                query_reference: request_query(&request.kind)
                    .map(|query| query.cursor_binding.query_reference.clone()),
                row_boundary_reference: request_query(&request.kind)
                    .map(|query| query.cursor_binding.row_boundary_reference.clone()),
            },
        )?;
        let entry = match &request.include_actions {
            Some(action_ids) if !action_ids.is_empty() => {
                let mut record = entry.record().clone();
                if let Some(object) = record.as_object_mut() {
                    object.insert("includedActions".to_owned(), json!(action_ids));
                }
                registry_platform_audit::AuditEntry::new(
                    entry.schema(),
                    entry.phase(),
                    entry.correlation(),
                    record,
                )
            }
            _ => entry,
        };
        self.audit.append(entry).await
    }

    async fn read_rows(
        &self,
        client: &mut deadpool_postgres::Client,
        request: &RecordReadRequest,
        claims: &ClaimContext,
        plan: &ReadPlan,
    ) -> Result<MaterializedRead, ReadServiceError> {
        let mut transaction = begin_record_read_transaction(
            client,
            self.lock_key,
            self.lock_timeout,
            &self.expected,
            claims,
        )
        .await
        .map_err(|_| ReadServiceError::Unavailable)?;
        let source_view_has_revision = transaction.source_view_has_revision();
        let materialized = self
            .read_rows_in(
                transaction.transaction(),
                source_view_has_revision,
                request,
                claims,
                plan,
            )
            .await?;
        let ids = materialized
            .rows
            .iter()
            .map(|row| row.id.clone())
            .collect::<Vec<_>>();
        transaction
            .reset_policy_role()
            .await
            .map_err(|_| ReadServiceError::Unavailable)?;
        self.log_reads(transaction.transaction(), request, plan, &ids)
            .await?;
        transaction
            .commit()
            .await
            .map_err(|_| ReadServiceError::Unavailable)?;
        Ok(materialized)
    }

    async fn read_rows_in(
        &self,
        transaction: &tokio_postgres::Transaction<'_>,
        source_view_has_revision: bool,
        request: &RecordReadRequest,
        claims: &ClaimContext,
        plan: &ReadPlan,
    ) -> Result<MaterializedRead, ReadServiceError> {
        #[cfg(feature = "postgres-test")]
        self.outrun_request_deadline_for_test(transaction).await?;
        if let Some(party) = claims.acting_for() {
            // A relationship grant belongs to the root, even when projecting a different entity.
            let held = super::verify_record_acting_for_held(
                transaction,
                &plan.source_entity,
                claims.access_profile(),
                party,
            )
            .await
            .map_err(|_| ReadServiceError::Unavailable)?;
            if !held {
                return Err(ReadServiceError::ActingForNotHeld);
            }
        }
        let query = request_query(&request.kind);
        install_evaluation_date(transaction, &self.registry, query).await?;
        install_spatial_query_context(transaction, query).await?;
        if let RecordReadKind::Relationship {
            root_id, path_id, ..
        } = &request.kind
        {
            install_read_path_context(transaction, path_id, root_id).await?;
        }
        let selected_fields = if let Some(query) = query {
            query
                .projection
                .iter()
                .map(|field| field.field_id.clone())
                .collect::<Vec<_>>()
        } else {
            request.selected_fields.iter().cloned().collect::<Vec<_>>()
        };
        let action_guard_fields = match (plan.operation, request.include_actions.as_deref()) {
            (Operation::List, Some(action_ids)) => collect_action_guard_fields(
                &self.registry,
                &plan.entity,
                claims.access_profile(),
                action_ids,
            ),
            _ => Vec::new(),
        };
        let lookup_fields: Vec<&str> = match &request.kind {
            RecordReadKind::Lookup { selector } => selector
                .values
                .iter()
                .map(|value| value.field_id.as_str())
                .collect(),
            _ => Vec::new(),
        };
        let disclosure = crate::disclosure::plan(&plan.entity, claims.access_profile());
        let field_conditions = field_withholding_conditions(&disclosure);
        let relations = if let Some(path) = &plan.read_path {
            let root_id = match &request.kind {
                RecordReadKind::Relationship {
                    root_id, path_id, ..
                } if path_id == &path.id => root_id.as_str(),
                _ => return Err(ReadServiceError::Unavailable),
            };
            let through = plan
                .through_entity
                .as_ref()
                .ok_or(ReadServiceError::Unavailable)?;
            ReadRelations::relationship(
                &plan.source_entity,
                through,
                &plan.entity,
                path,
                root_id,
                query,
                &selected_fields,
                source_view_has_revision,
                &lookup_fields,
            )?
        } else {
            ReadRelations::collection_with_extra_fields(
                &plan.entity,
                query,
                &selected_fields,
                &action_guard_fields,
                source_view_has_revision,
                &lookup_fields,
            )?
        };
        let mut projection = projection(&plan.entity, &relations, &selected_fields, query)?;
        let mut condition_when_sqls = Vec::with_capacity(field_conditions.len());
        for (index, condition) in field_conditions.iter().enumerate() {
            let when = disclosure_when_sql(&plan.entity, &relations, condition)?;
            let column = disclosure_flag_column(index);
            projection.push_str(&format!(", {when} AS \"{column}\""));
            condition_when_sqls.push(when);
        }
        let limit =
            i64::try_from(request.maximum_records).map_err(|_| ReadServiceError::Unavailable)?;
        let mut total_count = None;
        let mut action_columns = Vec::new();
        let rows = match plan.operation {
            Operation::Get => {
                let sql = relations.with_cte(format!(
                    "SELECT {projection}
                     FROM {}
                     WHERE {} = $1::text::uuid
                     LIMIT 1",
                    relations.from_sql, relations.id_expression,
                ));
                let record_id =
                    target_record(&request.kind).ok_or(ReadServiceError::Unavailable)?;
                #[cfg(feature = "postgres-test")]
                self.observe_query_plan(transaction, &sql, &[(&record_id, Type::TEXT)])
                    .await?;
                transaction
                    .query_typed(&sql, &[(&record_id, Type::TEXT)])
                    .await
                    .map_err(|_| ReadServiceError::Unavailable)?
            }
            Operation::List => {
                let query = query.ok_or(ReadServiceError::Unavailable)?;
                let _compiled_query = plan
                    .query_operation
                    .as_ref()
                    .ok_or(ReadServiceError::Unavailable)?;
                let within_filters = load_within_reach_filters(
                    transaction,
                    &plan.entity,
                    request.context.selected_profile(),
                )
                .await?;
                let parts = list_query_parts(
                    &plan.entity,
                    &relations,
                    query,
                    &within_filters,
                    field_conditions.is_empty() && request.include_actions.is_none(),
                )?;
                let extra_params = if let Some(action_ids) = request.include_actions.as_deref() {
                    let (columns, extra) = append_action_availability_columns(
                        &self.registry,
                        &plan.entity,
                        &relations,
                        claims.access_profile(),
                        action_ids,
                        &field_conditions,
                        &condition_when_sqls,
                        &mut projection,
                        parts.values.len(),
                        request.correlation.request_instant(),
                    )?;
                    action_columns = columns;
                    extra
                } else {
                    Vec::new()
                };
                if query.include_count {
                    let refs = parts
                        .values
                        .get(..parts.count_parameters)
                        .ok_or(ReadServiceError::Unavailable)?
                        .iter()
                        .map(|value| (value.as_parameter(), value.postgres_type()))
                        .collect::<Vec<_>>();
                    #[cfg(feature = "postgres-test")]
                    self.observe_query_plan(transaction, &parts.count_sql, &refs)
                        .await?;
                    total_count = Some(
                        transaction
                            .query_typed_one(&parts.count_sql, &refs)
                            .await
                            .map_err(|_| ReadServiceError::Unavailable)?
                            .get::<_, i64>(0),
                    );
                }
                let limit_parameter = parts.values.len() + extra_params.len() + 1;
                let sql = parts.page_sql(&relations, &projection, limit_parameter);
                let mut params = parts
                    .values
                    .iter()
                    .map(|value| (value.as_parameter(), value.postgres_type()))
                    .collect::<Vec<_>>();
                for param in &extra_params {
                    match param {
                        crate::predicate::SqlBoundValue::Text(value) => {
                            params.push((value, Type::TEXT));
                        }
                        crate::predicate::SqlBoundValue::Date(value) => {
                            params.push((value, Type::DATE));
                        }
                    }
                }
                params.push((&limit, Type::INT8));
                #[cfg(feature = "postgres-test")]
                self.observe_query_plan(transaction, &sql, &params).await?;
                transaction
                    .query_typed(&sql, &params)
                    .await
                    .map_err(|_| ReadServiceError::Unavailable)?
            }
            Operation::Lookup => {
                let values = match &request.kind {
                    RecordReadKind::Lookup { selector } => &selector.values,
                    _ => return Err(ReadServiceError::Unavailable),
                };
                let (sql, values) = lookup_sql(
                    &plan.entity,
                    &relations,
                    values,
                    &projection,
                    self.field_encryption.as_deref(),
                )?;
                let mut params = values
                    .iter()
                    .map(|value| (value.as_parameter(), value.postgres_type()))
                    .collect::<Vec<_>>();
                params.push((&limit, Type::INT8));
                #[cfg(feature = "postgres-test")]
                self.observe_query_plan(transaction, &sql, &params).await?;
                transaction
                    .query_typed(&sql, &params)
                    .await
                    .map_err(|_| ReadServiceError::Unavailable)?
            }
            _ => return Err(ReadServiceError::Unavailable),
        };
        let page_size = query.map_or(request.maximum_records, |query| {
            usize::from(query.page_size)
        });
        let has_more = plan.operation == Operation::List && rows.len() > page_size;
        let rows = if has_more {
            &rows[..page_size]
        } else {
            rows.as_slice()
        };
        let next_cursor = if has_more {
            let query = query.ok_or(ReadServiceError::Unavailable)?;
            rows.last()
                .map(|row| self.next_cursor(row, &selected_fields, query))
                .transpose()?
        } else {
            None
        };
        let rows = rows
            .iter()
            .map(|row| {
                let mut record = row_to_record(row, &plan.entity, &selected_fields)?;
                withhold_disclosed_fields(row, &plan.entity, &field_conditions, &mut record)?;
                if !action_columns.is_empty() {
                    record.actions = Some(decode_action_availability(row, &action_columns)?);
                }
                Ok(record)
            })
            .collect::<Result<Vec<_>, ReadServiceError>>()?;
        Ok(MaterializedRead {
            rows,
            next_cursor,
            total_count,
        })
    }

    async fn log_reads(
        &self,
        transaction: &tokio_postgres::Transaction<'_>,
        request: &RecordReadRequest,
        plan: &ReadPlan,
        ids: &[String],
    ) -> Result<(), ReadServiceError> {
        crate::subject_access_log::record_reads(
            transaction,
            &self.registry,
            self.read_alerts.as_ref(),
            &plan.entity,
            &request.entity_id,
            &request.context,
            ids,
            &request.operation_id,
            &self.expected,
            &request.correlation,
            &self.audit,
        )
        .await
    }

    fn next_cursor(
        &self,
        row: &tokio_postgres::Row,
        selected_fields: &[String],
        query: &crate::api::CompiledReadQuery,
    ) -> Result<String, ReadServiceError> {
        let last_record_id = row
            .try_get::<_, String>(0)
            .map_err(|_| ReadServiceError::Unavailable)?;
        let sort_value = if query.order.is_some() {
            row.try_get::<_, Option<Value>>(selected_fields.len() + 2)
                .map_err(|_| ReadServiceError::Unavailable)?
                .and_then(cursor_sort_value)
        } else {
            None
        };
        let payload = self
            .cursors
            .new_payload(
                now_unix_seconds(),
                query.cursor_binding.clone(),
                query.cursor_query.clone(),
                CursorContinuation {
                    last_record_id,
                    sort_value,
                },
            )
            .map_err(|_| ReadServiceError::Unavailable)?;
        self.cursors
            .encode(&payload)
            .map_err(|_| ReadServiceError::Unavailable)
    }

    fn terminal(
        &self,
        request: &RecordReadRequest,
        claims: &ClaimContext,
        plan: &ReadPlan,
        outcome: TerminalAuditOutcome,
        result_count: usize,
        record_revision: Option<i64>,
    ) -> Result<TerminalAudit, ReadServiceError> {
        let key_hasher = self.audit.profile().key_hasher();
        let principal_reference = claims
            .principal()
            .map(|principal| {
                crate::audit::principal_pseudonym(
                    &key_hasher,
                    &self.expected.activation_id,
                    principal,
                    claims.caller_issuer(),
                )
            })
            .transpose()
            .map_err(|_| ReadServiceError::Unavailable)?;
        let record_reference = target_record(&request.kind)
            .map(|record_id| {
                key_hasher.audit_reference_hash(
                    "breg-record-v1",
                    &self.expected.activation_id,
                    record_id,
                )
            })
            .transpose()
            .map_err(|_| ReadServiceError::Unavailable)?;
        let field_set_reference = field_set_reference(
            self.audit.profile(),
            &self.expected.activation_id,
            &request.selected_fields,
        )?;
        Ok(TerminalAudit {
            context: claims.audit_context().cloned(),
            outcome,
            method: request.method,
            operation_id: request.operation_id.clone(),
            entity_id: Some(plan.entity.id.clone()),
            action_id: None,
            package_revision: self.expected.activation_id.clone(),
            selected_access_profile: claims.access_profile().to_owned(),
            purpose_present: claims.purpose().is_some(),
            principal_reference,
            record_reference,
            record_revision,
            result_count: (outcome != TerminalAuditOutcome::Unresolved).then_some(result_count),
            field_set_reference: Some(field_set_reference),
            acting_for: claims.acting_for(),
            memberships: Vec::new(),
            hierarchy_move: None,
            correlation: request.correlation.clone(),
        })
    }

    async fn probe_mandate(
        &self,
        check: &crate::api::AdmittedMandateCheck,
    ) -> super::Result<MandateCheckAnswer> {
        let principal = check
            .claims
            .principal()
            .ok_or(super::PostgresKernelError::RegistryUnavailable)?;
        let client = self.pool.get().await?;
        let mut session = QueryCancellationGuard::new(self.pool.clone(), client);
        let mut guarded = begin_registry_transaction(
            session.client(),
            self.lock_key,
            self.lock_timeout,
            &self.expected,
        )
        .await?;
        guarded
            .set_statement_budget(MEMBERSHIP_STATEMENT_TIMEOUT)
            .await?;
        guarded
            .install_membership_context_as_role(
                principal,
                &check.profile,
                &self.expected.activation_id,
            )
            .await?;
        let request = &check.request;
        let helper = crate::membership::mandate_function_name(request.mandate_source.as_str());
        let row = guarded
            .transaction()
            .query_opt(
                &format!(
                    "SELECT record_id, record_revision, valid_until FROM registry_context.{}($1, $2)",
                    quote_identifier(&helper)
                ),
                &[&request.actor.subject, &request.party],
            )
            .await?;
        guarded.reset_policy_role().await?;
        guarded.commit().await?;
        session.disarm();

        let Some(row) = row else {
            return Ok(MandateCheckAnswer::Refused {});
        };
        let until: Option<chrono::DateTime<chrono::Utc>> = row.try_get("valid_until")?;
        Ok(MandateCheckAnswer::Allowed {
            mandate: Mandate {
                record_id: row.try_get("record_id")?,
                revision: row.try_get("record_revision")?,
                source: request.mandate_source.clone(),
                valid_until: until
                    .map(|end| end.to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true)),
                copy_age_seconds: None,
            },
        })
    }

    async fn execute_acting_for_parties(
        &self,
        request: crate::api::ActingForPartiesRequest,
    ) -> Result<crate::api::ActingForPartiesPage, ReadServiceError> {
        #[derive(serde::Deserialize, serde::Serialize)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        struct PartiesCursor {
            kind: String,
            activation_id: String,
            principal_reference: String,
            limit: u16,
            expires_at_unix_seconds: u64,
            after_record_type: String,
            after_party: Uuid,
        }

        if !profile_is_keyed(self.audit.profile()) {
            return Err(ReadServiceError::Unavailable);
        }
        let Some(principal) = request.claims.principal() else {
            return Err(ReadServiceError::Unavailable);
        };
        let principal_reference = match request.claims.caller_issuer() {
            None => self
                .cursors
                .binding_digest_bytes(b"breg-cursor-principal-v3", principal.as_bytes()),
            Some(issuer) => self.cursors.binding_digest(
                b"breg-cursor-issuer-principal-v3",
                &json!({"issuer": issuer, "subject": principal}),
            ),
        }
        .map_err(|_| ReadServiceError::Unavailable)?;
        let now = now_unix_seconds();
        let (effective_limit, after) = if let Some(token) = request.cursor.as_deref() {
            let decoded = self
                .cursors
                .open_external::<PartiesCursor>(token)
                .map_err(|_| ReadServiceError::CursorInvalid)?;
            if decoded.kind != "acting-for-parties-v1"
                || decoded.activation_id != self.expected.activation_id
                || decoded.principal_reference != principal_reference
                || request
                    .limit
                    .is_some_and(|explicit| decoded.limit != explicit)
                || decoded.expires_at_unix_seconds <= now
            {
                return Err(ReadServiceError::CursorInvalid);
            }
            (
                decoded.limit,
                Some((decoded.after_record_type, decoded.after_party)),
            )
        } else {
            (request.limit.unwrap_or(DEFAULT_PARTIES_LIMIT), None)
        };

        let _attempt = crate::audit::begin_acting_for_parties_pre_io_audit(
            &self.audit,
            &self.expected,
            &request.claims,
            &request.correlation,
        )
        .await
        .map_err(|_| ReadServiceError::Unavailable)?;

        let limit = usize::from(effective_limit);
        let mut parties = Vec::with_capacity(limit);
        let mut has_more = false;
        let mut sources_by_key_type: BTreeMap<&str, Vec<&crate::api::ActingForSourceQuery>> =
            BTreeMap::new();
        for source in &request.sources {
            sources_by_key_type
                .entry(source.key_record_type.as_str())
                .or_default()
                .push(source);
        }
        if !sources_by_key_type.is_empty() {
            let client = self
                .pool
                .get()
                .await
                .map_err(|_| ReadServiceError::Unavailable)?;
            let mut session = QueryCancellationGuard::new(self.pool.clone(), client);
            let mut guarded = begin_registry_transaction(
                session.client(),
                self.lock_key,
                self.lock_timeout,
                &self.expected,
            )
            .await
            .map_err(|_| ReadServiceError::Unavailable)?;
            guarded
                .set_statement_budget(MEMBERSHIP_STATEMENT_TIMEOUT)
                .await
                .map_err(|_| ReadServiceError::Unavailable)?;
            for (key_record_type, group_sources) in sources_by_key_type {
                if let Some((after_type, _)) = &after {
                    if key_record_type < after_type.as_str() {
                        continue;
                    }
                }
                let after_party: Option<Uuid> = after
                    .as_ref()
                    .filter(|(after_type, _)| after_type.as_str() == key_record_type)
                    .map(|(_, party)| *party);
                let fetch_limit = i64::try_from(limit.saturating_sub(parties.len()) + 1)
                    .map_err(|_| ReadServiceError::Unavailable)?;
                let mut grouped: BTreeMap<Uuid, Vec<crate::api::ActingForPartySource>> =
                    BTreeMap::new();
                for source in group_sources {
                    let Some(first_profile) = source.admitted_profiles.first() else {
                        continue;
                    };
                    guarded
                        .install_membership_context_as_role(
                            principal,
                            first_profile,
                            &self.expected.activation_id,
                        )
                        .await
                        .map_err(|_| ReadServiceError::Unavailable)?;
                    let helper =
                        crate::membership::parties_function_name(&source.source_record_type);
                    let rows = guarded
                        .transaction()
                        .query(
                            &format!(
                                "SELECT party,
                                        to_char(valid_from AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"'),
                                        to_char(valid_until AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"')
                                   FROM registry_context.{}()
                                  WHERE ($1::uuid IS NULL OR party > $1)
                                  ORDER BY party ASC, valid_from ASC NULLS FIRST, valid_until ASC NULLS FIRST
                                  LIMIT $2",
                                quote_identifier(&helper)
                            ),
                            &[&after_party, &fetch_limit],
                        )
                        .await
                        .map_err(|_| ReadServiceError::Unavailable)?;
                    for row in rows {
                        let party: Uuid =
                            row.try_get(0).map_err(|_| ReadServiceError::Unavailable)?;
                        let valid_from = row
                            .try_get::<_, Option<String>>(1)
                            .map_err(|_| ReadServiceError::Unavailable)?
                            .map(|raw| normalize_rfc3339_utc(&raw))
                            .transpose()?;
                        let valid_until = row
                            .try_get::<_, Option<String>>(2)
                            .map_err(|_| ReadServiceError::Unavailable)?
                            .map(|raw| normalize_rfc3339_utc(&raw))
                            .transpose()?;
                        grouped
                            .entry(party)
                            .or_default()
                            .push(crate::api::ActingForPartySource {
                                record_type: source.source_record_type.clone(),
                                profiles: source.admitted_profiles.clone(),
                                valid_from: valid_from.filter(|_| source.discloses_valid_from),
                                valid_until: valid_until.filter(|_| source.discloses_valid_until),
                            });
                    }
                }
                for (party, mut sources) in grouped {
                    if parties.len() == limit {
                        has_more = true;
                        break;
                    }
                    sources.sort_by(|left, right| {
                        (
                            &left.record_type,
                            &left.valid_from,
                            &left.valid_until,
                            &left.profiles,
                        )
                            .cmp(&(
                                &right.record_type,
                                &right.valid_from,
                                &right.valid_until,
                                &right.profiles,
                            ))
                    });
                    sources.dedup();
                    parties.push(crate::api::ActingForParty {
                        party,
                        record_type: key_record_type.to_owned(),
                        sources,
                    });
                }
                if has_more {
                    break;
                }
            }
            guarded
                .reset_policy_role()
                .await
                .map_err(|_| ReadServiceError::Unavailable)?;
            guarded
                .commit()
                .await
                .map_err(|_| ReadServiceError::Unavailable)?;
            session.disarm();
        }

        let next_cursor = if has_more {
            let last = parties.last().ok_or(ReadServiceError::Unavailable)?;
            let expires_at_unix_seconds = now
                .checked_add(self.cursors.max_age().as_secs())
                .ok_or(ReadServiceError::Unavailable)?;
            Some(
                self.cursors
                    .seal_external(&PartiesCursor {
                        kind: "acting-for-parties-v1".to_owned(),
                        activation_id: self.expected.activation_id.clone(),
                        principal_reference,
                        limit: effective_limit,
                        expires_at_unix_seconds,
                        after_record_type: last.record_type.clone(),
                        after_party: last.party,
                    })
                    .map_err(|_| ReadServiceError::Unavailable)?,
            )
        } else {
            None
        };

        let entry = crate::audit::acting_for_parties_terminal_entry(
            self.audit.profile(),
            &self.expected,
            &request.claims,
            parties.len(),
            request.correlation,
        )
        .map_err(|_| ReadServiceError::Unavailable)?;
        self.audit
            .append(entry)
            .await
            .map_err(|_| ReadServiceError::Unavailable)?;

        Ok(crate::api::ActingForPartiesPage {
            parties,
            page_info: crate::api::ActingForPartiesPageInfo {
                has_more,
                next_cursor,
            },
        })
    }
}

fn normalize_rfc3339_utc(raw: &str) -> Result<String, ReadServiceError> {
    let parsed = parse_rfc3339_utc(raw)?;
    parsed
        .format(&time::format_description::well_known::Rfc3339)
        .map_err(|_| ReadServiceError::Unavailable)
}

#[cfg(feature = "postgres-test")]
fn summarize_query_plan_for_test(plan: &Value, nodes: &mut Vec<Value>) {
    let spatial_index_condition = plan
        .get("Index Cond")
        .and_then(Value::as_str)
        .is_some_and(|condition| condition.contains("breg_spgeom_") && condition.contains("&&"));
    nodes.push(json!({
        "nodeType": plan.get("Node Type"),
        "indexName": plan.get("Index Name"),
        "actualRows": plan.get("Actual Rows"),
        "actualLoops": plan.get("Actual Loops"),
        "rowsRemovedByFilter": plan.get("Rows Removed by Filter"),
        "spatialIndexCondition": spatial_index_condition,
    }));
    if let Some(children) = plan.get("Plans").and_then(Value::as_array) {
        for child in children {
            summarize_query_plan_for_test(child, nodes);
        }
    }
}

impl RecordReadService for PostgresRecordReadService {
    fn access_log(
        &self,
        request: RecordReadRequest,
        cursor: Option<String>,
        limit: u16,
    ) -> ServiceFuture<'_, Result<Option<HeldReadResponse>, ReadServiceError>> {
        Box::pin(self.read_access_log(request, cursor, limit))
    }

    fn record_attachment(
        &self,
        request: RecordReadRequest,
        slot_id: String,
    ) -> ServiceFuture<'_, Result<Option<crate::api::HeldRecordAttachment>, ReadServiceError>> {
        Box::pin(self.read_record_attachment(request, slot_id))
    }

    fn get(
        &self,
        request: RecordReadRequest,
    ) -> ServiceFuture<'_, Result<Option<HeldReadResponse>, ReadServiceError>> {
        Box::pin(async move {
            let result = self.execute(request).await?;
            Ok(result.response)
        })
    }

    fn get_many_if<'a>(
        &'a self,
        requests: Vec<RecordReadRequest>,
        retain: ExactReadSelection<'a>,
    ) -> ServiceFuture<'a, Result<bool, ReadServiceError>> {
        Box::pin(self.execute_exact_group(requests, retain))
    }

    fn list(
        &self,
        request: RecordReadRequest,
    ) -> ServiceFuture<'_, Result<HeldReadResponse, ReadServiceError>> {
        Box::pin(async move {
            self.execute(request)
                .await?
                .response
                .ok_or(ReadServiceError::Unavailable)
        })
    }

    fn list_acting_for_parties(
        &self,
        request: crate::api::ActingForPartiesRequest,
    ) -> ServiceFuture<'_, Result<crate::api::ActingForPartiesPage, ReadServiceError>> {
        Box::pin(self.execute_acting_for_parties(request))
    }

    fn check_mandate(
        &self,
        check: crate::api::AdmittedMandateCheck,
    ) -> ServiceFuture<'_, Result<MandateCheckAnswer, ReadServiceError>> {
        Box::pin(async move {
            let attempt =
                crate::audit::begin_mandate_check_audit(&self.audit, &self.expected, &check)
                    .await
                    .map_err(|_| ReadServiceError::Unavailable)?;
            // A service-stated actor alone never authorizes a membership read.
            let result = if check.context.is_some() {
                self.probe_mandate(&check)
                    .await
                    .map_err(|_| ReadServiceError::Unavailable)
            } else {
                Ok(MandateCheckAnswer::Refused {})
            };
            let terminal = crate::audit::mandate_check_terminal_record(
                self.audit.profile(),
                &self.expected,
                &check,
                &result,
            )
            .map_err(|_| ReadServiceError::Unavailable)?;
            attempt
                .finish(terminal)
                .await
                .map_err(|_| ReadServiceError::Unavailable)?;
            result
        })
    }

    fn lookup(
        &self,
        request: RecordReadRequest,
    ) -> ServiceFuture<'_, Result<Option<HeldReadResponse>, ReadServiceError>> {
        Box::pin(async move {
            let result = self.execute(request).await?;
            Ok(result.response)
        })
    }

    fn refusal(
        &self,
        request: crate::api::RecordReadRefusal,
    ) -> ServiceFuture<'_, Result<(), ReadServiceError>> {
        Box::pin(async move {
            crate::audit::record_read_refusal_audit(&self.audit, &self.expected, request)
                .await
                .map_err(|_| ReadServiceError::Unavailable)
        })
    }
}

struct ReadResult {
    response: Option<HeldReadResponse>,
    result_count: usize,
    record_revision: Option<i64>,
}

impl ReadResult {
    fn enforce_spatial_response_budget(
        self,
        request: &RecordReadRequest,
    ) -> Result<Self, ReadServiceError> {
        let bounded = request.representation == CursorRepresentation::GeoJson
            || request_query(&request.kind).is_some_and(|query| query.spatial.is_some());
        if bounded
            && self
                .response
                .as_ref()
                .is_some_and(|response| response.body().len() > MAX_SPATIAL_RESPONSE_BYTES)
        {
            return Err(ReadServiceError::Unavailable);
        }
        Ok(self)
    }

    fn empty_get() -> Self {
        Self {
            response: None,
            result_count: 0,
            record_revision: None,
        }
    }

    fn from_materialized(
        registry: &CompiledRegistry,
        request: &RecordReadRequest,
        plan: &ReadPlan,
        mut materialized: MaterializedRead,
        field_encryption: Option<&FieldEncryptionService>,
    ) -> Result<Self, ReadServiceError> {
        decrypt_materialized_rows(&plan.entity, &mut materialized.rows, field_encryption)?;
        match (plan.operation, request.representation) {
            (Operation::Get, CursorRepresentation::Json) => {
                let Some(record) = materialized.rows.into_iter().next() else {
                    return Ok(Self::empty_get());
                };
                let revision =
                    i64::try_from(record.revision).map_err(|_| ReadServiceError::Unavailable)?;
                let member = record.into_record_member()?;
                let body = record_profile::single_response(
                    registry.registry_id(),
                    &plan.entity,
                    member,
                    RecordRepresentation::Json,
                )
                .map_err(|_| ReadServiceError::Unavailable)?;
                let response = HeldReadResponse::from_json(&body)?;
                Ok(Self {
                    response: Some(response),
                    result_count: 1,
                    record_revision: Some(revision),
                })
            }
            (Operation::Get, CursorRepresentation::JsonLd) => {
                let Some(record) = materialized.rows.into_iter().next() else {
                    return Ok(Self::empty_get());
                };
                let revision =
                    i64::try_from(record.revision).map_err(|_| ReadServiceError::Unavailable)?;
                let member = record.into_record_member()?;
                let body = record_profile::single_response(
                    registry.registry_id(),
                    &plan.entity,
                    member,
                    RecordRepresentation::JsonLd,
                )
                .map_err(|_| ReadServiceError::Unavailable)?;
                let response = HeldReadResponse::from_json_ld(&body)?;
                Ok(Self {
                    response: Some(response),
                    result_count: 1,
                    record_revision: Some(revision),
                })
            }
            (Operation::Get, CursorRepresentation::GeoJson) => {
                let Some(record) = materialized.rows.into_iter().next() else {
                    return Ok(Self::empty_get());
                };
                let revision =
                    i64::try_from(record.revision).map_err(|_| ReadServiceError::Unavailable)?;
                let response =
                    HeldReadResponse::from_geojson(&feature_value(&plan.entity, record)?)?;
                Ok(Self {
                    response: Some(response),
                    result_count: 1,
                    record_revision: Some(revision),
                })
            }
            (Operation::List, CursorRepresentation::Json) => {
                let result_count = materialized.rows.len();
                let items = materialized
                    .rows
                    .into_iter()
                    .map(RecordEnvelope::into_record_member)
                    .collect::<Result<Vec<_>, _>>()?;
                let mut extensions = Map::new();
                if let Some(count) = materialized.total_count {
                    extensions.insert("count".to_owned(), json!(count));
                }
                if request.include_actions.is_some() {
                    extensions.insert("actionsChecked".to_owned(), json!(["guards"]));
                }
                let mut body = record_profile::collection_response(
                    registry.registry_id(),
                    &plan.entity,
                    items,
                    materialized.next_cursor,
                    extensions,
                    RecordRepresentation::Json,
                )
                .map_err(|_| ReadServiceError::Unavailable)?;
                echo_as_of(&mut body, &request.kind);
                let response = HeldReadResponse::from_json(&body)?;
                Ok(Self {
                    response: Some(response),
                    result_count,
                    record_revision: None,
                })
            }
            (Operation::List, CursorRepresentation::JsonLd) => {
                let result_count = materialized.rows.len();
                let items = materialized
                    .rows
                    .into_iter()
                    .map(RecordEnvelope::into_record_member)
                    .collect::<Result<Vec<_>, _>>()?;
                let mut extensions = Map::new();
                if let Some(count) = materialized.total_count {
                    extensions.insert("count".to_owned(), json!(count));
                }
                if request.include_actions.is_some() {
                    extensions.insert("actionsChecked".to_owned(), json!(["guards"]));
                }
                let mut body = record_profile::collection_response(
                    registry.registry_id(),
                    &plan.entity,
                    items,
                    materialized.next_cursor,
                    extensions,
                    RecordRepresentation::JsonLd,
                )
                .map_err(|_| ReadServiceError::Unavailable)?;
                echo_as_of(&mut body, &request.kind);
                let response = HeldReadResponse::from_json_ld(&body)?;
                Ok(Self {
                    response: Some(response),
                    result_count,
                    record_revision: None,
                })
            }
            (Operation::List, CursorRepresentation::GeoJson) => {
                let result_count = materialized.rows.len();
                let next_cursor = materialized.next_cursor;
                let mut registry = json!({
                    "pageInfo": {"nextCursor": next_cursor},
                });
                if let Some(count) = materialized.total_count {
                    registry["count"] = json!(count);
                }
                let links = geojson_links(request, next_cursor.as_deref())?;
                let features = materialized
                    .rows
                    .into_iter()
                    .map(|record| feature_value(&plan.entity, record))
                    .collect::<Result<Vec<_>, _>>()?;
                let mut body = json!({
                    "type": "FeatureCollection",
                    "features": features,
                    "numberReturned": result_count,
                    "registry": registry,
                });
                if let Some(links) = links {
                    body["links"] = links;
                }
                let response = HeldReadResponse::from_geojson(&body)?;
                Ok(Self {
                    response: Some(response),
                    result_count,
                    record_revision: None,
                })
            }
            (Operation::Lookup, CursorRepresentation::Json) => {
                let mut rows = materialized.rows.into_iter();
                let Some(record) = rows.next() else {
                    return Ok(Self::empty_get());
                };
                if rows.next().is_some() {
                    return Ok(Self::empty_get());
                }
                let revision =
                    i64::try_from(record.revision).map_err(|_| ReadServiceError::Unavailable)?;
                let member = record.into_record_member()?;
                let body = record_profile::single_response(
                    registry.registry_id(),
                    &plan.entity,
                    member,
                    RecordRepresentation::Json,
                )
                .map_err(|_| ReadServiceError::Unavailable)?;
                let response = HeldReadResponse::from_json(&body)?;
                Ok(Self {
                    response: Some(response),
                    result_count: 1,
                    record_revision: Some(revision),
                })
            }
            (Operation::Lookup, CursorRepresentation::JsonLd) => {
                let mut rows = materialized.rows.into_iter();
                let Some(record) = rows.next() else {
                    return Ok(Self::empty_get());
                };
                if rows.next().is_some() {
                    return Ok(Self::empty_get());
                }
                let revision =
                    i64::try_from(record.revision).map_err(|_| ReadServiceError::Unavailable)?;
                let member = record.into_record_member()?;
                let body = record_profile::single_response(
                    registry.registry_id(),
                    &plan.entity,
                    member,
                    RecordRepresentation::JsonLd,
                )
                .map_err(|_| ReadServiceError::Unavailable)?;
                let response = HeldReadResponse::from_json_ld(&body)?;
                Ok(Self {
                    response: Some(response),
                    result_count: 1,
                    record_revision: Some(revision),
                })
            }
            _ => Err(ReadServiceError::Unavailable),
        }
    }
}

struct MaterializedRead {
    rows: Vec<RecordEnvelope>,
    next_cursor: Option<String>,
    total_count: Option<i64>,
}

/// Open every encrypted member of the materialized rows at the response edge.
///
/// Rows keep tagged members until here, so captured rows and journal
/// comparison never depend on decryption; the HTTP response decrypts, and any
/// open failure fails the whole response closed with the field-encryption
/// problem, value-free. Entities without encrypted fields are untouched.
fn decrypt_materialized_rows(
    entity: &CompiledEntity,
    rows: &mut [RecordEnvelope],
    field_encryption: Option<&FieldEncryptionService>,
) -> Result<(), ReadServiceError> {
    for record in rows {
        open_row_members(entity, &record.id, &mut record.data, field_encryption)?;
    }
    Ok(())
}

/// Open every encrypted member of one decoded row map at a response edge.
///
/// Row members key by their active API name, like the materialized read
/// response rows and the history and revision rows below. Members stay tagged
/// until the enumerated caller-authorized response edges call this, and any
/// open failure fails the whole read closed with the field-encryption
/// problem, value-free. An entity without encrypted fields returns without
/// touching key state.
pub(super) fn open_row_members(
    entity: &CompiledEntity,
    record_id: &str,
    data: &mut Map<String, Value>,
    field_encryption: Option<&FieldEncryptionService>,
) -> Result<(), ReadServiceError> {
    open_members(entity, record_id, data, field_encryption, true)
}

/// Load the fields of one entity whose field-encryption flip declared
/// retain-plaintext-history. A database bootstrapped before the flips table
/// existed has no rows to read, which reads as the empty set; a Registry that
/// never flipped a field reads the same way.
pub(super) async fn load_retained_plaintext_fields(
    transaction: &tokio_postgres::Transaction<'_>,
    entity_id: &str,
) -> Result<BTreeSet<String>, ReadServiceError> {
    let rows = transaction
        .query(
            "SELECT field_id
               FROM registry_internal.registry_field_encryption_flips
              WHERE entity_id = $1
                AND history_choice = 'retain-plaintext-history'",
            &[&entity_id],
        )
        .await;
    let rows = match rows {
        Ok(rows) => rows,
        Err(error) if error.code() == Some(&tokio_postgres::error::SqlState::UNDEFINED_TABLE) => {
            return Ok(BTreeSet::new());
        }
        Err(_) => return Err(ReadServiceError::Unavailable),
    };
    rows.into_iter()
        .map(|row| {
            row.try_get::<_, String>(0)
                .map_err(|_| ReadServiceError::Unavailable)
        })
        .collect()
}

/// Open every encrypted member of one decoded history or revision row map,
/// honoring the fields whose flip declared retain-plaintext-history.
///
/// History and revision rows can span a field's flip boundary: rows at or
/// after the boundary carry the tagged envelope member, and rows before it
/// carry the plaintext the revision recorded under the declared choice.
/// Snapshot decode has already validated each member against its own
/// revision's descriptor. That descriptor compatibility says whether the
/// member is retained plaintext or an envelope; value shape never decides.
/// Recorded envelope members keep the strict authenticated-open rule.
pub(super) fn open_history_row_members(
    entity: &CompiledEntity,
    record_id: &str,
    data: &mut Map<String, Value>,
    field_encryption: Option<&FieldEncryptionService>,
    compatibility: &HistorySchemaCompatibility,
) -> Result<(), ReadServiceError> {
    let encrypted_fields = entity
        .stored_fields
        .iter()
        .filter(|field| field.logical.encryption.is_some())
        .collect::<Vec<_>>();
    if encrypted_fields.is_empty() {
        return Ok(());
    }
    for field in &encrypted_fields {
        let key = field.logical.api_name.as_str();
        let Some(member) = data.get_mut(key) else {
            continue;
        };
        let recorded = compatibility
            .fields
            .get(field.logical.id.as_str())
            .ok_or(ReadServiceError::Unavailable)?;
        if recorded.retained_plaintext {
            // Representation comes from the hash-bound descriptor, never the
            // user-controlled JSON shape. A legitimate plaintext object may
            // have the same shape as the envelope tag.
            continue;
        }
        let service = field_encryption.ok_or(ReadServiceError::FieldEncryptionUnavailable)?;
        let opened = open_member_value(
            service,
            &entity.id,
            &field.logical.id,
            record_id,
            &field.logical.field_type,
            member,
        )
        .map_err(|_| ReadServiceError::FieldEncryptionUnavailable)?;
        *member = opened.unwrap_or(Value::Null);
    }
    Ok(())
}

fn open_members(
    entity: &CompiledEntity,
    record_id: &str,
    data: &mut Map<String, Value>,
    field_encryption: Option<&FieldEncryptionService>,
    keyed_by_api_name: bool,
) -> Result<(), ReadServiceError> {
    let has_encrypted_fields = entity
        .stored_fields
        .iter()
        .any(|field| field.logical.encryption.is_some());
    if !has_encrypted_fields {
        return Ok(());
    }
    // Dispatch admission refuses these entities without key state, so members
    // reaching here without it means that boundary was bypassed.
    let service = field_encryption.ok_or(ReadServiceError::FieldEncryptionUnavailable)?;
    crate::field_encryption::open_member_map(entity, record_id, data, service, keyed_by_api_name)
        .map_err(|_| ReadServiceError::FieldEncryptionUnavailable)
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct RecordEnvelope {
    pub(super) id: String,
    pub(super) revision: u64,
    pub(super) data: Map<String, Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) actions: Option<Vec<Value>>,
}

impl RecordEnvelope {
    fn into_record_member(self) -> Result<Value, ReadServiceError> {
        let mut extensions = Map::new();
        if let Some(actions) = self.actions {
            extensions.insert("actions".to_owned(), Value::Array(actions));
        }
        record_profile::record_member(self.id, self.revision.to_string(), self.data, extensions)
            .map_err(|_| ReadServiceError::Unavailable)
    }
}

fn feature_value(
    entity: &CompiledEntity,
    record: RecordEnvelope,
) -> Result<Value, ReadServiceError> {
    let geometry_field = entity
        .geojson
        .as_ref()
        .ok_or(ReadServiceError::Unavailable)?
        .geometry_field
        .clone();
    let geometry_api_name =
        compiled_api_name(entity, &geometry_field).ok_or(ReadServiceError::Unavailable)?;
    let mut properties = record.data;
    let geometry = match properties.remove(geometry_api_name) {
        Some(Value::Null) | None => Value::Null,
        Some(value) => {
            let field = entity
                .fields
                .get(&geometry_field)
                .ok_or(ReadServiceError::Unavailable)?;
            if !field.field_type.is_crs84_geometry()
                || !crate::data::validate_field_value(
                    crate::data::FieldValue::Json(&value),
                    &field.field_type,
                )
            {
                return Err(ReadServiceError::Unavailable);
            }
            value
        }
    };
    Ok(json!({
        "type": "Feature",
        "id": record.id,
        "geometry": geometry,
        "properties": properties,
        "registry": {"revision": record.revision},
    }))
}

fn geojson_links(
    request: &RecordReadRequest,
    next_cursor: Option<&str>,
) -> Result<Option<Value>, ReadServiceError> {
    let Some(next_cursor) = next_cursor else {
        return Ok(None);
    };
    let Some(prefix) = request.geojson_next_link_prefix.as_deref() else {
        return Ok(None);
    };
    if request.adapter != CursorAdapter::Gis
        || prefix.is_empty()
        || prefix.len() > 2048
        || prefix.bytes().any(|byte| byte.is_ascii_control())
    {
        return Err(ReadServiceError::Unavailable);
    }
    Ok(Some(json!([{
        "rel": "next",
        "type": "application/geo+json",
        "href": format!("{prefix}{next_cursor}"),
    }])))
}

fn request_operation(kind: &RecordReadKind) -> Operation {
    match kind {
        RecordReadKind::Get { .. } => Operation::Get,
        RecordReadKind::List { .. } | RecordReadKind::Relationship { .. } => Operation::List,
        RecordReadKind::Lookup { .. } => Operation::Lookup,
    }
}

/// `:current` and `:as-of` collections echo the instant they read at in
/// `meta.asOf`: a calendar date on a date interval, a UTC instant otherwise.
fn echo_as_of(body: &mut Value, kind: &RecordReadKind) {
    if let Some(query) = request_query(kind).filter(|query| {
        matches!(
            query.kind,
            CompiledQueryKind::Current | CompiledQueryKind::AsOf
        )
    }) {
        if let Some(instant) = &query.temporal_instant {
            body["meta"]["asOf"] = Value::String(instant.clone());
        }
    }
}

fn request_query(kind: &RecordReadKind) -> Option<&crate::api::CompiledReadQuery> {
    match kind {
        RecordReadKind::List { plan } | RecordReadKind::Relationship { plan, .. } => Some(plan),
        RecordReadKind::Get { .. } | RecordReadKind::Lookup { .. } => None,
    }
}

fn target_record(kind: &RecordReadKind) -> Option<&str> {
    match kind {
        RecordReadKind::Get { id } | RecordReadKind::Relationship { root_id: id, .. } => {
            Some(id.as_str())
        }
        RecordReadKind::List { .. } | RecordReadKind::Lookup { .. } => None,
    }
}

struct ReadPlan {
    operation: Operation,
    source_entity: CompiledEntity,
    entity: CompiledEntity,
    query_operation: Option<CompiledQueryOperation>,
    read_path: Option<CompiledReadPath>,
    through_entity: Option<CompiledEntity>,
}

fn validate_lookup_values(
    entity: &CompiledEntity,
    selector: &crate::model::CompiledSelectorProfile,
    values: &[LookupSelectorValue],
) -> Result<(), ()> {
    if selector.fields.len() != values.len() {
        return Err(());
    }
    for (expected_field, value) in selector.fields.iter().zip(values) {
        if expected_field != &value.field_id
            || compiled_field_type(entity, &value.field_id) != Some(&value.field_type)
            || validate_field_value(&value.value, &value.field_type).is_err()
        {
            return Err(());
        }
    }
    Ok(())
}

impl ReadPlan {
    fn from_request(
        registry: &CompiledRegistry,
        expected: &ExpectedRegistryIdentity,
        cursors: &CursorCodec,
        request: &RecordReadRequest,
    ) -> Result<Self, ()> {
        let operation = request_operation(&request.kind);
        let route = registry
            .routes()
            .routes
            .iter()
            .find(|route| route.id == request.operation_id)
            .ok_or(())?;
        let source_entity = registry.entities().get(&request.entity_id).ok_or(())?;
        let profile = source_entity
            .access_profiles
            .get(request.context.selected_profile())
            .ok_or(())?;
        let mut entity = source_entity;
        let mut read_path = None;
        let mut through_entity = None;
        let query_operation = match &request.kind {
            RecordReadKind::Get { id } => {
                if operation != Operation::Get || !valid_canonical_uuid(id) {
                    return Err(());
                }
                None
            }
            RecordReadKind::List { plan } => {
                if operation != Operation::List
                    || route.query_kind != Some(plan.kind)
                    || plan.route_id != route.id
                {
                    return Err(());
                }
                let compiled_query = registry
                    .queries()
                    .operations
                    .iter()
                    .find(|operation| {
                        operation.id == plan.query_operation_id
                            && operation.route_id == route.id
                            && operation.entity_id == source_entity.id
                            && operation.profile_id == request.context.selected_profile()
                            && operation.kind == plan.kind
                            && operation.read_path.is_none()
                            && operation.selector_fields.is_empty()
                    })
                    .ok_or(())?;
                validate_compiled_query_request(
                    registry,
                    expected,
                    cursors,
                    source_entity,
                    compiled_query,
                    request,
                    plan,
                )?;
                Some(compiled_query.clone())
            }
            RecordReadKind::Lookup { selector } => {
                if operation != Operation::Lookup || route.id != selector.route_id {
                    return Err(());
                }
                let selector_profile = source_entity
                    .selector_profiles
                    .get(&selector.selector_id)
                    .ok_or(())?;
                let grant = profile
                    .lookups
                    .iter()
                    .find(|lookup| lookup.selector == selector.selector_id)
                    .ok_or(())?;
                if grant.value_origin != selector.value_origin {
                    return Err(());
                }
                validate_lookup_values(source_entity, selector_profile, &selector.values)?;
                let compiled_query = registry
                    .queries()
                    .operations
                    .iter()
                    .find(|operation| {
                        operation.id == selector.query_operation_id
                            && operation.route_id == route.id
                            && operation.entity_id == source_entity.id
                            && operation.profile_id == request.context.selected_profile()
                            && operation.kind == CompiledQueryKind::List
                            && operation.read_path.is_none()
                            && operation.selector_fields == selector_profile.fields
                    })
                    .ok_or(())?;
                Some(compiled_query.clone())
            }
            RecordReadKind::Relationship {
                root_id,
                path_id,
                plan,
            } => {
                if operation != Operation::List
                    || !valid_canonical_uuid(root_id)
                    || route.query_kind != Some(plan.kind)
                    || plan.route_id != route.id
                {
                    return Err(());
                }
                let path = source_entity.read_paths.get(path_id).ok_or(())?;
                if route.id != format!("records.{}.path.{}", source_entity.id, path.id) {
                    return Err(());
                }
                let through = registry.entities().get(&path.through).ok_or(())?;
                let target_entity = registry.entities().get(&path.to).ok_or(())?;
                let grant = profile
                    .read_paths
                    .iter()
                    .find(|grant| grant.path == path.id)
                    .ok_or(())?;
                if !request.selected_fields.is_subset(&grant.readable_fields) {
                    return Err(());
                }
                let compiled_query = registry
                    .queries()
                    .operations
                    .iter()
                    .find(|operation| {
                        operation.id == plan.query_operation_id
                            && operation.route_id == route.id
                            && operation.entity_id == target_entity.id
                            && operation.profile_id == request.context.selected_profile()
                            && operation.kind == plan.kind
                            && operation.read_path.as_deref() == Some(path.id.as_str())
                            && operation.selector_fields.is_empty()
                    })
                    .ok_or(())?;
                validate_compiled_query_request(
                    registry,
                    expected,
                    cursors,
                    target_entity,
                    compiled_query,
                    request,
                    plan,
                )?;
                entity = target_entity;
                read_path = Some(path.clone());
                through_entity = Some(through.clone());
                Some(compiled_query.clone())
            }
        };
        if route.operation != operation
            || route.method != request.method
            || route.entity_id != request.entity_id
            || !route
                .access_profiles
                .iter()
                .any(|profile| profile == request.context.selected_profile())
            || (read_path.is_none() && !profile.operations.contains(&operation))
            || request.maximum_records == 0
            || request.maximum_records > MAX_SQL_LIMIT
            || operation == Operation::Get && request.maximum_records != 1
            || operation == Operation::Lookup && request.maximum_records != 2
            || operation == Operation::List
                && request_query(&request.kind)
                    .and_then(|query| usize::from(query.page_size).checked_add(1))
                    != Some(request.maximum_records)
            || !valid_read_representation_request(request)
            || !valid_entity_inventory(registry, source_entity)
            || !valid_entity_inventory(registry, entity)
            || (read_path.is_none() && !request.selected_fields.is_subset(&profile.readable_fields))
            || request
                .selected_fields
                .iter()
                .any(|field| compiled_field_type(entity, field).is_none())
            || !valid_include_actions_request(
                registry,
                entity,
                operation,
                read_path.is_some(),
                request,
            )
        {
            return Err(());
        }
        Ok(Self {
            operation,
            source_entity: source_entity.clone(),
            entity: entity.clone(),
            query_operation,
            read_path,
            through_entity,
        })
    }
}

fn valid_include_actions_request(
    registry: &CompiledRegistry,
    entity: &CompiledEntity,
    operation: Operation,
    is_relationship: bool,
    request: &RecordReadRequest,
) -> bool {
    let Some(action_ids) = request.include_actions.as_deref() else {
        return true;
    };
    if operation != Operation::List
        || is_relationship
        || request.representation == CursorRepresentation::GeoJson
        || action_ids.is_empty()
        || action_ids.len() > crate::query::MAX_INCLUDED_ACTIONS
    {
        return false;
    }
    let mut seen = BTreeSet::new();
    action_ids.iter().all(|action_id| {
        seen.insert(action_id.as_str())
            && registry
                .actions()
                .actions
                .iter()
                .find(|action| action.id == *action_id)
                .is_some_and(|action| {
                    crate::model::action_offered_to_profile(
                        action,
                        request.context.selected_profile(),
                    ) && crate::model::action_targets_entity(action, &entity.id)
                })
    })
}

fn valid_read_representation_request(request: &RecordReadRequest) -> bool {
    match (
        request_operation(&request.kind),
        request.representation,
        request.adapter,
        request.adapter_origin.as_ref(),
        request.geojson_next_link_prefix.as_ref(),
    ) {
        (
            Operation::Get | Operation::List | Operation::Lookup,
            CursorRepresentation::Json | CursorRepresentation::JsonLd,
            CursorAdapter::Native,
            None,
            None,
        ) => true,
        (
            Operation::Get | Operation::List,
            CursorRepresentation::GeoJson,
            CursorAdapter::Native,
            None,
            None,
        ) => true,
        (
            Operation::Get | Operation::List,
            CursorRepresentation::GeoJson,
            CursorAdapter::Gis,
            Some(origin),
            Some(prefix),
        ) => valid_next_link_prefix(origin) && valid_next_link_prefix(prefix),
        _ => false,
    }
}

fn valid_next_link_prefix(value: &str) -> bool {
    !value.is_empty() && value.len() <= 2048 && !value.bytes().any(|byte| byte.is_ascii_control())
}

fn valid_entity_inventory(registry: &CompiledRegistry, entity: &CompiledEntity) -> bool {
    let Some(inventory) = registry.physical_names().entities.get(&entity.id) else {
        return false;
    };
    inventory.table == entity.physical_table
        && valid_physical_identifier(&entity.physical_table)
        && entity.fields.iter().all(|(id, field)| {
            inventory.fields.get(id) == Some(&field.physical_name)
                && valid_physical_identifier(&field.physical_name)
        })
}

fn validate_compiled_query_request(
    registry: &CompiledRegistry,
    expected: &ExpectedRegistryIdentity,
    cursors: &CursorCodec,
    entity: &CompiledEntity,
    operation: &CompiledQueryOperation,
    request: &RecordReadRequest,
    query: &crate::api::CompiledReadQuery,
) -> Result<(), ()> {
    let selected_fields = request.selected_fields.iter().cloned().collect::<Vec<_>>();
    let expected_maximum = usize::from(query.page_size).checked_add(1).ok_or(())?;
    if query.page_size == 0
        || query.page_size > operation.max_page_size
        || request.maximum_records != expected_maximum
        || request.maximum_records > MAX_SQL_LIMIT
        || query.cursor_binding.package_revision != expected.activation_id
        || query.cursor_binding.schema_fingerprint != expected.schema_fingerprint
        || query.cursor_binding.registry_revision != registry.revision()
        || query.cursor_binding.route_id != query.route_id
        || query.cursor_binding.query_operation_id != query.query_operation_id
        || query.cursor_binding.query_kind != query.kind
        || query.cursor_binding.selected_profile != request.context.selected_profile()
        || query.cursor_binding.page_size != query.page_size
        || query.cursor_binding.include_count != query.include_count
        || query.cursor_binding.temporal_instant != query.temporal_instant
        || query.cursor_binding.representation != request.representation
        || query.cursor_binding.adapter != request.adapter
        || query.adapter != request.adapter
        || query.cursor_binding.selected_fields != selected_fields
        || !valid_optional_cursor_reference(query.cursor_binding.principal_reference.as_deref())
        || !valid_optional_cursor_reference(query.cursor_binding.purpose_reference.as_deref())
        || !valid_cursor_reference(&query.cursor_binding.row_boundary_reference)
        || !valid_cursor_reference(&query.cursor_binding.projection_reference)
        || !valid_cursor_reference(&query.cursor_binding.query_reference)
        || !valid_cursor_reference(&query.cursor_binding.sort_reference)
        || !valid_cursor_reference(&query.cursor_binding.scope_reference)
        || !valid_optional_cursor_reference(query.cursor_binding.spatial_reference.as_deref())
        || !request
            .selected_fields
            .iter()
            .all(|field| operation.projection_fields.contains(field))
        || !operation
            .projection_fields
            .iter()
            .all(|field| compiled_field_type(entity, field).is_some())
    {
        return Err(());
    }
    match query.kind {
        CompiledQueryKind::Snapshot => return Err(()),
        CompiledQueryKind::List => {
            if query.temporal_instant.is_some() || operation.temporal.is_some() {
                return Err(());
            }
        }
        CompiledQueryKind::Current | CompiledQueryKind::AsOf => {
            let Some(binding) = operation.temporal.as_ref() else {
                return Err(());
            };
            if query.temporal_instant.is_none()
                || !entity.fields.contains_key(&binding.start_field)
                || !entity.fields.contains_key(&binding.end_field)
            {
                return Err(());
            }
        }
    }
    let scalar_fields = request
        .selected_fields
        .iter()
        .cloned()
        .collect::<BTreeSet<_>>();
    if query
        .projection
        .iter()
        .map(|field| field.field_id.clone())
        .collect::<BTreeSet<_>>()
        != scalar_fields
    {
        return Err(());
    }
    if !query.projection.is_empty() || request.selected_fields.is_empty() {
        validate_projection(entity, operation, &query.projection)?;
    }
    if let Some(filter) = &query.filter {
        let mut stats = FilterStats::default();
        validate_filter_expr(entity, operation, filter, &mut stats)?;
        if stats.predicates > 32 || stats.in_values > 100 {
            return Err(());
        }
    }
    if let Some(spatial) = &query.spatial {
        validate_spatial_query(entity, operation, spatial)?;
    }
    if let Some(order) = &query.order {
        let Some(compiled_sort) = operation
            .sort_fields
            .iter()
            .find(|candidate| candidate.field == order.field_id)
        else {
            return Err(());
        };
        if !compiled_sort
            .directions
            .contains(&CompiledQuerySortDirection::Asc)
            || query_field_type(entity, operation, &order.field_id)
                != Some(order.field_type.clone())
            || order.direction != CompiledQuerySortDirection::Asc
        {
            return Err(());
        }
    }
    if let Some(continuation) = &query.continuation {
        if !valid_canonical_uuid(&continuation.last_record_id) {
            return Err(());
        }
        match (&query.order, &continuation.sort_value) {
            (Some(order), Some(value)) => {
                if validate_field_value(value, &order.field_type).is_err() {
                    return Err(());
                }
            }
            (Some(_), None) | (None, None) => {}
            (None, Some(_)) => return Err(()),
        }
    }
    if !cursor_query_matches_request(query, request)? {
        return Err(());
    }
    let references = cursor_binding_references(cursors, request, operation, query)?;
    if query.cursor_binding.principal_reference != references.principal
        || query.cursor_binding.purpose_reference != references.purpose
        || query.cursor_binding.row_boundary_reference != references.row_boundary
        || query.cursor_binding.projection_reference != references.projection
        || query.cursor_binding.query_reference != references.query
        || query.cursor_binding.sort_reference != references.sort
        || query.cursor_binding.scope_reference != references.scope
        || query.cursor_binding.spatial_reference != references.spatial
    {
        return Err(());
    }
    Ok(())
}

fn cursor_binding_references(
    cursors: &CursorCodec,
    request: &RecordReadRequest,
    operation: &CompiledQueryOperation,
    query: &crate::api::CompiledReadQuery,
) -> Result<CursorBindingReferences, ()> {
    crate::query_binding::references(
        cursors,
        &query.route_id,
        operation,
        &request.context,
        CursorBindingQuery {
            selected_fields: &request.selected_fields,
            projection: &query.projection,
            filter: query.filter.as_ref(),
            spatial: query.spatial.as_ref(),
            order: query.order.as_ref(),
            include_count: query.include_count,
            page_size: query.page_size,
            temporal_instant: query.temporal_instant.as_deref(),
            scope: &query.cursor_query.scope,
            representation: request.representation,
            adapter: request.adapter,
            adapter_origin: request.adapter_origin.as_deref(),
        },
    )
    .map_err(|_| ())
}

fn cursor_query_matches_request(
    query: &crate::api::CompiledReadQuery,
    request: &RecordReadRequest,
) -> Result<bool, ()> {
    let expected_scope = match &request.kind {
        RecordReadKind::List { .. } => CursorQueryScope::Collection {},
        RecordReadKind::Relationship {
            root_id, path_id, ..
        } => CursorQueryScope::Relationship {
            path_id: path_id.clone(),
            root_id: root_id.clone(),
        },
        RecordReadKind::Get { .. } | RecordReadKind::Lookup { .. } => return Ok(false),
    };
    Ok(
        query.cursor_query.projection == cursor_projection_from_read(&query.projection)
            && query.cursor_query.filter == query.filter.as_ref().map(cursor_filter_expr_from_read)
            && query.cursor_query.spatial == query.spatial.as_ref().map(cursor_spatial_from_read)
            && query.cursor_query.order == query.order.as_ref().map(cursor_order_from_read)
            && query.cursor_query.include_count == query.include_count
            && query.cursor_query.page_size == query.page_size
            && query.cursor_query.temporal_instant == query.temporal_instant
            && query.cursor_query.scope == expected_scope
            && query.cursor_query.included_actions
                == request.include_actions.as_deref().unwrap_or_default(),
    )
}

fn validate_spatial_query(
    entity: &CompiledEntity,
    operation: &CompiledQueryOperation,
    spatial: &ReadSpatialQuery,
) -> Result<(), ()> {
    if operation.kind != CompiledQueryKind::List || operation.read_path.is_some() {
        return Err(());
    }
    let capability = operation
        .spatial
        .as_ref()
        .and_then(|spatial| spatial.bbox.as_ref())
        .ok_or(())?;
    let maximum_longitude_span = crate::query::canonical_positive_decimal_within(
        &capability.maximum_longitude_span_degrees.to_string(),
        "360",
    )
    .map_err(|_| ())?;
    let maximum_latitude_span = crate::query::canonical_positive_decimal_within(
        &capability.maximum_latitude_span_degrees.to_string(),
        "180",
    )
    .map_err(|_| ())?;
    if spatial.bbox.geometry_field != capability.geometry_field
        || spatial.bbox.maximum_longitude_span_degrees != maximum_longitude_span
        || spatial.bbox.maximum_latitude_span_degrees != maximum_latitude_span
        || !compiled_field_type(entity, &spatial.bbox.geometry_field)
            .is_some_and(FieldTypeSource::is_crs84_geometry)
    {
        return Err(());
    }
    let parsed = crate::query::parse_read_query([(
        "bbox",
        format!(
            "{},{},{},{}",
            spatial.bbox.west, spatial.bbox.south, spatial.bbox.east, spatial.bbox.north
        ),
    )])
    .map_err(|_| ())?;
    let crate::query::ParsedReadQueryMode::Query(options) = parsed.mode else {
        return Err(());
    };
    let bbox = options.bbox.ok_or(())?;
    if !crate::query::decimal_difference_within(bbox.east(), bbox.west(), &maximum_longitude_span)
        .map_err(|_| ())?
        || !crate::query::decimal_difference_within(
            bbox.north(),
            bbox.south(),
            &maximum_latitude_span,
        )
        .map_err(|_| ())?
    {
        return Err(());
    }
    Ok(())
}

fn cursor_spatial_from_read(spatial: &ReadSpatialQuery) -> CursorSpatialQuery {
    CursorSpatialQuery {
        bbox: CursorBboxQuery {
            geometry_field: spatial.bbox.geometry_field.clone(),
            west: spatial.bbox.west.clone(),
            south: spatial.bbox.south.clone(),
            east: spatial.bbox.east.clone(),
            north: spatial.bbox.north.clone(),
            maximum_longitude_span_degrees: spatial.bbox.maximum_longitude_span_degrees.clone(),
            maximum_latitude_span_degrees: spatial.bbox.maximum_latitude_span_degrees.clone(),
        },
    }
}

fn cursor_projection_from_read(projection: &[ReadProjectionField]) -> Vec<CursorProjectionField> {
    projection
        .iter()
        .map(|field| CursorProjectionField {
            field_id: field.field_id.clone(),
            field_type: field.field_type.clone(),
        })
        .collect()
}

fn cursor_order_from_read(order: &ReadOrderClause) -> CursorOrderClause {
    CursorOrderClause {
        field_id: order.field_id.clone(),
        field_type: order.field_type.clone(),
        direction: order.direction,
    }
}

fn cursor_filter_expr_from_read(filter: &ReadFilterExpr) -> CursorFilterExpr {
    match filter {
        ReadFilterExpr::Binary { op, left, right } => CursorFilterExpr::Binary {
            op: match op {
                ReadLogicalOp::And => CursorLogicalOp::And,
                ReadLogicalOp::Or => CursorLogicalOp::Or,
            },
            left: Box::new(cursor_filter_expr_from_read(left)),
            right: Box::new(cursor_filter_expr_from_read(right)),
        },
        ReadFilterExpr::Not(expr) => CursorFilterExpr::Not {
            expr: Box::new(cursor_filter_expr_from_read(expr)),
        },
        ReadFilterExpr::Group(expr) => CursorFilterExpr::Group {
            expr: Box::new(cursor_filter_expr_from_read(expr)),
        },
        ReadFilterExpr::Predicate(predicate) => CursorFilterExpr::Predicate {
            predicate: crate::cursor::CursorFilterPredicate {
                field_id: predicate.field_id.clone(),
                field_type: predicate.field_type.clone(),
                operator: match predicate.operator {
                    ReadFilterOperator::Eq => CursorFilterOperator::Eq,
                    ReadFilterOperator::Ne => CursorFilterOperator::Ne,
                    ReadFilterOperator::Lt => CursorFilterOperator::Lt,
                    ReadFilterOperator::Le => CursorFilterOperator::Le,
                    ReadFilterOperator::Gt => CursorFilterOperator::Gt,
                    ReadFilterOperator::Ge => CursorFilterOperator::Ge,
                    ReadFilterOperator::In => CursorFilterOperator::In,
                    ReadFilterOperator::IsNull => CursorFilterOperator::IsNull,
                    ReadFilterOperator::IsNotNull => CursorFilterOperator::IsNotNull,
                    ReadFilterOperator::StartsWith => CursorFilterOperator::StartsWith,
                    ReadFilterOperator::Contains => CursorFilterOperator::Contains,
                    ReadFilterOperator::Within => CursorFilterOperator::Within,
                },
                values: predicate.values.clone(),
            },
        },
    }
}

fn valid_optional_cursor_reference(value: Option<&str>) -> bool {
    value.is_none_or(valid_cursor_reference)
}

fn valid_cursor_reference(value: &str) -> bool {
    const PREFIX: &str = "hmac-sha256:";
    value.strip_prefix(PREFIX).is_some_and(|digest| {
        digest.len() == 64 && digest.bytes().all(|byte| byte.is_ascii_hexdigit())
    })
}

fn stated_not_held(claims: &ClaimContext, error: ReadServiceError) -> bool {
    error == ReadServiceError::ActingForNotHeld
        && claims
            .party_binding()
            .is_some_and(|binding| binding.stated_actor().is_some())
}

/// A service may learn that a stated actor lacks a mandate only after the
/// refusal is recorded. An unfinished response does not record that outcome.
pub(super) fn unaudited_read_error(
    claims: &ClaimContext,
    error: ReadServiceError,
) -> ReadServiceError {
    if stated_not_held(claims, error) {
        ReadServiceError::Unavailable
    } else {
        error
    }
}

pub(crate) fn strict_claim_context(
    registry: &CompiledRegistry,
    context: &AuthorizedRequestContext,
    entity_id: &str,
) -> Result<ClaimContext, ReadServiceError> {
    let row_boundaries = context
        .row_boundaries()
        .iter()
        .map(|boundary| match boundary.operator() {
            ApiRowBoundaryOperator::Equals => {
                let value = boundary
                    .values()
                    .iter()
                    .next()
                    .ok_or(ReadServiceError::Unavailable)?;
                if boundary.values().len() != 1 {
                    return Err(ReadServiceError::Unavailable);
                }
                Ok(RowBoundaryContext::Equals {
                    field: boundary.field().to_owned(),
                    value: value.clone(),
                })
            }
            ApiRowBoundaryOperator::In => Ok(RowBoundaryContext::In {
                field: boundary.field().to_owned(),
                values: boundary.values().clone(),
            }),
        })
        .collect::<Result<Vec<_>, _>>()?;
    ClaimContext::for_compiled(
        registry,
        entity_id,
        context.principal().map(str::to_owned),
        context.selected_profile(),
        context.purpose().map(str::to_owned),
        row_boundaries,
    )
    .map(|claims| {
        claims
            .with_audit_context(context.audit_context().cloned())
            .with_party_binding(context.party_binding().cloned())
    })
    .and_then(|claims| claims.with_verified_issuer(context.caller_issuer()))
    .and_then(|claims| claims.with_recipients(context.recipients().clone()))
    .and_then(|claims| match context.task_grant() {
        Some(grant) => claims.with_task_grant(grant.clone()),
        None => Ok(claims),
    })
    .map_err(|_| ReadServiceError::Unavailable)
}

async fn install_evaluation_date(
    transaction: &tokio_postgres::Transaction<'_>,
    registry: &CompiledRegistry,
    query: Option<&crate::api::CompiledReadQuery>,
) -> Result<(), ReadServiceError> {
    let Some(evaluation_date) = evaluation_date(
        registry,
        query.and_then(|query| query.temporal_instant.as_deref()),
        time::OffsetDateTime::now_utc(),
    )?
    else {
        return Ok(());
    };
    transaction
        .execute_typed(
            "SELECT set_config('registry.evaluation_date', $1, true)",
            &[(&evaluation_date, Type::TEXT)],
        )
        .await
        .map_err(|_| ReadServiceError::Unavailable)?;
    Ok(())
}

/// The date `registry_context.evaluation_date()` answers on a read: the date a
/// date-interval read is for, the registry's local date of a timestamp-interval
/// read's instant, and otherwise the registry's local date now. A registry
/// without a time zone has no local date; check refuses any derived field
/// that reads the evaluation date there, so none is installed.
fn evaluation_date(
    registry: &CompiledRegistry,
    temporal_instant: Option<&str>,
    now: time::OffsetDateTime,
) -> Result<Option<String>, ReadServiceError> {
    let instant = match temporal_instant {
        Some(date) if date.len() == 10 => return Ok(Some(date.to_owned())),
        _ if registry.timezone().is_none() => return Ok(None),
        Some(instant) => parse_rfc3339_utc(instant)?,
        None => now,
    };
    registry
        .local_date_at(instant)
        .map(|date| Some(date.format("%Y-%m-%d").to_string()))
        .map_err(|_| ReadServiceError::Unavailable)
}

pub(crate) async fn install_statistics_evaluation_date(
    transaction: &tokio_postgres::Transaction<'_>,
    evaluation_date: &str,
) -> Result<(), ReadServiceError> {
    transaction
        .execute_typed(
            "SELECT set_config('registry.evaluation_date', $1, true)",
            &[(&evaluation_date, Type::TEXT)],
        )
        .await
        .map_err(|_| ReadServiceError::Unavailable)?;
    Ok(())
}

async fn install_spatial_query_context(
    transaction: &tokio_postgres::Transaction<'_>,
    query: Option<&crate::api::CompiledReadQuery>,
) -> Result<(), ReadServiceError> {
    let Some(spatial) = query.and_then(|query| query.spatial.as_ref()) else {
        return Ok(());
    };
    let context = SpatialBboxContext::new(
        spatial.bbox.west.clone(),
        spatial.bbox.south.clone(),
        spatial.bbox.east.clone(),
        spatial.bbox.north.clone(),
    )
    .map_err(|_| ReadServiceError::Unavailable)?;
    install_spatial_bbox_context(transaction, &context)
        .await
        .map_err(|_| ReadServiceError::Unavailable)
}

pub(crate) async fn install_read_path_context(
    transaction: &tokio_postgres::Transaction<'_>,
    path_id: &str,
    root_id: &str,
) -> Result<(), ReadServiceError> {
    if path_id.is_empty() || path_id.len() > 256 || !valid_canonical_uuid(root_id) {
        return Err(ReadServiceError::Unavailable);
    }
    transaction
        .execute(
            "SELECT set_config('registry.read_path_id', $1, true),
                    set_config('registry.read_path_root_id', $2, true)",
            &[&path_id, &root_id],
        )
        .await
        .map_err(|_| ReadServiceError::Unavailable)?;
    Ok(())
}

fn parse_rfc3339_utc(value: &str) -> Result<time::OffsetDateTime, ReadServiceError> {
    let parsed = time::OffsetDateTime::parse(value, &time::format_description::well_known::Rfc3339)
        .map_err(|_| ReadServiceError::Unavailable)?;
    if parsed.offset() != time::UtcOffset::UTC {
        return Err(ReadServiceError::Unavailable);
    }
    Ok(parsed)
}

/// Inventory only the derived views that this read statement references.
/// Lookup selectors, spatial geometry, and row boundaries are compiler-limited
/// to stored fields (or the canonical id), so their source/base/RLS dependencies
/// remain in the unconditional joins. A reached derived relation stays whole:
/// its SQL and cardinality check may depend on any of its declared outputs or
/// registry_source inputs. Derived SQL cannot reference another derived view.
fn required_derived_relations<'a>(
    entity: &'a CompiledEntity,
    query: Option<&crate::api::CompiledReadQuery>,
    selected_fields: &[String],
    extra_fields: &'a [String],
) -> BTreeSet<&'a str> {
    let mut fields: BTreeSet<&str> = selected_fields.iter().map(String::as_str).collect();
    fields.extend(extra_fields.iter().map(String::as_str));
    if let Some(query) = query {
        if let Some(filter) = &query.filter {
            collect_filter_fields(filter, &mut fields);
        }
        if let Some(order) = &query.order {
            fields.insert(order.field_id.as_str());
        }
        if query.temporal_instant.is_some() {
            if let Some(temporal) = &entity.temporal {
                fields.insert(temporal.start_field.as_str());
                fields.insert(temporal.end_field.as_str());
            }
        }
    }
    fields
        .into_iter()
        .filter_map(|field| entity.derived_fields.get(field))
        .map(|field| field.derivation_id.as_str())
        .collect()
}

fn collect_filter_fields<'a>(filter: &'a ReadFilterExpr, fields: &mut BTreeSet<&'a str>) {
    match filter {
        ReadFilterExpr::Binary { left, right, .. } => {
            collect_filter_fields(left, fields);
            collect_filter_fields(right, fields);
        }
        ReadFilterExpr::Not(filter) | ReadFilterExpr::Group(filter) => {
            collect_filter_fields(filter, fields);
        }
        ReadFilterExpr::Predicate(predicate) => {
            fields.insert(predicate.field_id.as_str());
        }
    }
}

fn join_derived_relations(
    from_sql: &mut String,
    entity: &CompiledEntity,
    id_expression: &str,
    query: Option<&crate::api::CompiledReadQuery>,
    selected_fields: &[String],
    extra_fields: &[String],
) -> Result<BTreeMap<String, String>, ReadServiceError> {
    let mut derived_aliases = BTreeMap::new();
    let required_relations =
        required_derived_relations(entity, query, selected_fields, extra_fields);
    for (index, relation) in entity
        .derived_relations
        .values()
        .filter(|relation| required_relations.contains(relation.id.as_str()))
        .enumerate()
    {
        let alias = format!("derived_{index}");
        let view_name =
            crate::generated_ddl::derived_view_name(&entity.source_relation.sql_name, &relation.id);
        if !valid_physical_identifier(&view_name) {
            return Err(ReadServiceError::Unavailable);
        }
        from_sql.push_str(&format!(
            " LEFT JOIN registry_derived.{} AS {alias}
                ON {alias}.{} = {id_expression}",
            quote_identifier(&view_name),
            quote_identifier(&entity.canonical_id.sql_name),
        ));
        derived_aliases.insert(relation.id.clone(), alias);
    }
    Ok(derived_aliases)
}

pub(crate) struct ReadRelations {
    pub(crate) base_alias: &'static str,
    pub(crate) source_alias: &'static str,
    pub(crate) source_view_has_revision: bool,
    pub(crate) has_base_table: bool,
    pub(crate) cte_sql: Option<String>,
    pub(crate) id_expression: String,
    pub(crate) from_sql: String,
    pub(crate) base_predicates: Vec<String>,
    derived_aliases: BTreeMap<String, String>,
}

fn is_encrypted_field(entity: &CompiledEntity, field_id: &str) -> bool {
    entity
        .stored_fields
        .iter()
        .find(|field| field.logical.id == field_id)
        .is_some_and(|field| field.logical.encryption.is_some())
}

fn filter_uses_encrypted_field(entity: &CompiledEntity, filter: &ReadFilterExpr) -> bool {
    match filter {
        ReadFilterExpr::Binary { left, right, .. } => {
            filter_uses_encrypted_field(entity, left) || filter_uses_encrypted_field(entity, right)
        }
        ReadFilterExpr::Not(expr) | ReadFilterExpr::Group(expr) => {
            filter_uses_encrypted_field(entity, expr)
        }
        ReadFilterExpr::Predicate(predicate) => is_encrypted_field(entity, &predicate.field_id),
    }
}

fn needs_base_table(
    entity: &CompiledEntity,
    source_view_has_revision: bool,
    query: Option<&crate::api::CompiledReadQuery>,
    selected_fields: &[String],
    lookup_fields: &[&str],
) -> bool {
    if !source_view_has_revision {
        return true;
    }
    if selected_fields
        .iter()
        .any(|field| is_encrypted_field(entity, field))
    {
        return true;
    }
    if lookup_fields
        .iter()
        .any(|field| is_encrypted_field(entity, field))
    {
        return true;
    }
    if let Some(query) = query {
        if query
            .order
            .as_ref()
            .is_some_and(|order| is_encrypted_field(entity, &order.field_id))
        {
            return true;
        }
        if query
            .filter
            .as_ref()
            .is_some_and(|filter| filter_uses_encrypted_field(entity, filter))
        {
            return true;
        }
    }
    false
}

impl ReadRelations {
    pub(crate) fn with_cte(&self, sql: String) -> String {
        match &self.cte_sql {
            Some(cte) => format!("{cte}\n{sql}"),
            None => sql,
        }
    }

    pub(crate) fn collection(
        entity: &CompiledEntity,
        query: Option<&crate::api::CompiledReadQuery>,
        selected_fields: &[String],
        source_view_has_revision: bool,
        lookup_fields: &[&str],
    ) -> Result<Self, ReadServiceError> {
        Self::collection_with_extra_fields(
            entity,
            query,
            selected_fields,
            &[],
            source_view_has_revision,
            lookup_fields,
        )
    }

    fn collection_with_extra_fields(
        entity: &CompiledEntity,
        query: Option<&crate::api::CompiledReadQuery>,
        selected_fields: &[String],
        extra_fields: &[String],
        source_view_has_revision: bool,
        lookup_fields: &[&str],
    ) -> Result<Self, ReadServiceError> {
        let spatial_query = query.is_some_and(|query| query.spatial.is_some());
        let base_alias = "base_record";
        let source_alias = "source_record";
        if !valid_physical_identifier(&entity.physical_table)
            || !valid_physical_identifier(&entity.source_relation.sql_name)
        {
            return Err(ReadServiceError::Unavailable);
        }
        let has_base_table = needs_base_table(
            entity,
            source_view_has_revision,
            query,
            selected_fields,
            lookup_fields,
        );
        let id_expression = format!(
            "{source_alias}.{}",
            quote_identifier(&entity.canonical_id.sql_name)
        );
        let mut from_sql = format!(
            "registry_source.{} AS {source_alias}",
            quote_identifier(&entity.source_relation.sql_name),
        );
        if has_base_table {
            from_sql.push_str(&format!(
                "\n             JOIN registry_data.{} AS {base_alias}\n               ON {base_alias}.record_id = {source_alias}.id",
                quote_identifier(&entity.physical_table),
            ));
        }
        if spatial_query {
            let candidate_view = crate::physical_names::spatial_candidate_view_name(&entity.id);
            if !valid_physical_identifier(&candidate_view) {
                return Err(ReadServiceError::Unavailable);
            }
            from_sql.push_str(&format!(
                " JOIN registry_context.{} AS candidate_record
                    ON candidate_record.id = {id_expression}",
                quote_identifier(&candidate_view),
            ));
        }
        let derived_aliases = join_derived_relations(
            &mut from_sql,
            entity,
            &id_expression,
            query,
            selected_fields,
            extra_fields,
        )?;
        Ok(Self {
            base_alias,
            source_alias,
            source_view_has_revision,
            has_base_table,
            cte_sql: None,
            id_expression,
            from_sql,
            base_predicates: Vec::new(),
            derived_aliases,
        })
    }

    pub(crate) fn statistics(
        entity: &CompiledEntity,
        required_fields: &[String],
    ) -> Result<Self, ReadServiceError> {
        Self::collection(entity, None, required_fields, false, &[])
    }

    #[allow(clippy::too_many_arguments)]
    fn relationship(
        source: &CompiledEntity,
        through: &CompiledEntity,
        target: &CompiledEntity,
        path: &CompiledReadPath,
        root_id: &str,
        query: Option<&crate::api::CompiledReadQuery>,
        selected_fields: &[String],
        source_view_has_revision: bool,
        lookup_fields: &[&str],
    ) -> Result<Self, ReadServiceError> {
        if !valid_canonical_uuid(root_id) {
            return Err(ReadServiceError::Unavailable);
        }
        for entity in [source, through, target] {
            if !valid_physical_identifier(&entity.physical_table)
                || !valid_physical_identifier(&entity.source_relation.sql_name)
            {
                return Err(ReadServiceError::Unavailable);
            }
        }
        let has_base_table = needs_base_table(
            target,
            source_view_has_revision,
            query,
            selected_fields,
            lookup_fields,
        );
        let base_alias = "base_record";
        let source_alias = "target_source_record";
        let path_source_alias = "path_source_record";
        let path_through_alias = "path_through_record";
        let source_id_column = quote_identifier(&source.canonical_id.sql_name);
        let source_id = format!("{path_source_alias}.{source_id_column}");
        let target_id = format!(
            "{source_alias}.{}",
            quote_identifier(&target.canonical_id.sql_name)
        );
        let through_source_ref =
            source_view_field_expression(through, path_through_alias, &path.source_ref)?;
        let through_target_ref =
            source_view_field_expression(through, path_through_alias, &path.target_ref)?;
        let cte_sql = format!(
            "WITH authorized_path_root AS MATERIALIZED (\n    SELECT {source_id_column}\n      FROM registry_source.{}\n     WHERE {source_id_column} = NULLIF(current_setting('registry.read_path_root_id', true), '')::uuid\n)",
            quote_identifier(&source.source_relation.sql_name),
        );
        let mut from_sql = format!(
            "authorized_path_root AS {path_source_alias}
             JOIN registry_source.{} AS {path_through_alias}
               ON {through_source_ref} = {source_id}
             JOIN registry_source.{} AS {source_alias}
               ON {target_id} = {through_target_ref}",
            quote_identifier(&through.source_relation.sql_name),
            quote_identifier(&target.source_relation.sql_name),
        );
        if has_base_table {
            from_sql.push_str(&format!(
                "\n             JOIN registry_data.{} AS {base_alias}\n               ON {base_alias}.record_id = {target_id}",
                quote_identifier(&target.physical_table),
            ));
        }
        let derived_aliases = join_derived_relations(
            &mut from_sql,
            target,
            &target_id,
            query,
            selected_fields,
            &[],
        )?;
        Ok(Self {
            base_alias,
            source_alias,
            source_view_has_revision,
            has_base_table,
            cte_sql: Some(cte_sql),
            id_expression: target_id,
            from_sql,
            base_predicates: vec![format!(
                "NULLIF(current_setting('registry.read_path_id', true), '') = {}",
                sql_quote_literal(&path.id)
            )],
            derived_aliases,
        })
    }

    pub(crate) fn field_expression(
        &self,
        entity: &CompiledEntity,
        field_id: &str,
    ) -> Result<FieldExpression, ReadServiceError> {
        if field_id == "id" {
            return Ok(FieldExpression {
                sql: self.id_expression.clone(),
                field_type: entity.canonical_id.field_type.clone(),
                encrypted: false,
                never_null: false,
            });
        }
        if let Some(field) = entity
            .stored_fields
            .iter()
            .find(|field| field.logical.id == field_id)
        {
            if let Some(_encryption) = &field.logical.encryption {
                // The registry_source view excludes encrypted columns, so the
                // envelope resolves through the base-table alias instead.
                if !valid_physical_identifier(&field.physical_name) {
                    return Err(ReadServiceError::Unavailable);
                }
                return Ok(FieldExpression {
                    sql: format!(
                        "{}.{}",
                        self.base_alias,
                        quote_identifier(&field.physical_name)
                    ),
                    field_type: field.logical.field_type.clone(),
                    encrypted: true,
                    never_null: false,
                });
            }
            if !valid_physical_identifier(&field.logical.sql_name) {
                return Err(ReadServiceError::Unavailable);
            }
            return Ok(FieldExpression {
                sql: format!(
                    "{}.{}",
                    self.source_alias,
                    quote_identifier(&field.logical.sql_name)
                ),
                field_type: field.logical.field_type.clone(),
                encrypted: false,
                never_null: field.required,
            });
        }
        if let Some(field) = entity.derived_fields.get(field_id) {
            let alias = self
                .derived_aliases
                .get(&field.derivation_id)
                .ok_or(ReadServiceError::Unavailable)?;
            return Ok(FieldExpression {
                sql: format!("{alias}.{}", quote_identifier(&field.logical.sql_name)),
                field_type: field.logical.field_type.clone(),
                encrypted: false,
                never_null: false,
            });
        }
        Err(ReadServiceError::Unavailable)
    }
}

fn source_view_field_expression(
    entity: &CompiledEntity,
    alias: &str,
    field_id: &str,
) -> Result<String, ReadServiceError> {
    let field = entity
        .stored_fields
        .iter()
        .find(|field| field.logical.id == field_id)
        .ok_or(ReadServiceError::Unavailable)?;
    if !valid_physical_identifier(&field.logical.sql_name) {
        return Err(ReadServiceError::Unavailable);
    }
    Ok(format!(
        "{alias}.{}",
        quote_identifier(&field.logical.sql_name)
    ))
}

pub(crate) struct FieldExpression {
    pub(crate) sql: String,
    pub(crate) field_type: FieldTypeSource,
    /// The expression resolves the raw envelope column of an encrypted field.
    pub(crate) encrypted: bool,
    /// The expression never yields NULL for a row a read can return: it is a
    /// required stored field read through the entity source view. The view
    /// returns active rows only, and the column of a required field is
    /// `NOT NULL`, or for a change-request entity checked non-null on every
    /// row that is not tombstoned. A successor that adds a required field
    /// sets that requiredness before its activation completes, and no record
    /// transaction starts while an apply is in progress, so a served database
    /// holds no NULL there either. Request state and derived fields arrive
    /// through outer joins and stay nullable.
    pub(crate) never_null: bool,
}

fn compiled_field_type<'a>(
    entity: &'a CompiledEntity,
    field_id: &str,
) -> Option<&'a FieldTypeSource> {
    if field_id == "id" {
        return Some(&entity.canonical_id.field_type);
    }
    entity
        .stored_fields
        .iter()
        .find(|field| field.logical.id == field_id)
        .map(|field| &field.logical.field_type)
        .or_else(|| {
            entity
                .derived_fields
                .get(field_id)
                .map(|field| &field.logical.field_type)
        })
}

fn query_field_type(
    entity: &CompiledEntity,
    operation: &CompiledQueryOperation,
    field_id: &str,
) -> Option<FieldTypeSource> {
    if operation
        .projection_fields
        .iter()
        .any(|field| field == field_id)
        || operation
            .filter_fields
            .iter()
            .any(|field| field.field == field_id)
        || operation
            .sort_fields
            .iter()
            .any(|field| field.field == field_id)
    {
        compiled_field_type(entity, field_id).cloned()
    } else {
        None
    }
}

pub(crate) fn compiled_api_name<'a>(entity: &'a CompiledEntity, field_id: &str) -> Option<&'a str> {
    entity
        .stored_fields
        .iter()
        .find(|field| field.logical.id == field_id)
        .map(|field| field.logical.api_name.as_str())
        .or_else(|| {
            entity
                .derived_fields
                .get(field_id)
                .filter(|field| field.logical.id == field_id)
                .map(|field| field.logical.api_name.as_str())
        })
}

fn validate_projection(
    entity: &CompiledEntity,
    operation: &CompiledQueryOperation,
    projection: &[ReadProjectionField],
) -> Result<(), ()> {
    if projection.is_empty() || projection.len() > operation.projection_fields.len() {
        return Err(());
    }
    let mut seen = BTreeSet::new();
    for field in projection {
        if !seen.insert(field.field_id.as_str())
            || !operation.projection_fields.contains(&field.field_id)
            || compiled_field_type(entity, &field.field_id) != Some(&field.field_type)
        {
            return Err(());
        }
    }
    Ok(())
}

#[derive(Default)]
struct FilterStats {
    predicates: usize,
    in_values: usize,
}

fn validate_filter_expr(
    entity: &CompiledEntity,
    operation: &CompiledQueryOperation,
    filter: &ReadFilterExpr,
    stats: &mut FilterStats,
) -> Result<(), ()> {
    match filter {
        ReadFilterExpr::Binary { left, right, .. } => {
            validate_filter_expr(entity, operation, left, stats)?;
            validate_filter_expr(entity, operation, right, stats)
        }
        ReadFilterExpr::Not(expr) | ReadFilterExpr::Group(expr) => {
            validate_filter_expr(entity, operation, expr, stats)
        }
        ReadFilterExpr::Predicate(predicate) => {
            validate_filter_predicate(entity, operation, predicate, stats)
        }
    }
}

fn validate_filter_predicate(
    entity: &CompiledEntity,
    operation: &CompiledQueryOperation,
    predicate: &ReadFilterPredicate,
    stats: &mut FilterStats,
) -> Result<(), ()> {
    stats.predicates = stats.predicates.checked_add(1).ok_or(())?;
    let Some(field_type) = query_field_type(entity, operation, &predicate.field_id) else {
        return Err(());
    };
    let Some(compiled_filter) = operation
        .filter_fields
        .iter()
        .find(|candidate| candidate.field == predicate.field_id)
    else {
        return Err(());
    };
    if !compiled_filter
        .operators
        .contains(&predicate.operator.compiled_capability())
        || field_type != predicate.field_type
    {
        return Err(());
    }
    match predicate.operator {
        ReadFilterOperator::Eq
        | ReadFilterOperator::Ne
        | ReadFilterOperator::Lt
        | ReadFilterOperator::Le
        | ReadFilterOperator::Gt
        | ReadFilterOperator::Ge
        | ReadFilterOperator::Within => {
            if predicate.values.len() != 1
                || validate_field_value(&predicate.values[0], &field_type).is_err()
            {
                return Err(());
            }
        }
        ReadFilterOperator::StartsWith | ReadFilterOperator::Contains => {
            if predicate.values.len() != 1
                || !valid_text_search_term(&predicate.values[0], &field_type)
            {
                return Err(());
            }
        }
        ReadFilterOperator::In => {
            if predicate.values.is_empty() {
                return Err(());
            }
            stats.in_values = stats
                .in_values
                .checked_add(predicate.values.len())
                .ok_or(())?;
            if predicate
                .values
                .windows(2)
                .any(|window| window[0] >= window[1])
                || predicate
                    .values
                    .iter()
                    .any(|value| validate_field_value(value, &field_type).is_err())
            {
                return Err(());
            }
        }
        ReadFilterOperator::IsNull | ReadFilterOperator::IsNotNull => {
            if predicate.values.as_slice() != ["true"] {
                return Err(());
            }
        }
    }
    Ok(())
}

fn projection(
    entity: &CompiledEntity,
    relations: &ReadRelations,
    selected_fields: &[String],
    query: Option<&crate::api::CompiledReadQuery>,
) -> Result<String, ReadServiceError> {
    let revision_expression = if relations.source_view_has_revision {
        format!(
            "{}.\"{}\"",
            relations.source_alias,
            crate::generated_ddl::SOURCE_VIEW_REVISION_COLUMN
        )
    } else {
        format!("{}.record_revision", relations.base_alias)
    };
    let mut expressions = vec![
        format!("{}::text", relations.id_expression),
        revision_expression,
    ];
    for field in selected_fields {
        let expression = relations.field_expression(entity, field)?;
        expressions.push(json_expression(&expression));
    }
    if let Some(order) = query.and_then(|query| query.order.as_ref()) {
        let expression = relations.field_expression(entity, &order.field_id)?;
        expressions.push(json_expression(&expression));
    }
    Ok(expressions.join(", "))
}

/// The page statement and the `$count` statement of one list query.
///
/// The count answers the whole authorized result at this query's predicates, so
/// it stays the same on every page. Only the page statement carries the
/// continuation boundary, and `count_parameters` names the leading values the
/// count statement binds.
#[allow(dead_code)]
struct ListStatements {
    page_sql: String,
    count_sql: String,
    count_parameters: usize,
    values: Vec<BoundValue>,
}

pub(crate) struct ReadPredicatePlan {
    pub(crate) where_sql: String,
    pub(crate) values: Vec<BoundValue>,
}

pub(crate) fn read_predicates(
    entity: &CompiledEntity,
    relations: &ReadRelations,
    filter: Option<&ReadFilterExpr>,
    temporal_instant: Option<&str>,
) -> Result<ReadPredicatePlan, ReadServiceError> {
    let mut values = Vec::new();
    let mut predicates = relations.base_predicates.clone();
    if let Some(filter) = filter {
        predicates.push(filter_sql(entity, relations, filter, &mut values)?);
    }
    if let Some(instant) = temporal_instant {
        let temporal = entity
            .temporal
            .as_ref()
            .ok_or(ReadServiceError::Unavailable)?;
        let start_field = entity
            .fields
            .get(&temporal.start_field)
            .ok_or(ReadServiceError::Unavailable)?;
        let end_field = entity
            .fields
            .get(&temporal.end_field)
            .ok_or(ReadServiceError::Unavailable)?;
        let start = relations
            .field_expression(entity, &temporal.start_field)?
            .sql;
        let end = relations.field_expression(entity, &temporal.end_field)?.sql;
        let parameter = push_value(&mut values, instant);
        let instant_expression =
            temporal_instant_expression(&start_field.field_type, &end_field.field_type, parameter)?;
        let closing = temporal.closing_operator();
        predicates.push(format!(
            "{start} <= {instant_expression} AND ({end} IS NULL OR {instant_expression} {closing} {end})"
        ));
    }
    Ok(ReadPredicatePlan {
        where_sql: where_clause(&predicates),
        values,
    })
}

const MAX_REPEATED_WITHIN_NODES: usize = 10_000;

async fn load_within_reach_filters(
    transaction: &tokio_postgres::Transaction<'_>,
    entity: &CompiledEntity,
    profile: &str,
) -> Result<Vec<(Vec<String>, Vec<Uuid>)>, ReadServiceError> {
    let mut filters = Vec::new();
    for probe in crate::membership::row_probes(entity, profile) {
        if probe.kind != crate::membership::RowProbeKind::Within {
            continue;
        }
        let fn_name = crate::generated_ddl::quote_identifier(&probe.function);
        let sql = format!(
            "SELECT r.node FROM registry_context.{fn_name}() AS r(node) LIMIT {}",
            MAX_REPEATED_WITHIN_NODES + 1
        );
        let rows = transaction
            .query(&sql, &[])
            .await
            .map_err(|_| ReadServiceError::Unavailable)?;
        if rows.len() > MAX_REPEATED_WITHIN_NODES {
            continue;
        }
        let nodes = rows.into_iter().map(|row| row.get::<_, Uuid>(0)).collect();
        filters.push((probe.fields, nodes));
    }
    Ok(filters)
}

struct ListQueryParts {
    where_sql: String,
    order_sql: String,
    null_tail: Option<NullTail>,
    count_sql: String,
    count_parameters: usize,
    values: Vec<BoundValue>,
}

struct NullTail {
    columns: String,
    where_sql: String,
}

impl ListQueryParts {
    fn page_sql(
        &self,
        relations: &ReadRelations,
        projection: &str,
        limit_parameter: usize,
    ) -> String {
        let from = &relations.from_sql;
        let predicates = &self.where_sql;
        let order = &self.order_sql;
        if let Some(tail) = &self.null_tail {
            // The tuple comparison excludes NULL. Both disjoint ranges see the same
            // authorized source, predicates and snapshot. Each can contribute at
            // most one page including lookahead. Merge on the native types before
            // applying the original projection (including the hidden cursor key).
            let columns = &tail.columns;
            let nulls = &tail.where_sql;
            let alias = relations.source_alias;
            return format!(
                "SELECT {projection}
                 FROM (
                     (SELECT {columns} FROM {from} WHERE {predicates}
                      ORDER BY {order} LIMIT ${limit_parameter}::bigint)
                     UNION ALL
                     (SELECT {columns} FROM {from} WHERE {nulls}
                      ORDER BY {order} LIMIT ${limit_parameter}::bigint)
                 ) AS {alias}
                 ORDER BY {order}
                 LIMIT ${limit_parameter}::bigint"
            );
        }
        relations.with_cte(format!(
            "SELECT {projection}
                     FROM {from}
                     WHERE {predicates}
                     ORDER BY {order}
                     LIMIT ${limit_parameter}::bigint"
        ))
    }
}

/// Only split a plain source-view list whose equality and sort fields lead
/// the same index. Other shapes could turn one scan into two unbounded scans.
fn supports_null_tail(
    entity: &CompiledEntity,
    relations: &ReadRelations,
    query: &crate::api::CompiledReadQuery,
    order: &ReadOrderClause,
) -> bool {
    let Some(ReadFilterExpr::Predicate(filter)) = &query.filter else {
        return false;
    };
    query.kind == CompiledQueryKind::List
        && query.adapter == CursorAdapter::Native
        && query.temporal_instant.is_none()
        && query.spatial.is_none()
        && query.cursor_query.included_actions.is_empty()
        && !relations.has_base_table
        && relations.cte_sql.is_none()
        && relations.derived_aliases.is_empty()
        && filter.operator == ReadFilterOperator::Eq
        && entity.stored_fields.iter().any(|field| field.logical.id == order.field_id)
        && entity.indexes.values().any(|fields| {
            matches!(fields.as_slice(), [prefix, sort] if prefix == &filter.field_id && sort == &order.field_id)
        })
}

fn list_query_parts(
    entity: &CompiledEntity,
    relations: &ReadRelations,
    query: &crate::api::CompiledReadQuery,
    within_filters: &[(Vec<String>, Vec<Uuid>)],
    plain_projection: bool,
) -> Result<ListQueryParts, ReadServiceError> {
    if query.temporal_instant.is_none()
        && matches!(
            query.kind,
            CompiledQueryKind::Current | CompiledQueryKind::AsOf
        )
    {
        return Err(ReadServiceError::Unavailable);
    }
    let plan = read_predicates(
        entity,
        relations,
        query.filter.as_ref(),
        query.temporal_instant.as_deref(),
    )?;
    let mut values = plan.values;
    let mut base_predicates = vec![plan.where_sql];
    for (fields, nodes) in within_filters {
        values.push(BoundValue::UuidArray(nodes.clone()));
        let param = values.len();
        let mut arms = Vec::with_capacity(fields.len());
        for field_id in fields {
            let expr = if *field_id == entity.canonical_id.id {
                relations.id_expression.clone()
            } else {
                relations.field_expression(entity, field_id)?.sql
            };
            arms.push(format!("{expr} = ANY(${param}::uuid[])"));
        }
        if arms.len() == 1 {
            base_predicates.push(arms.pop().expect("one arm"));
        } else {
            base_predicates.push(format!("({})", arms.join(" OR ")));
        }
    }
    let count_where_sql = where_clause(&base_predicates);
    let count_parameters = values.len();
    let mut predicates = vec![count_where_sql.clone()];
    let mut null_tail = None;
    if let Some(continuation) = &query.continuation {
        if !valid_canonical_uuid(&continuation.last_record_id) {
            return Err(ReadServiceError::CursorInvalid);
        }
        let record_parameter = push_value(&mut values, &continuation.last_record_id);
        if let Some(order) = &query.order {
            let field = relations.field_expression(entity, &order.field_id)?;
            let cast = postgres_cast(&field.field_type);
            match &continuation.sort_value {
                Some(value) => {
                    validate_field_value(value, &field.field_type)
                        .map_err(|_| ReadServiceError::CursorInvalid)?;
                    let sort_parameter = push_value(&mut values, value);
                    if !field.never_null
                        && plain_projection
                        && within_filters.is_empty()
                        && supports_null_tail(entity, relations, query, order)
                    {
                        let mut columns = BTreeSet::from([
                            relations.id_expression.clone(),
                            format!(
                                "{}.\"{}\"",
                                relations.source_alias,
                                crate::generated_ddl::SOURCE_VIEW_REVISION_COLUMN
                            ),
                            field.sql.clone(),
                        ]);
                        for selected in &query.projection {
                            columns.insert(
                                relations.field_expression(entity, &selected.field_id)?.sql,
                            );
                        }
                        null_tail = Some(NullTail {
                            columns: columns.into_iter().collect::<Vec<_>>().join(", "),
                            where_sql: format!("{count_where_sql} AND {} IS NULL", field.sql),
                        });
                    }
                    if field.never_null || null_tail.is_some() {
                        // Non-null rows follow the tuple order, so PostgreSQL
                        // can seek to the cursor on (sort, id).
                        predicates.push(format!(
                            "({column}, {id}) > (${sort_parameter}::text::{cast}, ${record_parameter}::text::uuid)",
                            column = field.sql,
                            id = relations.id_expression
                        ));
                    } else {
                        predicates.push(format!(
                            "({column} > ${sort_parameter}::text::{cast} OR {column} IS NULL OR ({column} = ${sort_parameter}::text::{cast} AND {id} > ${record_parameter}::text::uuid))",
                            column = field.sql,
                            id = relations.id_expression
                        ));
                    }
                }
                None => predicates.push(format!(
                    "({column} IS NULL AND {id} > ${record_parameter}::text::uuid)",
                    column = field.sql,
                    id = relations.id_expression
                )),
            }
        } else {
            predicates.push(format!(
                "{} > ${record_parameter}::text::uuid",
                relations.id_expression
            ));
            if relations.has_base_table {
                // The base table joins the source view on the record id, and
                // PostgreSQL does not carry an inequality across that equality.
                // Repeating the bound on the base table lets a merge join start
                // its primary key scan at the continuation instead of at the
                // first record.
                predicates.push(format!(
                    "{}.record_id > ${record_parameter}::text::uuid",
                    relations.base_alias
                ));
            }
        }
    }
    let where_sql = where_clause(&predicates);
    let order_sql = if let Some(order) = &query.order {
        let field = relations.field_expression(entity, &order.field_id)?;
        format!(
            "{} ASC NULLS LAST, {} ASC",
            field.sql, relations.id_expression
        )
    } else {
        format!("{} ASC", relations.id_expression)
    };
    Ok(ListQueryParts {
        where_sql,
        order_sql,
        null_tail,
        count_sql: relations.with_cte(format!(
            "SELECT count(*)::bigint
             FROM {}
             WHERE {count_where_sql}",
            relations.from_sql
        )),
        count_parameters,
        values,
    })
}

#[cfg_attr(not(test), allow(dead_code))]
fn list_sql(
    entity: &CompiledEntity,
    relations: &ReadRelations,
    query: &crate::api::CompiledReadQuery,
    projection: &str,
    within_filters: &[(Vec<String>, Vec<Uuid>)],
) -> Result<ListStatements, ReadServiceError> {
    let parts = list_query_parts(entity, relations, query, within_filters, true)?;
    let limit_parameter = parts.values.len() + 1;
    Ok(ListStatements {
        page_sql: parts.page_sql(relations, projection, limit_parameter),
        count_sql: parts.count_sql,
        count_parameters: parts.count_parameters,
        values: parts.values,
    })
}

fn where_clause(predicates: &[String]) -> String {
    if predicates.is_empty() {
        "TRUE".to_owned()
    } else {
        predicates.join(" AND ")
    }
}

fn lookup_sql(
    entity: &CompiledEntity,
    relations: &ReadRelations,
    selector_values: &[LookupSelectorValue],
    projection: &str,
    field_encryption: Option<&FieldEncryptionService>,
) -> Result<(String, Vec<BoundValue>), ReadServiceError> {
    if selector_values.is_empty() {
        return Err(ReadServiceError::Unavailable);
    }
    let mut values = Vec::new();
    let mut predicates = relations.base_predicates.clone();
    for selector in selector_values {
        let field = relations.field_expression(entity, &selector.field_id)?;
        if field.field_type != selector.field_type {
            return Err(ReadServiceError::Unavailable);
        }
        validate_field_value(&selector.value, &field.field_type)
            .map_err(|_| ReadServiceError::Unavailable)?;
        if field.encrypted {
            // Equality on an encrypted field resolves through its declared
            // blind index: the normalized selector value is HMAC-bound in
            // Rust and compared against the sibling column, never against
            // the envelope. A field without a declared index cannot be
            // looked up; the compiler refuses the selector, so this refusal
            // only holds the boundary.
            let blind = entity
                .fields
                .get(selector.field_id.as_str())
                .and_then(|field| field.encryption.as_ref())
                .and_then(|encryption| encryption.blind_index.as_ref())
                .ok_or(ReadServiceError::Unavailable)?;
            if !valid_physical_identifier(&blind.physical_name) {
                return Err(ReadServiceError::Unavailable);
            }
            let service = field_encryption.ok_or(ReadServiceError::FieldEncryptionUnavailable)?;
            let normalized =
                FieldEncryptionService::normalize(&blind.normalization, &selector.value);
            let index = service.blind_index(&entity.id, &selector.field_id, &normalized);
            values.push(BoundValue::Bytea(Some(index.to_vec())));
            predicates.push(format!(
                "{}.{} = ${}::bytea",
                relations.base_alias,
                quote_identifier(&blind.physical_name),
                values.len()
            ));
            continue;
        }
        let parameter = push_value(&mut values, &selector.value);
        predicates.push(format!(
            "{} = ${parameter}::text::{}",
            field.sql,
            postgres_cast(&field.field_type)
        ));
    }
    let where_sql = predicates.join(" AND ");
    let limit_parameter = values.len() + 1;
    Ok((
        relations.with_cte(format!(
            "SELECT {projection}
             FROM {}
             WHERE {where_sql}
             ORDER BY {}
             LIMIT ${limit_parameter}::bigint",
            relations.from_sql, relations.id_expression,
        )),
        values,
    ))
}

fn json_expression(expression: &FieldExpression) -> String {
    if expression.encrypted {
        // The envelope projects as base64 text; row decode turns it into the
        // tagged member. No plaintext cast exists for the encrypted column.
        return format!("to_jsonb(encode({}, 'base64'))", expression.sql);
    }
    if matches!(expression.field_type, FieldTypeSource::Decimal { .. }) {
        format!("to_jsonb({}::text)", expression.sql)
    } else {
        format!("to_jsonb({})", expression.sql)
    }
}

fn filter_sql(
    entity: &CompiledEntity,
    relations: &ReadRelations,
    filter: &ReadFilterExpr,
    values: &mut Vec<BoundValue>,
) -> Result<String, ReadServiceError> {
    filter_sql_nnf(entity, relations, filter, false, values)
}

fn filter_sql_nnf(
    entity: &CompiledEntity,
    relations: &ReadRelations,
    filter: &ReadFilterExpr,
    negated: bool,
    values: &mut Vec<BoundValue>,
) -> Result<String, ReadServiceError> {
    match filter {
        ReadFilterExpr::Binary { op, left, right } => {
            let operator = match (op, negated) {
                (ReadLogicalOp::And, false) | (ReadLogicalOp::Or, true) => "AND",
                (ReadLogicalOp::Or, false) | (ReadLogicalOp::And, true) => "OR",
            };
            Ok(format!(
                "({} {operator} {})",
                filter_sql_nnf(entity, relations, left, negated, values)?,
                filter_sql_nnf(entity, relations, right, negated, values)?
            ))
        }
        ReadFilterExpr::Not(expr) => filter_sql_nnf(entity, relations, expr, !negated, values),
        ReadFilterExpr::Group(expr) => Ok(format!(
            "({})",
            filter_sql_nnf(entity, relations, expr, negated, values)?
        )),
        ReadFilterExpr::Predicate(predicate) => {
            predicate_sql_nnf(entity, relations, predicate, negated, values)
        }
    }
}

fn predicate_sql_nnf(
    entity: &CompiledEntity,
    relations: &ReadRelations,
    predicate: &ReadFilterPredicate,
    negated: bool,
    values: &mut Vec<BoundValue>,
) -> Result<String, ReadServiceError> {
    if !negated {
        return predicate_sql(entity, relations, predicate, values);
    }
    let field = relations.field_expression(entity, &predicate.field_id)?;
    if field.field_type != predicate.field_type || field.encrypted {
        return Err(ReadServiceError::Unavailable);
    }
    let cast = postgres_cast(&field.field_type);
    match predicate.operator {
        ReadFilterOperator::IsNull => Ok(format!("{} IS NOT NULL", field.sql)),
        ReadFilterOperator::IsNotNull => Ok(format!("{} IS NULL", field.sql)),
        ReadFilterOperator::Eq => {
            let parameter = push_value(values, &predicate.values[0]);
            Ok(format!(
                "{} IS DISTINCT FROM ${parameter}::text::{cast}",
                field.sql
            ))
        }
        ReadFilterOperator::Ne => {
            let parameter = push_value(values, &predicate.values[0]);
            Ok(format!("{} = ${parameter}::text::{cast}", field.sql))
        }
        _ => {
            let positive = predicate_sql(entity, relations, predicate, values)?;
            Ok(format!("NOT coalesce({positive}, false)"))
        }
    }
}

fn predicate_sql(
    entity: &CompiledEntity,
    relations: &ReadRelations,
    predicate: &ReadFilterPredicate,
    values: &mut Vec<BoundValue>,
) -> Result<String, ReadServiceError> {
    let field = relations.field_expression(entity, &predicate.field_id)?;
    if field.field_type != predicate.field_type {
        return Err(ReadServiceError::Unavailable);
    }
    // The compiler refuses filterable encrypted fields; comparison against
    // envelope bytes would leak nothing true, so hold the boundary here too.
    if field.encrypted {
        return Err(ReadServiceError::Unavailable);
    }
    let cast = postgres_cast(&field.field_type);
    match predicate.operator {
        ReadFilterOperator::Eq => {
            let parameter = push_value(values, &predicate.values[0]);
            Ok(format!("{} = ${parameter}::text::{cast}", field.sql))
        }
        ReadFilterOperator::Ne => {
            let parameter = push_value(values, &predicate.values[0]);
            Ok(format!(
                "{} IS DISTINCT FROM ${parameter}::text::{cast}",
                field.sql
            ))
        }
        ReadFilterOperator::Lt => {
            let parameter = push_value(values, &predicate.values[0]);
            Ok(format!("{} < ${parameter}::text::{cast}", field.sql))
        }
        ReadFilterOperator::Le => {
            let parameter = push_value(values, &predicate.values[0]);
            Ok(format!("{} <= ${parameter}::text::{cast}", field.sql))
        }
        ReadFilterOperator::Gt => {
            let parameter = push_value(values, &predicate.values[0]);
            Ok(format!("{} > ${parameter}::text::{cast}", field.sql))
        }
        ReadFilterOperator::Ge => {
            let parameter = push_value(values, &predicate.values[0]);
            Ok(format!("{} >= ${parameter}::text::{cast}", field.sql))
        }
        ReadFilterOperator::In => {
            if predicate.values.is_empty() {
                return Err(ReadServiceError::Unavailable);
            }
            let placeholders = predicate
                .values
                .iter()
                .map(|value| {
                    let parameter = push_value(values, value);
                    format!("${parameter}::text::{cast}")
                })
                .collect::<Vec<_>>();
            Ok(format!("{} IN ({})", field.sql, placeholders.join(", ")))
        }
        ReadFilterOperator::IsNull => Ok(format!("{} IS NULL", field.sql)),
        ReadFilterOperator::IsNotNull => Ok(format!("{} IS NOT NULL", field.sql)),
        ReadFilterOperator::StartsWith => {
            let parameter = push_value(values, &format!("{}%", escape_like(&predicate.values[0])));
            Ok(format!(
                "{} ILIKE ${parameter}::text ESCAPE '\\'",
                field.sql
            ))
        }
        ReadFilterOperator::Contains => {
            let parameter = push_value(values, &format!("%{}%", escape_like(&predicate.values[0])));
            Ok(format!(
                "{} ILIKE ${parameter}::text ESCAPE '\\'",
                field.sql
            ))
        }
        ReadFilterOperator::Within => {
            let parameter = push_value(values, &predicate.values[0]);
            crate::hierarchy::within_filter_sql(&field.field_type, &field.sql, parameter)
                .ok_or(ReadServiceError::Unavailable)
        }
    }
}

/// The bound `asOf` of a temporal read: a calendar date on a date interval,
/// already resolved in the registry's time zone, and a UTC instant on a
/// timestamp interval.
pub(crate) fn temporal_instant_expression(
    start_type: &FieldTypeSource,
    end_type: &FieldTypeSource,
    parameter: usize,
) -> Result<String, ReadServiceError> {
    match (start_type, end_type) {
        (FieldTypeSource::Date, FieldTypeSource::Date) => Ok(format!("${parameter}::text::date")),
        (FieldTypeSource::Timestamp, FieldTypeSource::Timestamp) => {
            Ok(format!("${parameter}::text::timestamptz"))
        }
        _ => Err(ReadServiceError::Unavailable),
    }
}

fn push_value(values: &mut Vec<BoundValue>, value: &str) -> usize {
    values.push(BoundValue::Text(Some(value.to_owned())));
    values.len()
}

fn postgres_cast(field_type: &FieldTypeSource) -> &'static str {
    match field_type {
        FieldTypeSource::Boolean => "boolean",
        FieldTypeSource::String { .. }
        | FieldTypeSource::Text { .. }
        | FieldTypeSource::VocabularyCode { .. } => "text",
        FieldTypeSource::Int64 => "bigint",
        FieldTypeSource::Decimal { .. } => "numeric",
        FieldTypeSource::Date => "date",
        FieldTypeSource::Timestamp => "timestamptz",
        FieldTypeSource::Uuid | FieldTypeSource::Reference { .. } => "uuid",
        FieldTypeSource::Crs84Point { .. }
        | FieldTypeSource::Crs84Polygon { .. }
        | FieldTypeSource::Structured { .. } => "jsonb",
    }
}

fn escape_like(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for character in value.chars() {
        if matches!(character, '%' | '_' | '\\') {
            escaped.push('\\');
        }
        escaped.push(character);
    }
    escaped
}

fn cursor_sort_value(value: Value) -> Option<String> {
    match value {
        Value::Null => None,
        Value::Bool(value) => Some(value.to_string()),
        Value::Number(value) => Some(value.to_string()),
        Value::String(value) => Some(value),
        Value::Array(_) | Value::Object(_) => None,
    }
}

/// The `fields` conditions that bind the caller's profile.
fn field_withholding_conditions<'a>(
    disclosure: &'a crate::disclosure::DisclosurePlan<'a>,
) -> Vec<&'a crate::model::CompiledDisclosureCondition> {
    disclosure
        .conditions()
        .iter()
        .copied()
        .filter(|condition| {
            matches!(
                condition.withhold,
                crate::model::DisclosureWithhold::Fields(_)
            )
        })
        .collect()
}

/// `when` of one condition over the row the read selects from, two-valued.
fn disclosure_when_sql(
    entity: &CompiledEntity,
    relations: &ReadRelations,
    condition: &crate::model::CompiledDisclosureCondition,
) -> Result<String, ReadServiceError> {
    let failed = std::cell::Cell::new(false);
    let sql = crate::disclosure::when_sql(entity, &condition.when, &|field| match relations
        .field_expression(entity, field)
    {
        Ok(expression) => expression.sql,
        Err(_) => {
            failed.set(true);
            String::new()
        }
    });
    if failed.get() {
        return Err(ReadServiceError::Unavailable);
    }
    Ok(sql)
}

/// Null the members a matching `fields` condition withholds, so a withheld
/// member reads like one the record never set and the response shape does not
/// reveal the condition. A member the profile does not select stays absent.
/// Each condition flag is read by its column name.
fn withhold_disclosed_fields(
    row: &tokio_postgres::Row,
    entity: &CompiledEntity,
    conditions: &[&crate::model::CompiledDisclosureCondition],
    record: &mut RecordEnvelope,
) -> Result<(), ReadServiceError> {
    for (index, condition) in conditions.iter().enumerate() {
        let matched = row
            .try_get::<_, bool>(disclosure_flag_column(index).as_str())
            .map_err(|_| ReadServiceError::Unavailable)?;
        let crate::model::DisclosureWithhold::Fields(fields) = &condition.withhold else {
            continue;
        };
        if matched {
            for field_id in fields {
                if let Some(member) = compiled_api_name(entity, field_id)
                    .and_then(|api_name| record.data.get_mut(api_name))
                {
                    *member = Value::Null;
                }
            }
        }
    }
    Ok(())
}

/// The column alias of the `index`th field-withholding condition flag.
fn disclosure_flag_column(index: usize) -> String {
    format!("__breg_disclosure_{index}")
}

struct ActionAvailabilityColumn {
    action_id: String,
    kind: &'static str,
    source: ActionAvailabilitySource,
}

enum ActionAvailabilitySource {
    StaticNotDisclosed,
    StaticInputRequired,
    StaticPassed {
        guards_elsewhere: bool,
    },
    Sql {
        column: String,
        guards: Vec<ActionGuardOutcome>,
        guards_elsewhere: bool,
    },
}

struct ActionGuardOutcome {
    reason: Option<String>,
    label: Option<String>,
}

fn guard_fields_disclosed(
    entity: &CompiledEntity,
    selected_profile: &str,
    guards: &[&crate::model::CompiledCommitGuard],
) -> bool {
    let Some(profile) = entity.access_profiles.get(selected_profile) else {
        return false;
    };
    guards.iter().all(|guard| {
        guard.referenced_fields().iter().all(|field_id| {
            let encrypted = entity
                .fields
                .get(field_id)
                .is_some_and(|field| field.encryption.is_some());
            !encrypted
                && (field_id == &entity.canonical_id.id
                    || profile.readable_fields.contains(field_id))
        })
    })
}

fn collect_action_guard_fields(
    registry: &CompiledRegistry,
    entity: &CompiledEntity,
    selected_profile: &str,
    action_ids: &[String],
) -> Vec<String> {
    let mut fields = BTreeSet::new();
    for action_id in action_ids {
        let Some(action) = registry
            .actions()
            .actions
            .iter()
            .find(|action| action.id == *action_id)
        else {
            continue;
        };
        let Some(target_input) = record_target_input(action, &entity.id) else {
            continue;
        };
        let guards = target_value_guards(action, target_input);
        if guards.is_empty()
            || !guard_fields_disclosed(entity, selected_profile, &guards)
            || guards
                .iter()
                .any(|guard| !guard.referenced_inputs().is_empty())
        {
            continue;
        }
        for guard in guards {
            fields.extend(guard.referenced_fields());
        }
    }
    fields.into_iter().collect()
}

#[allow(clippy::too_many_arguments)]
fn append_action_availability_columns(
    registry: &CompiledRegistry,
    entity: &CompiledEntity,
    relations: &ReadRelations,
    selected_profile: &str,
    action_ids: &[String],
    field_conditions: &[&crate::model::CompiledDisclosureCondition],
    condition_when_sqls: &[String],
    projection: &mut String,
    initial_param_offset: usize,
    request_instant: time::OffsetDateTime,
) -> Result<
    (
        Vec<ActionAvailabilityColumn>,
        Vec<crate::predicate::SqlBoundValue>,
    ),
    ReadServiceError,
> {
    let mut columns = Vec::with_capacity(action_ids.len());
    let mut extra_params = Vec::new();
    let today = crate::predicate::registry_local_date(registry, request_instant);
    for (action_index, action_id) in action_ids.iter().enumerate() {
        let action = registry
            .actions()
            .actions
            .iter()
            .find(|action| action.id == *action_id)
            .ok_or(ReadServiceError::Unavailable)?;
        let kind = match action.execution {
            crate::model::CompiledActionExecution::Immediate => "immediate",
            crate::model::CompiledActionExecution::Proposal { .. } => "proposal",
        };
        let target_input =
            record_target_input(action, &entity.id).ok_or(ReadServiceError::Unavailable)?;
        let guards = target_value_guards(action, target_input);
        let guards_elsewhere = has_value_guards_elsewhere(action, target_input);
        if guards.is_empty() {
            columns.push(ActionAvailabilityColumn {
                action_id: action.id.clone(),
                kind,
                source: ActionAvailabilitySource::StaticPassed { guards_elsewhere },
            });
            continue;
        }
        if !guard_fields_disclosed(entity, selected_profile, &guards) {
            columns.push(ActionAvailabilityColumn {
                action_id: action.id.clone(),
                kind,
                source: ActionAvailabilitySource::StaticNotDisclosed,
            });
            continue;
        }
        if guards
            .iter()
            .any(|guard| !guard.referenced_inputs().is_empty())
        {
            columns.push(ActionAvailabilityColumn {
                action_id: action.id.clone(),
                kind,
                source: ActionAvailabilitySource::StaticInputRequired,
            });
            continue;
        }
        let guard_fields = guards
            .iter()
            .flat_map(|guard| guard.referenced_fields())
            .collect::<BTreeSet<_>>();
        let mut branches = Vec::new();
        let withheld_whens = field_conditions
            .iter()
            .zip(condition_when_sqls.iter())
            .filter_map(|(condition, when_sql)| match &condition.withhold {
                crate::model::DisclosureWithhold::Fields(withheld)
                    if !guard_fields.is_disjoint(withheld) =>
                {
                    Some(when_sql.as_str())
                }
                _ => None,
            })
            .collect::<Vec<_>>();
        if !withheld_whens.is_empty() {
            branches.push(format!("WHEN ({}) THEN NULL", withheld_whens.join(" OR ")));
        }
        let mut outcomes = Vec::with_capacity(guards.len());
        let resolve = |field_id: &str| {
            let expr = relations.field_expression(entity, field_id).ok()?;
            (!expr.encrypted).then_some((expr.sql, expr.field_type))
        };
        let resolver = crate::predicate::SqlColumnResolver {
            resolve: &resolve,
            inputs: None,
            today,
        };
        for (guard_index, guard) in guards.iter().enumerate() {
            let when = guard.when.as_ref().ok_or(ReadServiceError::Unavailable)?;
            let offset = initial_param_offset + extra_params.len();
            let rendered = crate::predicate::render_where_sql(when, &resolver, offset, false)
                .map_err(|_| ReadServiceError::Unavailable)?;
            extra_params.extend(rendered.params);
            branches.push(format!(
                "WHEN ({}) IS NOT TRUE THEN '{guard_index}'",
                rendered.sql
            ));
            outcomes.push(ActionGuardOutcome {
                reason: guard.reason.clone(),
                label: guard.label.clone(),
            });
        }
        let column = format!("__breg_act_{action_index}");
        projection.push_str(&format!(
            ", CASE {} ELSE '+' END AS \"{column}\"",
            branches.join(" ")
        ));
        columns.push(ActionAvailabilityColumn {
            action_id: action.id.clone(),
            kind,
            source: ActionAvailabilitySource::Sql {
                column,
                guards: outcomes,
                guards_elsewhere,
            },
        });
    }
    Ok((columns, extra_params))
}

/// The answer when every guard on the listed Record passes. A guard on another
/// Record was not read, so the commit may still refuse.
fn passed_guards_availability(guards_elsewhere: bool) -> Value {
    if guards_elsewhere {
        json!({"available": null, "reason": "dry-run"})
    } else {
        json!({"available": true})
    }
}

fn decode_action_availability(
    row: &tokio_postgres::Row,
    columns: &[ActionAvailabilityColumn],
) -> Result<Vec<Value>, ReadServiceError> {
    let mut results = Vec::with_capacity(columns.len());
    for entry in columns {
        let availability = match &entry.source {
            ActionAvailabilitySource::StaticNotDisclosed => {
                json!({"available": null, "reason": "not-disclosed"})
            }
            ActionAvailabilitySource::StaticInputRequired => {
                json!({"available": null, "reason": "input-required"})
            }
            ActionAvailabilitySource::StaticPassed { guards_elsewhere } => {
                passed_guards_availability(*guards_elsewhere)
            }
            ActionAvailabilitySource::Sql {
                column,
                guards,
                guards_elsewhere,
            } => {
                match row
                    .try_get::<_, Option<String>>(column.as_str())
                    .map_err(|_| ReadServiceError::Unavailable)?
                    .as_deref()
                {
                    None => json!({"available": null, "reason": "not-disclosed"}),
                    Some("+") => passed_guards_availability(*guards_elsewhere),
                    Some(index) => {
                        let guard_index = index
                            .parse::<usize>()
                            .map_err(|_| ReadServiceError::Unavailable)?;
                        let outcome = guards
                            .get(guard_index)
                            .ok_or(ReadServiceError::Unavailable)?;
                        let mut value = json!({
                            "available": false,
                            "reason": "guard-not-satisfied",
                        });
                        if let Some(reason) = &outcome.reason {
                            value["code"] = json!(reason);
                            if let Some(label) = &outcome.label {
                                value["label"] = json!(label);
                            }
                        }
                        value
                    }
                }
            }
        };
        results.push(json!({
            "action": entry.action_id,
            "kind": entry.kind,
            "availability": availability,
        }));
    }
    Ok(results)
}

fn row_to_record(
    row: &tokio_postgres::Row,
    entity: &CompiledEntity,
    selected_fields: &[String],
) -> Result<RecordEnvelope, ReadServiceError> {
    let id = row
        .try_get::<_, String>(0)
        .map_err(|_| ReadServiceError::Unavailable)?;
    let revision = row
        .try_get::<_, i64>(1)
        .map_err(|_| ReadServiceError::Unavailable)?;
    if !valid_canonical_uuid(&id) || revision <= 0 || row.len() < selected_fields.len() + 2 {
        return Err(ReadServiceError::Unavailable);
    }
    let revision = u64::try_from(revision).map_err(|_| ReadServiceError::Unavailable)?;
    let mut data = Map::new();
    for (index, field_id) in selected_fields.iter().enumerate() {
        let api_name = compiled_api_name(entity, field_id).ok_or(ReadServiceError::Unavailable)?;
        if compiled_field_type(entity, field_id).is_none() {
            return Err(ReadServiceError::Unavailable);
        }
        let value = row
            .try_get::<_, Option<Value>>(index + 2)
            .map_err(|_| ReadServiceError::Unavailable)?
            .unwrap_or(Value::Null);
        // Encrypted columns project their base64 envelope; the record keeps
        // the tagged member, unopened, until the response edge.
        let value = if entity
            .fields
            .get(field_id.as_str())
            .is_some_and(|field| field.encryption.is_some())
        {
            crate::mutation::envelope_member_from_projection(value)
                .map_err(|_| ReadServiceError::Unavailable)?
        } else {
            value
        };
        if data.insert(api_name.to_owned(), value).is_some() {
            return Err(ReadServiceError::Unavailable);
        }
    }
    Ok(RecordEnvelope {
        id,
        revision,
        data,
        actions: None,
    })
}

fn field_set_reference(
    profile: &AuditProfile,
    package_revision: &str,
    selected_fields: &BTreeSet<String>,
) -> Result<String, ReadServiceError> {
    let canonical = canonicalize_json(&json!({
        "selectedFields": selected_fields,
    }))
    .map_err(|_| ReadServiceError::Unavailable)?;
    let canonical = std::str::from_utf8(&canonical).map_err(|_| ReadServiceError::Unavailable)?;
    profile
        .key_hasher()
        .audit_reference_hash("breg-read-field-set-v1", package_revision, canonical)
        .map_err(|_| ReadServiceError::Unavailable)
}

fn valid_physical_identifier(value: &str) -> bool {
    let mut bytes = value.bytes();
    bytes
        .next()
        .is_some_and(|byte| byte == b'_' || byte.is_ascii_lowercase())
        && bytes.all(|byte| byte == b'_' || byte.is_ascii_lowercase() || byte.is_ascii_digit())
        && value.len() <= 63
}

fn quote_identifier(value: &str) -> String {
    debug_assert!(valid_physical_identifier(value));
    format!("\"{value}\"")
}

fn sql_quote_literal(value: &str) -> String {
    format!("'{}'", value.replace('\'', "''"))
}

fn valid_canonical_uuid(value: &str) -> bool {
    value.len() == 36
        && value.bytes().enumerate().all(|(index, byte)| match index {
            8 | 13 | 18 | 23 => byte == b'-',
            _ => byte.is_ascii_hexdigit(),
        })
        && Uuid::parse_str(value).is_ok_and(|identifier| identifier.to_string() == value)
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::time::Duration;

    use serde_json::{json, Map};

    use crate::api::{
        AuthorizedRequestContext, CompiledReadQuery, ReadBboxQuery, ReadFilterExpr,
        ReadFilterOperator, ReadFilterPredicate, ReadOrderClause, ReadProjectionField,
        ReadSpatialQuery, RecordReadKind, RecordReadRequest,
    };
    use crate::compiler::{compile_project, CompileProfile};
    use crate::contract::{parse_project_json, FieldTypeSource};
    use crate::cursor::{
        CursorAdapter, CursorBboxQuery, CursorBinding, CursorCodec, CursorContinuation,
        CursorFilterExpr, CursorFilterOperator, CursorFilterPredicate, CursorOrderClause,
        CursorProjectionField, CursorQuery, CursorQueryScope, CursorRepresentation,
        CursorSpatialQuery,
    };
    use crate::history_schema::{
        HistoryFieldCompatibility, HistoryFieldSource, HistorySchemaCompatibility,
        HistoryValueSource,
    };
    use crate::model::{CompiledQueryKind, CompiledQuerySortDirection, HttpMethod};
    use zeroize::Zeroizing;

    use super::{
        cursor_binding_references, feature_value, list_sql, open_history_row_members, projection,
        quote_identifier, temporal_instant_expression, ExpectedRegistryIdentity, ReadPlan,
        ReadRelations, ReadServiceError, RecordEnvelope,
    };

    pub(super) fn refusal_fixture() -> (
        super::PostgresRecordReadService,
        crate::audit::test_support::AuditCapture,
        RecordReadRequest,
    ) {
        use crate::audit::{direct_call_context_tests::lazy_pool, test_support};
        use crate::postgres::RegistryLockKey;
        use registry_platform_audit::AuditProfile;
        use uuid::Uuid;

        let project = crate::parse_project_yaml(include_bytes!(
            "../../../../products/breg/examples/guardian-for-child/registry.yaml"
        ))
        .unwrap();
        let registry = compile_project(&project, &[], CompileProfile::Authoring).unwrap();
        let test_key = || {
            let mut key = Zeroizing::new(vec![0; 32]);
            getrandom::fill(key.as_mut_slice()).expect("generate a test key");
            key
        };
        let (audit, capture) = test_support::capturing(
            AuditProfile::production_from_secret_bytes(test_key()).unwrap(),
        );
        let timeout = Duration::from_secs(1);
        let service = super::PostgresRecordReadService::new(
            lazy_pool(timeout),
            registry.into(),
            ExpectedRegistryIdentity {
                package_id: "test".into(),
                database_id: "test".into(),
                package_digest: "package-digest".into(),
                activation_id: Uuid::new_v4().to_string(),
                schema_fingerprint: "schema-fingerprint".into(),
            },
            RegistryLockKey::derive("test").unwrap(),
            timeout,
            audit,
            CursorCodec::new(test_key(), timeout).unwrap().into(),
        );
        let verified = crate::api::VerifiedRequestClaims::authenticated(
            "sub",
            "service",
            BTreeSet::new(),
            None,
            BTreeMap::new(),
        )
        .unwrap()
        .with_contextual_authority(
            Some(registry_platform_oidc::ActorKind::Service),
            Some("client".into()),
            None,
            None,
            BTreeMap::new(),
        )
        .unwrap();
        let mut context = AuthorizedRequestContext::new(
            Some("service".into()),
            None,
            "guardian".into(),
            Vec::new(),
        )
        .with_audit_context(&verified);
        context
            .bind_record_party_for_test(
                Some(crate::idempotency::PartyBinding::stated(
                    Uuid::new_v4(),
                    "actor-canary",
                )),
                Some(&crate::contract::ActingForSource {
                    source_label: "lookup".into(),
                }),
            )
            .unwrap();
        let request = RecordReadRequest {
            entity_id: "person".into(),
            operation_id: "records.person.get".into(),
            method: HttpMethod::Get,
            context,
            selected_fields: BTreeSet::from(["full-name".into()]),
            representation: CursorRepresentation::Json,
            adapter: CursorAdapter::Native,
            adapter_origin: None,
            geojson_next_link_prefix: None,
            kind: RecordReadKind::Get {
                id: Uuid::new_v4().to_string(),
            },
            maximum_records: 1,
            include_actions: None,
            correlation: crate::correlation::RequestCorrelation::breg_created(),
        };
        (service, capture, request)
    }

    #[tokio::test]
    async fn read_refusal_records_a_stated_not_held_before_answering() {
        let (service, capture, request) = refusal_fixture();
        let (claims, plan, attempt) = service.prepare_read(&request).await.unwrap().unwrap();
        let error = ReadServiceError::ActingForNotHeld;
        assert_eq!(
            service.refused_read(&request, &claims, &plan, error).await,
            error
        );
        drop(attempt);
        let entries = capture.entries();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0]["correlation"], entries[1]["correlation"]);
        let record = &entries[1]["record"];
        assert_eq!(record["phase"], "terminal");
        assert_eq!(record["outcome"], "refused");
        assert_eq!(record["basis"], "service-stated");
        assert_eq!(record["selectedAccessProfile"], "guardian");
        assert_eq!(record["sourceLabel"], "lookup");
        assert!(record["actorReference"].is_string());
        assert!(!record.to_string().contains("actor-canary"));
    }

    #[tokio::test]
    async fn read_refusal_withholds_stated_not_held_when_construction_fails() {
        use tracing::instrument::WithSubscriber;

        let (service, capture, mut request) = refusal_fixture();
        let (claims, plan, attempt) = service.prepare_read(&request).await.unwrap().unwrap();
        // An empty input cannot produce the terminal's keyed record reference.
        request.kind = RecordReadKind::Get { id: String::new() };
        let logs = registry_platform_testing::CapturedDiagnosticLogs::default();
        let answer = service
            .refused_read(&request, &claims, &plan, ReadServiceError::ActingForNotHeld)
            .with_subscriber(logs.subscriber())
            .await;
        drop(attempt);
        assert!(logs
            .text()
            .contains("terminal audit entry was not recorded"));
        assert_eq!(capture.entries()[1]["record"]["phase"], "unfinished");
        assert_eq!(answer, ReadServiceError::Unavailable);
    }

    #[tokio::test]
    async fn read_refusal_withholds_only_stated_not_held_when_the_writer_fails() {
        use tracing::instrument::WithSubscriber;
        use ReadServiceError::{ActingForNotHeld, CursorInvalid, Unavailable};

        for (stated, error, expected) in [
            (false, ActingForNotHeld, ActingForNotHeld),
            (true, CursorInvalid, CursorInvalid),
            (true, ActingForNotHeld, Unavailable),
        ] {
            let (service, capture, mut request) = refusal_fixture();
            if !stated {
                let party = request.context.acting_for();
                request.context = request.context.with_acting_for(party);
            }
            let (claims, plan, _attempt) = service.prepare_read(&request).await.unwrap().unwrap();
            capture.fail_on(crate::audit::AUDIT_SCHEMA, "terminal");
            let logs = registry_platform_testing::CapturedDiagnosticLogs::default();
            let answer = service
                .refused_read(&request, &claims, &plan, error)
                .with_subscriber(logs.subscriber())
                .await;
            assert_eq!(capture.matched_refusal_count(), 1);
            assert!(logs
                .text()
                .contains("terminal audit entry was not recorded"));
            assert!(!logs.text().contains("actor-canary"));
            assert_eq!(answer, expected);
        }
    }

    #[test]
    fn retained_plaintext_representation_comes_from_revision_descriptor_not_value_shape() {
        let registry = compile_project(
            &parse_project_json(
                br#"{
                  "apiVersion":"id.registrystack.org/formats/breg/project/v1",
                  "kind":"BRegProject",
                  "project":{"id":"retained-plaintext-shape","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://authoring.example.test"},
                  "datasets":{"test-dataset": {}},"recordTypes":{"asset": {"primaryDataset":"test-dataset","route":"assets","mutationMode":"mutable",
                    "fields":[{"id":"details","type":"structured","maximumBytes":256,"classification":"restricted","encrypted":true,"schema":{"type":"object","additionalProperties":false,"properties":{"__bregEncryptedV1":{"type":"string"}},"required":["__bregEncryptedV1"]}}]
                  }},
                  "accessProfiles":{"reader": {"default":true,"principalClaim":"principal","requiredScopes":"unrestricted","permissions":{"records":[{"recordType":"asset","operations":["get"],"readableFields":["details"],"rowBoundaries":"unrestricted"}]}}}
                }"#,
            )
            .expect("fixture parses"),
            &[],
            CompileProfile::Authoring,
        )
        .expect("fixture compiles");
        let entity = &registry.entities()["asset"];
        let field = &entity.fields["details"];
        let api_name = entity
            .stored_fields
            .iter()
            .find(|stored| stored.logical.id == field.id)
            .expect("stored field exists")
            .logical
            .api_name
            .clone();
        let compatibility = HistorySchemaCompatibility {
            entity_id: entity.id.clone(),
            fields: BTreeMap::from([(
                field.id.clone(),
                HistoryFieldCompatibility {
                    field_id: field.id.clone(),
                    active_api_name: api_name.clone(),
                    source: HistoryValueSource::Retained(HistoryFieldSource::SnapshotKey {
                        key: field.id.clone(),
                    }),
                    field_type: field.field_type.clone(),
                    required: field.required,
                    nullable: !field.required,
                    encrypted: false,
                    retained_plaintext: true,
                },
            )]),
        };
        let plaintext = json!({"__bregEncryptedV1": "AAAA"});
        let mut data = Map::from_iter([(api_name.clone(), plaintext.clone())]);

        open_history_row_members(
            entity,
            "00000000-0000-4000-8000-000000000001",
            &mut data,
            None,
            &compatibility,
        )
        .expect("descriptor-declared plaintext does not require an encryption key");

        assert_eq!(data.get(&api_name), Some(&plaintext));
    }

    #[test]
    fn temporal_query_instant_binds_the_registry_date_without_session_timezone_dependence() {
        assert_eq!(
            temporal_instant_expression(&FieldTypeSource::Date, &FieldTypeSource::Date, 7)
                .expect("date temporal fields are valid"),
            "$7::text::date"
        );
        assert_eq!(
            temporal_instant_expression(
                &FieldTypeSource::Timestamp,
                &FieldTypeSource::Timestamp,
                3,
            )
            .expect("timestamp temporal fields are valid"),
            "$3::text::timestamptz"
        );
        assert!(matches!(
            temporal_instant_expression(&FieldTypeSource::Date, &FieldTypeSource::Timestamp, 1,),
            Err(ReadServiceError::Unavailable)
        ));
    }

    #[test]
    fn invalid_stored_point_geojson_fails_before_response_materialization() {
        let registry = compile_project(
            &parse_project_json(
                br#"{
                  "apiVersion":"id.registrystack.org/formats/breg/project/v1",
                  "kind":"BRegProject",
                  "project":{"id":"geojson-guard","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://authoring.example.test"},
                  "datasets":{"test-dataset": {}},"recordTypes":{"site": {"primaryDataset":"test-dataset","route":"sites","mutationMode":"mutable","classification":"public",
                    "fields":[
                      {"id":"code","type":"string","required":true,"maximumLength":32,"classification":"public"},
                      {"id":"location","type":"crs84-point","precision":6,"required":false,"classification":"public"}
                    ],
                    "geojson":{"geometryField":"location"}
                  }},
                  "accessProfiles":{"public": {"default":true,"principalClaim":"registry_principal","requiredScopes":"unrestricted",
                    "permissions":{"records":[{"recordType":"site","operations":["get","list"],"readableFields":["code","location"], "rowBoundaries": "unrestricted"}]}
                  }}
                }"#,
            )
            .expect("fixture parses"),
            &[],
            CompileProfile::Authoring,
        )
        .expect("fixture compiles");
        let entity = registry
            .entities()
            .get("site")
            .expect("compiled entity exists");
        let mut data = Map::new();
        data.insert("code".to_owned(), json!("SITE-A"));
        data.insert(
            "location".to_owned(),
            json!({"type": "Point", "coordinates": [181, 0]}),
        );
        let record = RecordEnvelope {
            id: "00000000-0000-4000-8000-000000000001".to_owned(),
            revision: 1,
            data,
            actions: None,
        };
        assert!(matches!(
            feature_value(entity, record),
            Err(ReadServiceError::Unavailable)
        ));
    }

    #[test]
    fn spatial_backend_validates_span_with_exact_decimal_query_semantics() {
        let registry = compile_project(
            &parse_project_json(
                br#"{
                  "apiVersion":"id.registrystack.org/formats/breg/project/v1",
                  "kind":"BRegProject",
                  "project":{"id":"spatial-span-guard","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://authoring.example.test"},
                  "datasets":{"test-dataset": {}},"recordTypes":{"site": {"primaryDataset":"test-dataset","route":"sites","mutationMode":"mutable","classification":"public",
                    "fields":[
                      {"id":"code","type":"string","required":true,"maximumLength":32,"classification":"public"},
                      {"id":"location","type":"crs84-point","precision":6,"required":false,"classification":"public"}
                    ],
                    "geojson":{"geometryField":"location"}
                  }},
                  "accessProfiles":{"public": {"default":true,"principalClaim":"registry_principal","requiredScopes":"unrestricted",
                    "permissions":{"records":[{
                      "recordType":"site",
                      "operations":["list"],
                      "readableFields":["code","location"],
                      "spatialQueries":{"bbox":{"maximumLongitudeSpanDegrees":0.3,"maximumLatitudeSpanDegrees":0.2}},
                      "rowBoundaries": "unrestricted"
                    }]}
                  }}
                }"#,
            )
            .expect("fixture parses"),
            &[],
            CompileProfile::Authoring,
        )
        .expect("fixture compiles");
        let entity = registry
            .entities()
            .get("site")
            .expect("compiled entity exists");
        let operation = registry
            .queries()
            .operations
            .iter()
            .find(|operation| operation.kind == CompiledQueryKind::List)
            .expect("list query operation exists");
        let parsed = crate::query::parse_read_query([("bbox", "1e-1,0,4e-1,2e-1")])
            .expect("bbox query parses");
        let crate::query::ParsedReadQueryMode::Query(options) = parsed.mode else {
            panic!("bbox is a first-page query option")
        };
        let bbox = options.bbox.expect("bbox option is present");
        let spatial = ReadSpatialQuery {
            bbox: ReadBboxQuery {
                geometry_field: "location".to_owned(),
                west: bbox.west().to_owned(),
                south: bbox.south().to_owned(),
                east: bbox.east().to_owned(),
                north: bbox.north().to_owned(),
                maximum_longitude_span_degrees: "0.3".to_owned(),
                maximum_latitude_span_degrees: "0.2".to_owned(),
            },
        };
        assert_eq!(spatial.bbox.west, "0.1");
        assert_eq!(spatial.bbox.east, "0.4");
        assert!(
            super::validate_spatial_query(entity, operation, &spatial).is_ok(),
            "backend accepts mathematically exact .1 to .4 span under max .3"
        );

        let just_over = ReadSpatialQuery {
            bbox: ReadBboxQuery {
                geometry_field: "location".to_owned(),
                west: "0.1".to_owned(),
                south: "0".to_owned(),
                east: "0.40000000000000000000000000000000000001".to_owned(),
                north: "0.2".to_owned(),
                maximum_longitude_span_degrees: "0.3".to_owned(),
                maximum_latitude_span_degrees: "0.2".to_owned(),
            },
        };
        assert!(
            super::validate_spatial_query(entity, operation, &just_over).is_err(),
            "backend rejects a span that f64 subtraction would round down"
        );
    }

    #[test]
    fn strict_claim_context_carries_the_admitted_task_grant() {
        let registry = compile_project(
            &parse_project_json(
                br#"{
                  "apiVersion":"id.registrystack.org/formats/breg/project/v1",
                  "kind":"BRegProject",
                  "project":{"id":"task-read","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://authoring.example.test"},
                  "datasets":{"test-dataset": {}},"recordTypes":{"case": {"primaryDataset":"test-dataset","route":"cases","mutationMode":"mutable","classification":"public",
                    "fields":[{"id":"label","type":"string","required":true,"maximumLength":32,"classification":"public"}]
                  }},
                  "accessProfiles":{"task-reader": {"principalClaim":"registry_principal","actorKind":"agent",
                    "requesterClients":["agent-client"],"requiredScopes":"unrestricted","requiredPurposes":["review"],
                    "taskGrant":{"sourceIssuer":"https://casework.test"},
                    "permissions":{"records":[{
                      "recordType":"case","operations":["get"],"readableFields":["label"],"rowBoundaries":"unrestricted"
                    }]}
                  }}
                }"#,
            )
            .expect("fixture parses"),
            &[],
            CompileProfile::Authoring,
        )
        .expect("fixture compiles");
        let grant = |principal: &str| -> crate::task_grant::TaskGrantBinding {
            serde_json::from_value(json!({
                "grantId": "00000000-0000-4000-8000-0000000000c1",
                "sourceIssuer": "https://casework.test",
                "principal": principal,
                "client": "agent-client",
                "resource": "urn:breg:test",
                "purpose": "review",
                "bounds": {"type": "breg", "permissions": [{"collection": "cases", "operations": ["get"]}]},
                "subjects": {"subject_reference": "synthetic-subject"},
                "expiresAt": chrono::Utc::now().timestamp() + 900
            }))
            .expect("grant fixture parses")
        };
        let context = AuthorizedRequestContext::new(
            Some("agent".to_owned()),
            Some("review".to_owned()),
            "task-reader".to_owned(),
            Vec::new(),
        );

        let claims = super::strict_claim_context(
            &registry,
            &context.clone().with_task_grant(Some(grant("agent"))),
            "case",
        )
        .expect("the admitted grant names the request principal and purpose");
        assert!(claims.party_binding().is_none());
        assert_eq!(
            claims.task_grant().map(|grant| grant.principal()),
            Some("agent"),
            "the database claim context carries the grant the request was admitted with"
        );
        let standing = super::strict_claim_context(&registry, &context, "case")
            .expect("a request without a grant keeps its standing context");
        assert!(standing.task_grant().is_none());
        assert!(matches!(
            super::strict_claim_context(
                &registry,
                &context.with_task_grant(Some(grant("someone-else"))),
                "case",
            ),
            Err(ReadServiceError::Unavailable)
        ));
    }

    /// A statistics or read claim context carries the issuer that verified
    /// the caller, so a statistics key is spent under it.
    #[test]
    fn strict_claim_context_carries_the_issuer_that_verified_the_caller() {
        const ISSUER: &str = "https://issuer.example.test";
        let registry = compile_project(
            &parse_project_json(
                r#"{
              "apiVersion":"id.registrystack.org/formats/breg/project/v1",
              "kind":"BRegProject",
              "project":{"id":"issuer-context","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://authoring.example.test"},
              "datasets":{"test-dataset": {}},"recordTypes":{"entry": {"primaryDataset":"test-dataset","route":"entries","mutationMode":"mutable","classification":"public",
                "fields":[{"id":"label","type":"string","required":true,"maximumLength":32,"classification":"public"}]
              }},
              "accessProfiles":{"operator": {"default":true,"principalClaim":"registry_principal","requiredScopes":"unrestricted",
                "permissions":{"records":[{
                  "recordType":"entry","operations":["get"],"readableFields":["label"],"rowBoundaries":"unrestricted"
                }]}
              }}
            }"#
                .as_bytes(),
            )
            .expect("fixture parses"),
            &[],
            CompileProfile::Authoring,
        )
        .expect("fixture compiles");
        let claims = crate::api::VerifiedRequestClaims::authenticated(
            "registry_principal",
            "agent",
            std::collections::BTreeSet::new(),
            None,
            std::collections::BTreeMap::new(),
        )
        .and_then(|claims| claims.with_caller_issuer(ISSUER))
        .expect("the claims are bounded");
        let context = AuthorizedRequestContext::new(
            Some("agent".to_owned()),
            None,
            "operator".to_owned(),
            Vec::new(),
        )
        .with_audit_context(&claims);
        assert_eq!(
            super::strict_claim_context(&registry, &context, "entry")
                .expect("the context is exact")
                .caller_issuer(),
            Some(ISSUER)
        );
    }

    #[test]
    fn forged_compiled_query_shapes_fail_before_sql_construction() {
        let registry = compile_project(
            &parse_project_json(
                br#"{
                  "apiVersion":"id.registrystack.org/formats/breg/project/v1",
                  "kind":"BRegProject",
                  "project":{"id":"plan-guard","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://authoring.example.test"},
                  "datasets":{"test-dataset": {}},"recordTypes":{"case": {"primaryDataset":"test-dataset","route":"cases","mutationMode":"mutable","classification":"public",
                    "fields":[
                      {"id":"label","type":"string","required":true,"maximumLength":32,"classification":"public"},
                      {"id":"secret","type":"string","required":true,"maximumLength":32,"classification":"restricted"}
                    ]
                  }},
                  "accessProfiles":{"public": {"default":true,"principalClaim":"registry_principal","requiredScopes":"unrestricted",
                    "permissions":{"records":[{
                      "recordType":"case","operations":["list"],
                      "readableFields":["label"],"filterableFields":["label"],"sortableFields":["label"],
                      "rowBoundaries": "unrestricted"
                    }]}
                  }}
                }"#,
            )
            .expect("fixture parses"),
            &[],
            CompileProfile::Authoring,
        )
        .expect("fixture compiles");
        let expected = ExpectedRegistryIdentity {
            package_id: "package".to_owned(),
            database_id: "database".to_owned(),
            package_digest: "package-digest".to_owned(),
            activation_id: "3f2a7c1e-9b4d-4e8a-a1c6-5d0e7f9b2c41".to_owned(),
            schema_fingerprint: "schema-fingerprint".to_owned(),
        };
        let operation = registry
            .queries()
            .operations
            .iter()
            .find(|operation| operation.kind == CompiledQueryKind::List)
            .expect("list query operation exists");
        let cursors = CursorCodec::new(Zeroizing::new(vec![0x19; 32]), Duration::from_secs(300))
            .expect("test cursor codec is valid");

        let mut request = RecordReadRequest {
            entity_id: "case".to_owned(),
            operation_id: "records.case.list".to_owned(),
            method: HttpMethod::Get,
            context: AuthorizedRequestContext::new(None, None, "public".to_owned(), Vec::new()),
            selected_fields: BTreeSet::from(["label".to_owned()]),
            kind: RecordReadKind::List {
                plan: CompiledReadQuery {
                    route_id: operation.route_id.clone(),
                    query_operation_id: operation.id.clone(),
                    kind: CompiledQueryKind::List,
                    cursor_binding: CursorBinding {
                        package_revision: expected.activation_id.clone(),
                        schema_fingerprint: expected.schema_fingerprint.clone(),
                        registry_revision: registry.revision().to_owned(),
                        route_id: operation.route_id.clone(),
                        query_operation_id: operation.id.clone(),
                        query_kind: CompiledQueryKind::List,
                        selected_profile: "public".to_owned(),
                        principal_reference: None,
                        purpose_reference: None,
                        acting_for_reference: None,
                        row_boundary_reference: digest(),
                        projection_reference: digest(),
                        query_reference: digest(),
                        sort_reference: digest(),
                        scope_reference: digest(),
                        page_size: 10,
                        include_count: false,
                        temporal_instant: None,
                        selected_fields: vec!["label".to_owned()],
                        spatial_reference: None,
                        representation: CursorRepresentation::Json,
                        adapter: CursorAdapter::Native,
                    },
                    cursor_query: CursorQuery {
                        projection: vec![CursorProjectionField {
                            field_id: "label".to_owned(),
                            field_type: FieldTypeSource::String {
                                min_length: 0,
                                max_length: 32,
                            },
                        }],
                        filter: Some(CursorFilterExpr::Predicate {
                            predicate: CursorFilterPredicate {
                                field_id: "secret".to_owned(),
                                field_type: FieldTypeSource::String {
                                    min_length: 0,
                                    max_length: 32,
                                },
                                operator: CursorFilterOperator::Eq,
                                values: vec!["hidden".to_owned()],
                            },
                        }),
                        spatial: None,
                        order: None,
                        include_count: false,
                        page_size: 10,
                        temporal_instant: None,
                        scope: CursorQueryScope::Collection {},
                        included_actions: Vec::new(),
                    },
                    projection: vec![ReadProjectionField {
                        field_id: "label".to_owned(),
                        field_type: FieldTypeSource::String {
                            min_length: 0,
                            max_length: 32,
                        },
                    }],
                    filter: Some(ReadFilterExpr::Predicate(ReadFilterPredicate {
                        field_id: "secret".to_owned(),
                        field_type: FieldTypeSource::String {
                            min_length: 0,
                            max_length: 32,
                        },
                        operator: ReadFilterOperator::Eq,
                        values: vec!["hidden".to_owned()],
                    })),
                    spatial: None,
                    order: None,
                    include_count: false,
                    page_size: 10,
                    temporal_instant: None,
                    adapter: CursorAdapter::Native,
                    adapter_origin: None,
                    continuation: None,
                },
            },
            maximum_records: 11,
            representation: CursorRepresentation::Json,
            adapter: CursorAdapter::Native,
            adapter_origin: None,
            geojson_next_link_prefix: None,
            include_actions: None,
            correlation: crate::correlation::RequestCorrelation::breg_created(),
        };
        assert!(ReadPlan::from_request(&registry, &expected, &cursors, &request).is_err());

        let query = query_mut(&mut request);
        query.filter = None;
        query.cursor_query.filter = None;
        query.order = Some(ReadOrderClause {
            field_id: "secret".to_owned(),
            field_type: FieldTypeSource::String {
                min_length: 0,
                max_length: 32,
            },
            direction: CompiledQuerySortDirection::Asc,
        });
        query.cursor_query.order = Some(CursorOrderClause {
            field_id: "secret".to_owned(),
            field_type: FieldTypeSource::String {
                min_length: 0,
                max_length: 32,
            },
            direction: CompiledQuerySortDirection::Asc,
        });
        assert!(ReadPlan::from_request(&registry, &expected, &cursors, &request).is_err());

        let query = query_mut(&mut request);
        query.order = None;
        query.cursor_query.order = None;
        query.cursor_binding.query_reference = "hidden-raw-query-value".to_owned();
        assert!(ReadPlan::from_request(&registry, &expected, &cursors, &request).is_err());

        let query = query_mut(&mut request);
        query.cursor_binding.query_reference = digest();
        query.continuation = Some(CursorContinuation {
            last_record_id: "not-a-canonical-uuid".to_owned(),
            sort_value: None,
        });
        assert!(ReadPlan::from_request(&registry, &expected, &cursors, &request).is_err());

        let query = query_mut(&mut request);
        query.continuation = None;
        let references =
            cursor_binding_references(&cursors, &request, operation, query_ref(&request))
                .expect("bounded request context has cursor references");
        let query = query_mut(&mut request);
        query.cursor_binding.principal_reference = references.principal;
        query.cursor_binding.purpose_reference = references.purpose;
        query.cursor_binding.row_boundary_reference = references.row_boundary;
        query.cursor_binding.projection_reference = references.projection;
        query.cursor_binding.query_reference = references.query;
        query.cursor_binding.sort_reference = references.sort;
        query.cursor_binding.scope_reference = references.scope;
        assert!(ReadPlan::from_request(&registry, &expected, &cursors, &request).is_ok());
        let native_query_reference = query_ref(&request).cursor_binding.query_reference.clone();

        request.representation = CursorRepresentation::GeoJson;
        request.adapter = CursorAdapter::Gis;
        request.adapter_origin = Some("https://registry.example".to_owned());
        request.geojson_next_link_prefix =
            Some("https://registry.example/v1/gis/collections/cases/items?cursor=".to_owned());
        {
            let query = query_mut(&mut request);
            query.adapter = CursorAdapter::Gis;
            query.adapter_origin = Some("https://registry.example".to_owned());
            query.cursor_binding.representation = CursorRepresentation::GeoJson;
            query.cursor_binding.adapter = CursorAdapter::Gis;
        }
        let references =
            cursor_binding_references(&cursors, &request, operation, query_ref(&request))
                .expect("GIS request context has cursor references");
        assert_ne!(references.query, native_query_reference);
        {
            let query = query_mut(&mut request);
            query.cursor_binding.query_reference = references.query;
        }
        assert!(ReadPlan::from_request(&registry, &expected, &cursors, &request).is_ok());
        request.adapter_origin = Some("https://other.example".to_owned());
        assert!(ReadPlan::from_request(&registry, &expected, &cursors, &request).is_err());
        request.representation = CursorRepresentation::Json;
        request.adapter = CursorAdapter::Native;
        request.adapter_origin = None;
        request.geojson_next_link_prefix = None;
        {
            let query = query_mut(&mut request);
            query.adapter = CursorAdapter::Native;
            query.adapter_origin = None;
            query.cursor_binding.representation = CursorRepresentation::Json;
            query.cursor_binding.adapter = CursorAdapter::Native;
            query.cursor_binding.query_reference = native_query_reference;
        }

        query_mut(&mut request).cursor_binding.query_reference = digest();
        assert!(
            ReadPlan::from_request(&registry, &expected, &cursors, &request).is_err(),
            "a well-shaped forged binding digest fails before SQL construction"
        );

        let query = query_mut(&mut request);
        query.cursor_binding.query_reference = digest();
        query.spatial = Some(ReadSpatialQuery {
            bbox: ReadBboxQuery {
                geometry_field: "label".to_owned(),
                west: "0".to_owned(),
                south: "0".to_owned(),
                east: "1".to_owned(),
                north: "1".to_owned(),
                maximum_longitude_span_degrees: "1".to_owned(),
                maximum_latitude_span_degrees: "1".to_owned(),
            },
        });
        query.cursor_query.spatial = Some(CursorSpatialQuery {
            bbox: CursorBboxQuery {
                geometry_field: "label".to_owned(),
                west: "0".to_owned(),
                south: "0".to_owned(),
                east: "1".to_owned(),
                north: "1".to_owned(),
                maximum_longitude_span_degrees: "1".to_owned(),
                maximum_latitude_span_degrees: "1".to_owned(),
            },
        });
        assert!(
            ReadPlan::from_request(&registry, &expected, &cursors, &request).is_err(),
            "spatial predicates require the compiled bbox capability"
        );
    }

    #[test]
    fn spatial_collection_relations_use_candidate_view_with_ordinary_read_surface() {
        let registry = compile_project(
            &parse_project_json(
                br#"{
                  "apiVersion":"id.registrystack.org/formats/breg/project/v1",
                  "kind":"BRegProject",
                  "project":{"id":"spatial-relation-guard","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://authoring.example.test"},
                  "datasets":{"test-dataset": {}},"recordTypes":{"site": {"primaryDataset":"test-dataset","route":"sites","mutationMode":"mutable","classification":"public",
                    "fields":[
                      {"id":"code","type":"string","required":true,"maximumLength":32,"classification":"public"},
                      {"id":"location","type":"crs84-point","precision":6,"required":false,"classification":"public"}
                    ],
                    "geojson":{"geometryField":"location"}
                  }},
                  "accessProfiles":{"public": {"default":true,"principalClaim":"registry_principal","requiredScopes":"unrestricted",
                    "permissions":{"records":[{
                      "recordType":"site",
                      "operations":["list"],
                      "readableFields":["code","location"],
                      "spatialQueries":{"bbox":{"maximumLongitudeSpanDegrees":1,"maximumLatitudeSpanDegrees":1}},
                      "rowBoundaries": "unrestricted"
                    }]}
                  }}
                }"#,
            )
            .expect("fixture parses"),
            &[],
            CompileProfile::Authoring,
        )
        .expect("fixture compiles");
        let entity = registry
            .entities()
            .get("site")
            .expect("compiled entity exists");
        let selected_fields = ["code".to_owned(), "location".to_owned()];
        let relations = ReadRelations::collection(entity, None, &selected_fields, false, &[])
            .expect("collection builds");
        assert!(relations.from_sql.contains("registry_source."));
        assert!(!relations.from_sql.contains("registry_context."));

        let relations = ReadRelations::collection(
            entity,
            Some(&CompiledReadQuery {
                route_id: "unused".to_owned(),
                query_operation_id: "unused".to_owned(),
                kind: CompiledQueryKind::List,
                cursor_binding: CursorBinding {
                    package_revision: "unused".to_owned(),
                    schema_fingerprint: "unused".to_owned(),
                    registry_revision: "unused".to_owned(),
                    route_id: "unused".to_owned(),
                    query_operation_id: "unused".to_owned(),
                    query_kind: CompiledQueryKind::List,
                    selected_profile: "public".to_owned(),
                    principal_reference: None,
                    purpose_reference: None,
                    acting_for_reference: None,
                    row_boundary_reference: digest(),
                    projection_reference: digest(),
                    query_reference: digest(),
                    sort_reference: digest(),
                    scope_reference: digest(),
                    page_size: 10,
                    include_count: false,
                    temporal_instant: None,
                    selected_fields: selected_fields.to_vec(),
                    spatial_reference: Some(digest()),
                    representation: CursorRepresentation::Json,
                    adapter: CursorAdapter::Native,
                },
                cursor_query: CursorQuery {
                    projection: Vec::new(),
                    filter: None,
                    spatial: Some(CursorSpatialQuery {
                        bbox: CursorBboxQuery {
                            geometry_field: "location".to_owned(),
                            west: "100".to_owned(),
                            south: "13".to_owned(),
                            east: "101".to_owned(),
                            north: "14".to_owned(),
                            maximum_longitude_span_degrees: "1".to_owned(),
                            maximum_latitude_span_degrees: "1".to_owned(),
                        },
                    }),
                    order: None,
                    include_count: false,
                    page_size: 10,
                    temporal_instant: None,
                    scope: CursorQueryScope::Collection {},
                    included_actions: Vec::new(),
                },
                projection: Vec::new(),
                filter: None,
                spatial: Some(ReadSpatialQuery {
                    bbox: ReadBboxQuery {
                        geometry_field: "location".to_owned(),
                        west: "100".to_owned(),
                        south: "13".to_owned(),
                        east: "101".to_owned(),
                        north: "14".to_owned(),
                        maximum_longitude_span_degrees: "1".to_owned(),
                        maximum_latitude_span_degrees: "1".to_owned(),
                    },
                }),
                order: None,
                include_count: false,
                page_size: 10,
                temporal_instant: None,
                adapter: CursorAdapter::Native,
                adapter_origin: None,
                continuation: None,
            }),
            &selected_fields,
            false,
            &[],
        )
        .expect("spatial collection builds");
        let candidate_view = crate::physical_names::spatial_candidate_view_name("site");
        assert!(relations.from_sql.contains("registry_source."));
        assert!(relations.from_sql.contains("registry_data."));
        assert!(relations.from_sql.contains(&format!(
            "JOIN registry_context.{} AS candidate_record",
            quote_identifier(&candidate_view)
        )));
        assert!(relations
            .from_sql
            .contains("ON candidate_record.id = source_record.\"id\""));
        assert!(relations.base_predicates.is_empty());

        let code = entity
            .stored_fields
            .iter()
            .find(|field| field.logical.id == "code")
            .expect("code field exists");
        let projection = projection(entity, &relations, &selected_fields, None)
            .expect("spatial projection builds from logical source fields");
        assert!(projection.contains(&format!(
            "source_record.{}",
            quote_identifier(&code.logical.sql_name)
        )));
        assert!(!projection.contains(&format!(
            "base_record.{}",
            quote_identifier(&code.physical_name)
        )));
        let query = CompiledReadQuery {
            route_id: "unused".to_owned(),
            query_operation_id: "unused".to_owned(),
            kind: CompiledQueryKind::List,
            cursor_binding: CursorBinding {
                package_revision: "unused".to_owned(),
                schema_fingerprint: "unused".to_owned(),
                registry_revision: "unused".to_owned(),
                route_id: "unused".to_owned(),
                query_operation_id: "unused".to_owned(),
                query_kind: CompiledQueryKind::List,
                selected_profile: "public".to_owned(),
                principal_reference: None,
                purpose_reference: None,
                acting_for_reference: None,
                row_boundary_reference: digest(),
                projection_reference: digest(),
                query_reference: digest(),
                sort_reference: digest(),
                scope_reference: digest(),
                page_size: 10,
                include_count: false,
                temporal_instant: None,
                selected_fields: selected_fields.to_vec(),
                spatial_reference: Some(digest()),
                representation: CursorRepresentation::Json,
                adapter: CursorAdapter::Native,
            },
            cursor_query: CursorQuery {
                projection: Vec::new(),
                filter: None,
                spatial: Some(CursorSpatialQuery {
                    bbox: CursorBboxQuery {
                        geometry_field: "location".to_owned(),
                        west: "100".to_owned(),
                        south: "13".to_owned(),
                        east: "101".to_owned(),
                        north: "14".to_owned(),
                        maximum_longitude_span_degrees: "1".to_owned(),
                        maximum_latitude_span_degrees: "1".to_owned(),
                    },
                }),
                order: None,
                include_count: false,
                page_size: 10,
                temporal_instant: None,
                scope: CursorQueryScope::Collection {},
                included_actions: Vec::new(),
            },
            projection: Vec::new(),
            filter: None,
            spatial: Some(ReadSpatialQuery {
                bbox: ReadBboxQuery {
                    geometry_field: "location".to_owned(),
                    west: "100".to_owned(),
                    south: "13".to_owned(),
                    east: "101".to_owned(),
                    north: "14".to_owned(),
                    maximum_longitude_span_degrees: "1".to_owned(),
                    maximum_latitude_span_degrees: "1".to_owned(),
                },
            }),
            order: None,
            include_count: false,
            page_size: 10,
            temporal_instant: None,
            adapter: CursorAdapter::Native,
            adapter_origin: None,
            continuation: None,
        };
        let statements =
            list_sql(entity, &relations, &query, &projection, &[]).expect("spatial SQL builds");
        assert!(statements.values.is_empty());
        assert!(!statements.page_sql.contains("ST_Intersects"));
        assert!(!statements.page_sql.contains("registry_spatial_ext"));
        assert!(!statements.count_sql.contains("ST_Intersects"));
        assert!(!statements.count_sql.contains("registry_spatial_ext"));
    }

    fn query_ref(request: &RecordReadRequest) -> &CompiledReadQuery {
        match &request.kind {
            RecordReadKind::List { plan } => plan,
            _ => unreachable!("test request is a list"),
        }
    }

    fn query_mut(request: &mut RecordReadRequest) -> &mut CompiledReadQuery {
        match &mut request.kind {
            RecordReadKind::List { plan } => plan,
            _ => unreachable!("test request is a list"),
        }
    }

    fn digest() -> String {
        format!("hmac-sha256:{}", "0".repeat(64))
    }
}

#[cfg(feature = "postgres-test")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReadFaultPoint {
    BeforeTerminalAudit,
    /// The strong entity tag of a single-record read cannot be bound, after
    /// the rows were read.
    StrongEtag,
    /// The read transaction runs a statement that outlasts any request
    /// deadline before it reads rows, so the request is abandoned while its
    /// backend is busy.
    OutrunRequestDeadline,
}

#[cfg(not(feature = "postgres-test"))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ReadFaultPoint {
    BeforeTerminalAudit,
    StrongEtag,
}

#[derive(Clone, Copy)]
enum ReadFaultControl {
    Disabled,
    #[cfg(feature = "postgres-test")]
    At(ReadFaultPoint),
}

impl ReadFaultControl {
    fn fail_at(self, point: ReadFaultPoint) -> Result<(), ReadServiceError> {
        #[cfg(feature = "postgres-test")]
        if matches!(self, Self::At(configured) if configured == point) {
            return Err(ReadServiceError::Unavailable);
        }
        let _ = (self, point);
        Ok(())
    }
}

#[cfg(test)]
mod evaluation_date_tests {
    use crate::compiler::{compile_project, CompileProfile};
    use crate::contract::parse_project_json;
    use time::macros::datetime;

    use super::evaluation_date;

    fn colombo() -> crate::CompiledRegistry {
        registry(r#","timezone":"Asia/Colombo""#)
    }

    fn registry(timezone_member: &str) -> crate::CompiledRegistry {
        let source = format!(
            r#"{{
                  "apiVersion":"id.registrystack.org/formats/breg/project/v1",
                  "kind":"BRegProject",
                  "project":{{"id":"colombo","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://authoring.example.test"{timezone_member}}},
                  "datasets":{{"test-dataset": {{}}}},
                  "recordTypes":{{"site":{{"primaryDataset":"test-dataset","route":"sites","mutationMode":"mutable",
                    "fields":[{{"id":"code","type":"string","required":true,"maximumLength":32,"classification":"internal"}}]}}}}
                }}"#
        );
        compile_project(
            &parse_project_json(source.as_bytes()).expect("project parses"),
            &[],
            CompileProfile::Authoring,
        )
        .expect("project compiles")
    }

    #[test]
    fn a_live_read_evaluates_on_the_registry_local_date() {
        let registry = colombo();
        let now = datetime!(2026-10-30 23:30 UTC);
        assert_eq!(
            evaluation_date(&registry, None, now).unwrap().as_deref(),
            Some("2026-10-31")
        );
        assert_eq!(
            evaluation_date(&registry, Some("2026-06-05"), now)
                .unwrap()
                .as_deref(),
            Some("2026-06-05"),
            "a date-interval read evaluates on the date it reads"
        );
        assert_eq!(
            evaluation_date(&registry, Some("2026-06-05T20:00:00Z"), now)
                .unwrap()
                .as_deref(),
            Some("2026-06-06"),
            "a timestamp-interval read evaluates on the local date of its instant"
        );
        assert!(evaluation_date(&registry, Some("2026-06-05T20:00:00+05:30"), now).is_err());
    }

    #[test]
    fn a_read_of_a_registry_without_a_time_zone_installs_no_evaluation_date() {
        let registry = registry("");
        let now = datetime!(2026-10-30 23:30 UTC);
        assert_eq!(evaluation_date(&registry, None, now).unwrap(), None);
        assert_eq!(
            evaluation_date(&registry, Some("2026-06-05T20:00:00Z"), now).unwrap(),
            None
        );
        assert_eq!(
            evaluation_date(&registry, Some("2026-06-05"), now)
                .unwrap()
                .as_deref(),
            Some("2026-06-05")
        );
    }

    #[test]
    fn collection_omits_base_table_self_join_when_source_view_has_revision_and_no_encrypted_fields()
    {
        use super::{projection, ReadRelations};
        let project = parse_project_json(
            br#"{
              "apiVersion":"id.registrystack.org/formats/breg/project/v1",
              "kind":"BRegProject",
              "project":{"id":"self-join-test","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://authoring.example.test"},
              "datasets":{"test-dataset": {}},
              "recordTypes":{"person":{"primaryDataset":"test-dataset","route":"persons","mutationMode":"mutable",
                "fields":[
                  {"id":"name","type":"string","required":true,"maximumLength":64,"classification":"internal"},
                  {"id":"national-id","type":"string","required":false,"maximumLength":64,"classification":"restricted","encrypted":true,"lookup":{}}
                ],
                "lookups":[{"id":"by-nid","fields":["national-id"]}]
              }},
              "accessProfiles":{"reader":{"default":true,"principalClaim":"principal","requiredScopes":"unrestricted",
                "permissions":{"records":[{"recordType":"person","operations":["get","list","lookup"],"readableFields":["name","national-id"],"lookups":[{"selector":"by-nid","valueOrigin":"request"}],"rowBoundaries":"unrestricted"}]}}}
            }"#,
        )
        .expect("fixture parses");
        let registry =
            compile_project(&project, &[], CompileProfile::Authoring).expect("fixture compiles");
        let entity = registry.entities().get("person").expect("person compiles");
        let plain = vec!["name".to_owned()];

        let legacy = ReadRelations::collection(entity, None, &plain, false, &[])
            .expect("legacy collection builds");
        assert!(legacy.has_base_table);
        assert!(legacy.from_sql.contains("JOIN registry_data."));
        let legacy_proj = projection(entity, &legacy, &plain, None).expect("legacy projection");
        assert!(legacy_proj.contains("base_record.record_revision"));

        let role_scoped = ReadRelations::collection(entity, None, &plain, true, &[])
            .expect("role-scoped collection builds");
        assert!(!role_scoped.has_base_table);
        assert!(!role_scoped.from_sql.contains("JOIN registry_data."));
        let role_scoped_proj =
            projection(entity, &role_scoped, &plain, None).expect("role-scoped projection");
        assert!(role_scoped_proj.contains(&format!(
            "source_record.\"{}\"",
            crate::generated_ddl::SOURCE_VIEW_REVISION_COLUMN
        )));

        let with_encrypted_select = ReadRelations::collection(
            entity,
            None,
            &["name".to_owned(), "national-id".to_owned()],
            true,
            &[],
        )
        .expect("encrypted select builds");
        assert!(with_encrypted_select.has_base_table);
        assert!(with_encrypted_select
            .from_sql
            .contains("JOIN registry_data."));
        let encrypted_proj = projection(
            entity,
            &with_encrypted_select,
            &["name".to_owned(), "national-id".to_owned()],
            None,
        )
        .expect("encrypted projection");
        assert!(encrypted_proj.contains(&format!(
            "source_record.\"{}\"",
            crate::generated_ddl::SOURCE_VIEW_REVISION_COLUMN
        )));

        let with_encrypted_lookup =
            ReadRelations::collection(entity, None, &plain, true, &["national-id"])
                .expect("encrypted lookup builds");
        assert!(with_encrypted_lookup.has_base_table);
        assert!(with_encrypted_lookup
            .from_sql
            .contains("JOIN registry_data."));
    }

    #[test]
    fn list_sql_omits_redundant_base_record_continuation_when_no_base_table() {
        use super::{list_sql, projection, CompiledQueryKind, ReadRelations};
        use crate::api::CompiledReadQuery;
        use crate::cursor::{
            CursorAdapter, CursorBinding, CursorContinuation, CursorQuery, CursorQueryScope,
            CursorRepresentation,
        };
        let digest = || format!("sha256:{}", "a".repeat(64));
        let registry = registry("");
        let entity = registry.entities().get("site").expect("site compiles");
        let selected = vec!["code".to_owned()];
        let query = CompiledReadQuery {
            route_id: "unused".to_owned(),
            query_operation_id: "unused".to_owned(),
            kind: CompiledQueryKind::List,
            cursor_binding: CursorBinding {
                package_revision: "unused".to_owned(),
                schema_fingerprint: "unused".to_owned(),
                registry_revision: "unused".to_owned(),
                route_id: "unused".to_owned(),
                query_operation_id: "unused".to_owned(),
                query_kind: CompiledQueryKind::List,
                selected_profile: "reader".to_owned(),
                principal_reference: None,
                purpose_reference: None,
                acting_for_reference: None,
                row_boundary_reference: digest(),
                projection_reference: digest(),
                query_reference: digest(),
                sort_reference: digest(),
                scope_reference: digest(),
                page_size: 10,
                include_count: false,
                temporal_instant: None,
                selected_fields: selected.clone(),
                spatial_reference: None,
                representation: CursorRepresentation::Json,
                adapter: CursorAdapter::Native,
            },
            cursor_query: CursorQuery {
                projection: Vec::new(),
                filter: None,
                spatial: None,
                order: None,
                include_count: false,
                page_size: 10,
                temporal_instant: None,
                scope: CursorQueryScope::Collection {},
                included_actions: Vec::new(),
            },
            projection: Vec::new(),
            filter: None,
            spatial: None,
            order: None,
            include_count: false,
            page_size: 10,
            temporal_instant: None,
            adapter: CursorAdapter::Native,
            adapter_origin: None,
            continuation: Some(CursorContinuation {
                last_record_id: "00000000-0000-4000-8000-000000000001".to_owned(),
                sort_value: None,
            }),
        };

        let legacy = ReadRelations::collection(entity, Some(&query), &selected, false, &[])
            .expect("legacy collection");
        let legacy_sql = list_sql(
            entity,
            &legacy,
            &query,
            &projection(entity, &legacy, &selected, Some(&query)).unwrap(),
            &[],
        )
        .expect("legacy list sql");
        assert!(legacy_sql.page_sql.contains("base_record.record_id >"));

        let role_scoped = ReadRelations::collection(entity, Some(&query), &selected, true, &[])
            .expect("role-scoped collection");
        let role_scoped_sql = list_sql(
            entity,
            &role_scoped,
            &query,
            &projection(entity, &role_scoped, &selected, Some(&query)).unwrap(),
            &[],
        )
        .expect("role-scoped list sql");
        assert!(!role_scoped_sql.page_sql.contains("base_record.record_id >"));
        assert!(role_scoped_sql.page_sql.contains("source_record.\"id\" >"));
    }

    #[test]
    fn relationship_materializes_authorized_path_root_cte() {
        use super::ReadRelations;
        let facility_yaml = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../products/breg/examples/facility/registry.yaml"
        ));
        let facility_plan = include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../products/breg/examples/facility/plans/correct-address.rhai"
        ));
        let asset = crate::contract::ModuleAssetSource {
            module: None,
            path: "plans/correct-address.rhai".to_owned(),
            bytes: facility_plan.to_vec(),
        };
        let registry = crate::compiler::compile_project_with_assets(
            &crate::contract::parse_project_yaml(facility_yaml.as_bytes())
                .expect("facility parses"),
            &[],
            &[asset],
            CompileProfile::Authoring,
        )
        .expect("facility compiles");
        let source = registry.entities().get("facility").unwrap();
        let through = registry.entities().get("facility-assignment").unwrap();
        let target = registry.entities().get("operator").unwrap();
        let path = source.read_paths.get("operators").unwrap();
        let root_id = "00000000-0000-4000-8000-000000000001";
        let selected = vec!["operator-code".to_owned()];

        let rel = ReadRelations::relationship(
            source,
            through,
            target,
            path,
            root_id,
            None,
            &selected,
            true,
            &[],
        )
        .expect("relationship builds");
        let cte = rel.cte_sql.as_deref().expect("cte present");
        assert!(cte.starts_with("WITH authorized_path_root AS MATERIALIZED ("));
        assert!(cte.contains("registry.read_path_root_id"));
        assert!(rel
            .from_sql
            .starts_with("authorized_path_root AS path_source_record"));
        assert!(!rel.from_sql.contains("JOIN registry_data."));
        assert!(rel
            .with_cte("SELECT 1".to_owned())
            .starts_with("WITH authorized_path_root AS MATERIALIZED ("));
    }
}
