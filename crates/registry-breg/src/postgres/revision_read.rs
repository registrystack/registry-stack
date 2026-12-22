// SPDX-License-Identifier: Apache-2.0

//! Bounded PostgreSQL reads over the canonical internal revision journal.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use registry_platform_audit::AuditProfile;
use registry_platform_canonical_json::{canonicalize_json, parse_json_strict};
use serde::Serialize;
use serde_json::{json, Map, Value};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};
use tokio_postgres::types::ToSql;
use uuid::Uuid;

use crate::api::{
    AuthorizedRequestContext, HeldReadResponse, ReadServiceError, RevisionReadRequest,
    RevisionReadService, RowBoundaryOperator as ApiRowBoundaryOperator, ServiceFuture,
};
use crate::audit::{
    begin_pre_io_audit, profile_is_keyed, read_terminal_entry, record_pre_io_audit, PreIoAudit,
    PreIoAuditKind, ReadTerminalAudit, RegistryAudit, TerminalAudit, TerminalAuditOutcome,
};
use crate::contract::{FieldTypeSource, Operation, ProvenanceFieldSource};
use crate::cursor::CursorRepresentation;
use crate::disclosure::{plan as disclosure_plan, DisclosurePlan};
use crate::field_encryption::{FieldEncryptionService, SharedFieldEncryptionService};
use crate::history_context::ChangeContext;
use crate::history_migration::HISTORY_MIGRATION_SYSTEM_ORIGIN;
use crate::history_schema::{
    DecodedHistorySnapshot, HistorySchemaDescriptor, HistorySchemaError, MAX_HISTORY_SNAPSHOT_BYTES,
};
use crate::history_store::{self, HistoryStoreError};
use crate::model::{
    CompiledEntity, CompiledRegistry, CompiledRevisionKind, HttpMethod,
    MAX_REVISION_HISTORY_RECORDS,
};
use crate::record_profile::{self, RecordRepresentation};
use crate::stored_bytes;

use super::cancellation::QueryCancellationGuard;
use super::history_read::{
    disclosure_when_fields, withheld_fields as state_withheld_fields, HISTORY_STATEMENT_TIMEOUT,
};
use super::read::{load_retained_plaintext_fields, open_history_row_members, strict_claim_context};
use super::{
    begin_record_transaction, snapshot_read_error, validate_field_value, ClaimContext,
    ExpectedRegistryIdentity, RegistryLockKey, RuntimePool,
};

const MAX_JOURNAL_TEXT_BYTES: usize = 512;

/// Runtime revision-history implementation. Every list is the newest 100
/// authorized journal entries and detail reads exactly one positive revision.
#[derive(Clone)]
pub struct PostgresRevisionReadService {
    pool: RuntimePool,
    registry: Arc<CompiledRegistry>,
    expected: ExpectedRegistryIdentity,
    lock_key: RegistryLockKey,
    lock_timeout: Duration,
    audit: RegistryAudit,
    field_encryption: Option<SharedFieldEncryptionService>,
    read_alerts: Option<crate::outbox::ReadAlerts>,
    fault: RevisionReadFaultControl,
}

impl PostgresRevisionReadService {
    #[must_use]
    pub fn new(
        pool: RuntimePool,
        registry: Arc<CompiledRegistry>,
        expected: ExpectedRegistryIdentity,
        lock_key: RegistryLockKey,
        lock_timeout: Duration,
        audit: RegistryAudit,
    ) -> Self {
        Self {
            pool,
            registry,
            expected,
            lock_key,
            lock_timeout,
            audit,
            field_encryption: None,
            read_alerts: None,
            fault: RevisionReadFaultControl::Disabled,
        }
    }

    /// Bind the field-encryption key state encrypted members open under at
    /// the response edge. Absent key state is only acceptable for entities
    /// without encrypted fields.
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

    #[cfg(feature = "postgres-test")]
    #[must_use]
    #[doc(hidden)]
    pub fn with_fault_for_test(mut self, fault: RevisionReadFaultPoint) -> Self {
        self.fault = RevisionReadFaultControl::At(fault);
        self
    }

    async fn execute(
        &self,
        request: RevisionReadRequest,
    ) -> Result<RevisionReadResult, ReadServiceError> {
        if !profile_is_keyed(self.audit.profile()) {
            return Err(ReadServiceError::Unavailable);
        }
        let client = self
            .pool
            .get()
            .await
            .map_err(|_| ReadServiceError::Unavailable)?;
        let claims = strict_claim_context(&self.registry, &request.context, &request.entity_id)?;
        let plan = match RevisionReadPlan::from_request(&self.registry, &request) {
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
                        target_record: Some(&request.record_id),
                        refusal_reason: None,
                        correlation: &request.correlation,
                    },
                )
                .await
                .map_err(|_| ReadServiceError::Unavailable)?;
                return Ok(RevisionReadResult::missing());
            }
        };

        let _attempt = begin_pre_io_audit(
            &self.audit,
            &self.expected,
            &claims,
            PreIoAudit {
                kind: PreIoAuditKind::Attempt,
                method: request.method,
                operation_id: &request.operation_id,
                target_record: Some(&request.record_id),
                refusal_reason: None,
                correlation: &request.correlation,
            },
        )
        .await
        .map_err(|_| ReadServiceError::Unavailable)?;

        // A read abandoned at its deadline stops its statement and gives up
        // the session rather than leaving the backend running. The guard is
        // armed only once the read reaches its I/O: a read refused or failed
        // before then hands its idle session back to the pool.
        let mut session = QueryCancellationGuard::new(self.pool.clone(), client);
        let materialized = self
            .read_rows(session.client(), &request, &claims, &plan)
            .await;
        session.disarm();
        // The Proposal link check below takes its own pooled session, so the
        // record session goes back to the pool first. Holding both at once
        // would exhaust a small pool and deadlock concurrent reads.
        drop(session);
        let materialized = match materialized {
            Ok(materialized) => materialized,
            Err(error) => {
                return Err(self.refused(&claims, &request, &plan, error).await);
            }
        };
        // One deadline bounds every Proposal link check of this read, however
        // many distinct Proposals the page names.
        let link_deadline = request
            .proposal_links
            .as_ref()
            .map(|access| tokio::time::Instant::now() + access.mutations.proposal_link_budget());
        let materialized = match resolve_proposal_links(&request, link_deadline, materialized).await
        {
            Ok(materialized) => materialized,
            Err(error) => return Err(self.refused(&claims, &request, &plan, error).await),
        };
        let held = match RevisionReadResult::from_rows(
            &self.registry,
            &plan.entity,
            request.representation,
            plan.kind,
            materialized,
        ) {
            Ok(held) => held,
            Err(error) => return Err(self.refused(&claims, &request, &plan, error).await),
        };
        self.fault
            .fail_at(RevisionReadFaultPoint::BeforeTerminalAudit)?;
        let outcome = if held.result_count == 0 {
            TerminalAuditOutcome::Empty
        } else {
            TerminalAuditOutcome::Returned
        };
        self.record_terminal(
            &claims,
            &request,
            &plan,
            outcome,
            held.result_count,
            held.response.as_ref().map_or(&[], HeldReadResponse::body),
        )
        .await
        .map_err(|_| ReadServiceError::Unavailable)?;
        Ok(held)
    }

    /// Record the Refused terminal of a read that failed after its attempt.
    /// Log a missing terminal and leave the attempt to write an unfinished response.
    async fn refused(
        &self,
        claims: &ClaimContext,
        request: &RevisionReadRequest,
        plan: &RevisionReadPlan,
        error: ReadServiceError,
    ) -> ReadServiceError {
        if self
            .record_terminal(claims, request, plan, TerminalAuditOutcome::Refused, 0, &[])
            .await
            .is_err()
        {
            tracing::error!("the refused revision read's terminal audit entry was not recorded");
            return super::read::unaudited_read_error(claims, error);
        }
        error
    }

    async fn read_rows(
        &self,
        client: &mut deadpool_postgres::Client,
        request: &RevisionReadRequest,
        claims: &ClaimContext,
        plan: &RevisionReadPlan,
    ) -> Result<Vec<RevisionEnvelope>, ReadServiceError> {
        let mut transaction = begin_record_transaction(
            client,
            self.lock_key,
            self.lock_timeout,
            &self.expected,
            claims,
        )
        .await
        .map_err(|_| ReadServiceError::Unavailable)?;
        transaction
            .set_statement_budget(HISTORY_STATEMENT_TIMEOUT)
            .await
            .map_err(|_| ReadServiceError::Unavailable)?;
        if let Some(party) = claims.acting_for() {
            transaction
                .switch_policy_role(
                    crate::generated_ddl::PolicyRoleKind::Record,
                    claims.access_profile(),
                )
                .await
                .map_err(|_| ReadServiceError::Unavailable)?;
            let held = super::verify_record_acting_for_held(
                transaction.transaction(),
                &plan.entity,
                claims.access_profile(),
                party,
            )
            .await
            .map_err(|_| ReadServiceError::Unavailable)?;
            transaction
                .reset_policy_role()
                .await
                .map_err(|_| ReadServiceError::Unavailable)?;
            if !held {
                return Err(ReadServiceError::ActingForNotHeld);
            }
        }
        #[cfg(feature = "postgres-test")]
        if matches!(
            self.fault,
            RevisionReadFaultControl::At(RevisionReadFaultPoint::HistoricalStatementTimeout)
        ) {
            // Outrun the installed budget rather than lowering it, so the
            // refusal proves the budget revision reads actually carry.
            transaction
                .transaction()
                .execute(&super::history_read::outrunning_sleep_statement(), &[])
                .await
                .map_err(|_| ReadServiceError::Unavailable)?;
        }
        let record_id =
            Uuid::parse_str(&request.record_id).map_err(|_| ReadServiceError::Unavailable)?;
        if record_id.to_string() != request.record_id {
            return Err(ReadServiceError::Unavailable);
        }
        let retained_plaintext_fields =
            load_retained_plaintext_fields(transaction.transaction(), &plan.entity.id).await?;
        let mut descriptors = BTreeMap::new();
        let disclosure_plan = disclosure_plan(&plan.entity, request.context.selected_profile());
        // Disclosure conditions read the latest retained revision, which holds
        // what the current row holds. A record whose latest revision is
        // missing, erased or matches a `record` or `history` condition answers
        // like a record that does not exist.
        let withheld_fields = if disclosure_plan.is_empty() {
            Some(BTreeSet::new())
        } else {
            match latest_disclosure_state(
                transaction.transaction(),
                &plan.entity,
                &disclosure_plan,
                record_id,
                &retained_plaintext_fields,
                &mut descriptors,
            )
            .await?
            {
                Some(state) if !disclosure_plan.withholds_history(&state).unwrap_or(true) => {
                    Some(state_withheld_fields(&disclosure_plan, &state))
                }
                _ => None,
            }
        };
        let mut rows = match withheld_fields {
            None => Vec::new(),
            Some(withheld_fields) => {
                let disclosure = RevisionDisclosure {
                    plan: disclosure_plan,
                    withheld_fields,
                };
                let has_row_probes = !crate::membership::row_probes(
                    &plan.entity,
                    request.context.selected_profile(),
                )
                .is_empty();
                let (sql, parameters) = revision_sql(
                    request,
                    &plan.entity,
                    record_id,
                    !plan.provenance_fields.is_empty(),
                )?;
                let parameter_refs = parameters
                    .iter()
                    .map(|value| &**value as &(dyn ToSql + Sync))
                    .collect::<Vec<_>>();
                if has_row_probes {
                    transaction
                        .switch_policy_role(
                            crate::generated_ddl::PolicyRoleKind::Record,
                            request.context.selected_profile(),
                        )
                        .await
                        .map_err(|_| ReadServiceError::Unavailable)?;
                }
                let rows = transaction
                    .transaction()
                    .query(&sql, &parameter_refs)
                    .await
                    .map_err(|error| {
                        snapshot_read_error(&error, stored_bytes::Reader::RevisionRead)
                    })?;
                if has_row_probes {
                    transaction
                        .reset_policy_role()
                        .await
                        .map_err(|_| ReadServiceError::Unavailable)?;
                }
                let mut context_visibility = BTreeMap::new();
                revision_rows_from_rows(
                    &mut transaction,
                    &rows,
                    &plan.entity,
                    &request.context,
                    &request.selected_fields,
                    plan.provenance_fields.as_slice(),
                    &disclosure,
                    self.field_encryption.as_deref(),
                    &retained_plaintext_fields,
                    &mut descriptors,
                    &mut context_visibility,
                )
                .await?
            }
        };
        if request.proposal_links.is_some() && !rows.is_empty() {
            attach_proposal_links(
                transaction.transaction(),
                &plan.entity.id,
                record_id,
                &mut rows,
            )
            .await?;
        }
        if !rows.is_empty() {
            crate::subject_access_log::record_reads(
                transaction.transaction(),
                &self.registry,
                self.read_alerts.as_ref(),
                &plan.entity,
                &request.entity_id,
                &request.context,
                std::slice::from_ref(&request.record_id),
                &request.operation_id,
                &self.expected,
                &request.correlation,
                &self.audit,
            )
            .await?;
        }
        transaction
            .commit()
            .await
            .map_err(|_| ReadServiceError::Unavailable)?;
        Ok(rows)
    }

    /// Append the read's `response` entry. The caller releases the result
    /// only after this returns `Ok`.
    #[allow(clippy::too_many_arguments)]
    async fn record_terminal(
        &self,
        claims: &ClaimContext,
        request: &RevisionReadRequest,
        plan: &RevisionReadPlan,
        outcome: TerminalAuditOutcome,
        result_count: usize,
        _exact_response_bytes: &[u8],
    ) -> Result<(), crate::audit::RegistryAuditError> {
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
            .map_err(|_| crate::audit::RegistryAuditError::InvalidContext)?;
        let record_reference = key_hasher
            .audit_reference_hash(
                "breg-record-v1",
                &self.expected.activation_id,
                &request.record_id,
            )
            .map_err(|_| crate::audit::RegistryAuditError::InvalidContext)?;
        let field_set_reference = field_set_reference(
            self.audit.profile(),
            &self.expected.activation_id,
            &request.selected_fields,
        )?;
        let row_boundary_reference =
            row_boundary_reference(self.audit.profile(), &self.expected.activation_id, claims)?;
        let entry = read_terminal_entry(
            self.audit.profile(),
            ReadTerminalAudit {
                terminal: TerminalAudit {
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
                    record_reference: Some(record_reference),
                    // Revision values are intentionally absent from revision-read audit.
                    record_revision: None,
                    result_count: Some(result_count),
                    field_set_reference: Some(field_set_reference),
                    acting_for: claims.acting_for(),
                    memberships: Vec::new(),
                    hierarchy_move: None,
                    correlation: request.correlation.clone(),
                },
                query_reference: None,
                row_boundary_reference: Some(row_boundary_reference),
            },
        )?;
        self.audit.append(entry).await
    }
}

impl RevisionReadService for PostgresRevisionReadService {
    fn detail(
        &self,
        request: RevisionReadRequest,
    ) -> ServiceFuture<'_, Result<Option<HeldReadResponse>, ReadServiceError>> {
        Box::pin(async move { Ok(self.execute(request).await?.response) })
    }

    fn list(
        &self,
        request: RevisionReadRequest,
    ) -> ServiceFuture<'_, Result<Option<HeldReadResponse>, ReadServiceError>> {
        Box::pin(async move { Ok(self.execute(request).await?.response) })
    }

    fn refusal(
        &self,
        request: crate::api::RevisionReadRefusal,
    ) -> ServiceFuture<'_, Result<(), ReadServiceError>> {
        Box::pin(async move {
            crate::audit::record_read_refusal_audit(&self.audit, &self.expected, request)
                .await
                .map_err(|_| ReadServiceError::Unavailable)
        })
    }
}

struct RevisionReadPlan {
    kind: CompiledRevisionKind,
    entity: CompiledEntity,
    provenance_fields: Vec<ProvenanceFieldSource>,
}

impl RevisionReadPlan {
    fn from_request(
        registry: &CompiledRegistry,
        request: &RevisionReadRequest,
    ) -> Result<Self, ()> {
        let route = registry
            .routes()
            .routes
            .iter()
            .find(|route| route.id == request.operation_id)
            .ok_or(())?;
        let entity = registry.entities().get(&request.entity_id).ok_or(())?;
        let profile = entity
            .access_profiles
            .get(request.context.selected_profile())
            .ok_or(())?;
        let kind = route.revision_kind.ok_or(())?;
        let expected_maximum = match kind {
            CompiledRevisionKind::List => usize::from(MAX_REVISION_HISTORY_RECORDS),
            CompiledRevisionKind::Detail => 1,
        };
        if route.operation != Operation::Revisions
            || route.method != HttpMethod::Get
            || route.entity_id != request.entity_id
            || route.maximum_records.map(usize::from) != Some(expected_maximum)
            || request.maximum_records != expected_maximum
            || matches!(kind, CompiledRevisionKind::List) != request.revision.is_none()
            || request.revision.is_some_and(|revision| revision <= 0)
            || !profile.revision_access
            || !profile.operations.contains(&Operation::Revisions)
            || !route
                .access_profiles
                .iter()
                .any(|candidate| candidate == request.context.selected_profile())
            || !request.selected_fields.is_subset(&profile.readable_fields)
            || request
                .selected_fields
                .iter()
                .any(|field| !entity.fields.contains_key(field))
        {
            return Err(());
        }
        Ok(Self {
            kind,
            entity: entity.clone(),
            provenance_fields: profile.provenance_fields.clone(),
        })
    }
}

fn revision_sql(
    request: &RevisionReadRequest,
    entity: &CompiledEntity,
    record_id: Uuid,
    include_commit_context: bool,
) -> Result<(String, Vec<Box<dyn ToSql + Sync + Send>>), ReadServiceError> {
    let mut parameters: Vec<Box<dyn ToSql + Sync + Send>> =
        vec![Box::new(request.entity_id.clone()), Box::new(record_id)];
    let mut predicates = vec![
        "entity_id = $1::text".to_owned(),
        "record_id = $2::uuid".to_owned(),
        // Erased payloads remain represented by protected request provenance,
        // never by a fabricated canonical snapshot in the revision API.
        "snapshot IS NOT NULL".to_owned(),
        "erased_at IS NULL".to_owned(),
    ];
    if let Some(revision) = request.revision {
        parameters.push(Box::new(revision));
        predicates.push(format!("record_revision = ${}::bigint", parameters.len()));
    }
    for boundary in request.context.row_boundaries() {
        let field_type = if boundary.field() == entity.canonical_id.id {
            &entity.canonical_id.field_type
        } else {
            &entity
                .fields
                .get(boundary.field())
                .ok_or(ReadServiceError::Unavailable)?
                .field_type
        };
        let snapshot_value = if boundary.field() == entity.canonical_id.id {
            "to_jsonb(record_id::text)".to_owned()
        } else {
            parameters.push(Box::new(boundary.field().to_owned()));
            let key_parameter = parameters.len();
            snapshot_boundary_expression(key_parameter)
        };
        let mut values = Vec::new();
        for value in boundary.values() {
            let canonical = canonical_boundary_value(value, field_type)?;
            parameters.push(Box::new(canonical));
            values.push(format!("${}::text::jsonb", parameters.len()));
        }
        if values.is_empty() {
            return Err(ReadServiceError::Unavailable);
        }
        match boundary.operator() {
            ApiRowBoundaryOperator::Equals if values.len() == 1 => {
                predicates.push(format!("{snapshot_value} = {}", values[0]));
            }
            ApiRowBoundaryOperator::In => {
                predicates.push(format!("{snapshot_value} IN ({})", values.join(", ")));
            }
            ApiRowBoundaryOperator::Equals => return Err(ReadServiceError::Unavailable),
        }
    }
    for probe in crate::membership::row_probes(entity, request.context.selected_profile()) {
        let expr = probe.sql_for(|field_id| {
            if field_id == entity.canonical_id.id {
                "record_id".to_owned()
            } else {
                parameters.push(Box::new(field_id.to_owned()));
                format!(
                    "(convert_from(snapshot, 'UTF8')::jsonb ->> ${}::text)::uuid",
                    parameters.len()
                )
            }
        });
        predicates.push(expr);
    }
    let limit =
        i64::try_from(request.maximum_records).map_err(|_| ReadServiceError::Unavailable)?;
    parameters.push(Box::new(limit));
    let limit_parameter = parameters.len();
    let context_select = if include_commit_context {
        ", member.commit_position, commit.change_context"
    } else {
        ""
    };
    let context_join = if include_commit_context {
        "LEFT JOIN registry_internal.registry_revision_commit_members AS member
             USING (entity_id, record_id, record_revision)
         LEFT JOIN registry_internal.registry_revision_commits AS commit
             USING (commit_position)"
    } else {
        ""
    };
    Ok((
        format!(
            "SELECT revision.record_id, revision.record_revision, revision.predecessor_revision,
                    revision.record_lifecycle, revision.package_revision, revision.operation_id,
                    revision.mutation_kind, revision.principal_reference,
                    revision.request_reference, revision.snapshot, revision.created_at{context_select}
               FROM registry_internal.registry_revisions AS revision
               {context_join}
              WHERE {}
              ORDER BY record_revision DESC
              LIMIT ${limit_parameter}::bigint",
            predicates.join(" AND ")
        ),
        parameters,
    ))
}

/// Read one authorizing field out of the stored snapshot. The snapshot is read
/// as JSON here, so a row the reader will not accept refuses the read as
/// unreadable stored bytes.
fn snapshot_boundary_expression(key_parameter: usize) -> String {
    format!("(convert_from(snapshot, 'UTF8')::jsonb -> ${key_parameter}::text)")
}

async fn descriptor_for_package<'a>(
    transaction: &tokio_postgres::Transaction<'_>,
    descriptors: &'a mut BTreeMap<String, HistorySchemaDescriptor>,
    package_revision: &str,
) -> Result<&'a HistorySchemaDescriptor, ReadServiceError> {
    if !descriptors.contains_key(package_revision) {
        let descriptor = load_history_schema_descriptor(transaction, package_revision).await?;
        descriptors.insert(package_revision.to_owned(), descriptor);
    }
    descriptors
        .get(package_revision)
        .ok_or(ReadServiceError::Unavailable)
}

async fn load_history_schema_descriptor(
    transaction: &tokio_postgres::Transaction<'_>,
    package_revision: &str,
) -> Result<HistorySchemaDescriptor, ReadServiceError> {
    history_store::load_descriptor(transaction, package_revision)
        .await
        .map_err(history_store_error)
}

fn history_store_error(_: HistoryStoreError) -> ReadServiceError {
    ReadServiceError::Unavailable
}

fn history_schema_error(_: HistorySchemaError) -> ReadServiceError {
    ReadServiceError::Unavailable
}

fn canonical_boundary_value(
    value: &str,
    field_type: &FieldTypeSource,
) -> Result<String, ReadServiceError> {
    validate_field_value(value, field_type).map_err(|_| ReadServiceError::Unavailable)?;
    let value = match field_type {
        FieldTypeSource::Boolean => Value::Bool(value == "true"),
        FieldTypeSource::Int64 => json!(value
            .parse::<i64>()
            .map_err(|_| ReadServiceError::Unavailable)?),
        FieldTypeSource::String { .. }
        | FieldTypeSource::Text { .. }
        | FieldTypeSource::Decimal { .. }
        | FieldTypeSource::Date
        | FieldTypeSource::Timestamp
        | FieldTypeSource::Uuid
        | FieldTypeSource::Reference { .. }
        | FieldTypeSource::VocabularyCode { .. } => Value::String(value.to_owned()),
        FieldTypeSource::Crs84Point { .. }
        | FieldTypeSource::Crs84Polygon { .. }
        | FieldTypeSource::Structured { .. } => {
            return Err(ReadServiceError::Unavailable);
        }
    };
    let bytes = canonicalize_json(&value).map_err(|_| ReadServiceError::Unavailable)?;
    String::from_utf8(bytes).map_err(|_| ReadServiceError::Unavailable)
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RevisionEnvelope {
    id: String,
    revision: u64,
    predecessor_revision: Option<u64>,
    lifecycle: String,
    package_revision: String,
    operation_id: String,
    mutation_kind: String,
    created_at: String,
    actor_reference: String,
    request_reference: String,
    data: Map<String, Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    change_context: Option<Map<String, Value>>,
    /// The Proposal submission that wrote this revision. Present only after
    /// the caller's Proposal read authority admitted it.
    #[serde(skip_serializing)]
    proposal: Option<ProposalLink>,
}

/// The stored link from a revision to the Proposal submission that wrote it.
#[derive(Clone)]
struct ProposalLink {
    action_id: String,
    proposal_id: Uuid,
    submission_version: i64,
}

impl ProposalLink {
    fn member(&self) -> Value {
        json!({
            "actionId": self.action_id,
            "proposalId": self.proposal_id.to_string(),
            "submissionVersion": self.submission_version,
        })
    }
}

impl RevisionEnvelope {
    fn into_record_member(self) -> Result<Value, ReadServiceError> {
        let mut extensions = Map::from_iter([
            (
                "predecessorRevision".to_owned(),
                self.predecessor_revision
                    .map_or(Value::Null, |value| json!(value)),
            ),
            ("lifecycle".to_owned(), Value::String(self.lifecycle)),
            (
                "packageRevision".to_owned(),
                Value::String(self.package_revision),
            ),
            (
                "operationIdentifier".to_owned(),
                Value::String(self.operation_id),
            ),
            ("mutationKind".to_owned(), Value::String(self.mutation_kind)),
            ("createdAt".to_owned(), Value::String(self.created_at)),
            (
                "actorReference".to_owned(),
                Value::String(self.actor_reference),
            ),
            (
                "requestReference".to_owned(),
                Value::String(self.request_reference),
            ),
        ]);
        if let Some(change_context) = self.change_context {
            extensions.insert("changeContext".to_owned(), Value::Object(change_context));
        }
        if let Some(link) = &self.proposal {
            extensions.insert("proposal".to_owned(), link.member());
        }
        record_profile::record_member(self.id, self.revision.to_string(), self.data, extensions)
            .map_err(|_| ReadServiceError::Unavailable)
    }
}

/// Attach the stored Proposal link of each revision that has one. The link is
/// not yet disclosed: [`resolve_proposal_links`] keeps it only for a caller
/// who may read the Proposal.
async fn attach_proposal_links(
    transaction: &tokio_postgres::Transaction<'_>,
    entity_id: &str,
    record_id: Uuid,
    envelopes: &mut [RevisionEnvelope],
) -> Result<(), ReadServiceError> {
    let revisions = envelopes
        .iter()
        .map(|envelope| i64::try_from(envelope.revision).map_err(|_| ReadServiceError::Unavailable))
        .collect::<Result<Vec<_>, _>>()?;
    let rows = transaction
        .query(
            "SELECT target_revision, action_id, proposal_id, submission_version
               FROM registry_internal.registry_proposal_results
              WHERE target_entity_id = $1 AND target_record_id = $2
                AND target_revision = ANY($3)
              ORDER BY target_revision, action_id, proposal_id, submission_version",
            &[&entity_id, &record_id, &revisions],
        )
        .await
        .map_err(|_| ReadServiceError::Unavailable)?;
    for row in rows {
        let revision =
            u64::try_from(row.get::<_, i64>(0)).map_err(|_| ReadServiceError::Unavailable)?;
        if let Some(envelope) = envelopes
            .iter_mut()
            .find(|envelope| envelope.revision == revision)
        {
            envelope.proposal = Some(ProposalLink {
                action_id: row.get(1),
                proposal_id: row.get(2),
                submission_version: row.get(3),
            });
        }
    }
    Ok(())
}

/// Drop each Proposal link the caller could not read the Proposal of. The
/// check is the Proposal read's own authorization, applied once per Proposal.
/// A caller with no Proposal read authority for an Action sees no link to it.
/// Every check runs under the read's one `deadline`, which is present when
/// the request carries Proposal link access.
async fn resolve_proposal_links(
    request: &RevisionReadRequest,
    deadline: Option<tokio::time::Instant>,
    mut envelopes: Vec<RevisionEnvelope>,
) -> Result<Vec<RevisionEnvelope>, ReadServiceError> {
    let mut decided: BTreeMap<(String, Uuid), bool> = BTreeMap::new();
    for envelope in &mut envelopes {
        let Some(link) = envelope.proposal.as_ref() else {
            continue;
        };
        let key = (link.action_id.clone(), link.proposal_id);
        let readable = match decided.get(&key) {
            Some(readable) => *readable,
            None => {
                let readable = match request.proposal_links.as_ref().zip(deadline).and_then(
                    |(access, deadline)| {
                        access
                            .authorities
                            .get(&link.action_id)
                            .map(|authority| (&access.mutations, authority, deadline))
                    },
                ) {
                    Some((mutations, authority, deadline)) => mutations
                        .proposal_link_readable(link.proposal_id, authority, deadline)
                        .await
                        .map_err(|_| ReadServiceError::Unavailable)?,
                    None => false,
                };
                decided.insert(key, readable);
                readable
            }
        };
        if !readable {
            envelope.proposal = None;
        }
    }
    Ok(envelopes)
}

#[allow(clippy::too_many_arguments)] // Authority, projection and retained-schema caches stay separate.
async fn revision_rows_from_rows(
    guarded: &mut super::GuardedTransaction<'_>,
    rows: &[tokio_postgres::Row],
    entity: &CompiledEntity,
    context: &AuthorizedRequestContext,
    selected_fields: &BTreeSet<String>,
    provenance_fields: &[ProvenanceFieldSource],
    disclosure: &RevisionDisclosure<'_>,
    field_encryption: Option<&FieldEncryptionService>,
    retained_plaintext_fields: &BTreeSet<String>,
    descriptors: &mut BTreeMap<String, HistorySchemaDescriptor>,
    context_visibility: &mut BTreeMap<i64, bool>,
) -> Result<Vec<RevisionEnvelope>, ReadServiceError> {
    let mut materialized = Vec::with_capacity(rows.len());
    for row in rows {
        if let Some(revision) = revision_from_row(
            guarded,
            row,
            entity,
            context,
            selected_fields,
            provenance_fields,
            disclosure,
            field_encryption,
            retained_plaintext_fields,
            descriptors,
            context_visibility,
        )
        .await?
        {
            materialized.push(revision);
        }
    }
    Ok(materialized)
}

#[allow(clippy::too_many_arguments)]
async fn revision_from_row(
    guarded: &mut super::GuardedTransaction<'_>,
    row: &tokio_postgres::Row,
    entity: &CompiledEntity,
    context: &AuthorizedRequestContext,
    selected_fields: &BTreeSet<String>,
    provenance_fields: &[ProvenanceFieldSource],
    disclosure: &RevisionDisclosure<'_>,
    field_encryption: Option<&FieldEncryptionService>,
    retained_plaintext_fields: &BTreeSet<String>,
    descriptors: &mut BTreeMap<String, HistorySchemaDescriptor>,
    context_visibility: &mut BTreeMap<i64, bool>,
) -> Result<Option<RevisionEnvelope>, ReadServiceError> {
    let record_id = row
        .try_get::<_, Uuid>(0)
        .map_err(|_| ReadServiceError::Unavailable)?;
    let revision = row
        .try_get::<_, i64>(1)
        .map_err(|_| ReadServiceError::Unavailable)?;
    let predecessor = row
        .try_get::<_, Option<i64>>(2)
        .map_err(|_| ReadServiceError::Unavailable)?;
    let lifecycle = bounded_text(row, 3)?;
    let package_revision = bounded_text(row, 4)?;
    let operation_id = bounded_text(row, 5)?;
    let mutation_kind = bounded_text(row, 6)?;
    let actor_reference = bounded_text(row, 7)?;
    let request_reference = bounded_text(row, 8)?;
    let snapshot = row
        .try_get::<_, Vec<u8>>(9)
        .map_err(|_| ReadServiceError::Unavailable)?;
    let created_at = row
        .try_get::<_, SystemTime>(10)
        .map_err(|_| ReadServiceError::Unavailable)?;
    if revision <= 0
        || predecessor.is_some_and(|value| value <= 0 || value >= revision)
        || !matches!(lifecycle.as_str(), "active" | "tombstoned")
        || snapshot.is_empty()
        || snapshot.len() > MAX_HISTORY_SNAPSHOT_BYTES
        || !valid_revision_provenance(
            entity,
            &operation_id,
            &mutation_kind,
            &actor_reference,
            &request_reference,
        )
    {
        return Err(ReadServiceError::Unavailable);
    }
    let descriptor = descriptor_for_package(guarded.transaction(), descriptors, &package_revision)
        .await?
        .clone();
    let mut row_authorization_fields = context
        .row_boundaries()
        .iter()
        .map(|boundary| boundary.field().to_owned())
        .collect::<Vec<_>>();
    row_authorization_fields.extend(crate::membership::fields(
        entity,
        context.selected_profile(),
    ));
    let required_fields = HistorySchemaDescriptor::required_history_fields(
        selected_fields,
        row_authorization_fields.iter(),
        std::iter::empty::<&String>(),
    );
    let authorizing_fields = row_authorization_fields.iter().cloned().collect();
    let compatibility = descriptor
        .compatibility_for_fields_allowing_retained_plaintext(
            entity,
            &required_fields,
            &authorizing_fields,
            retained_plaintext_fields,
        )
        .map_err(history_schema_error)?;
    let decoded = descriptor
        .decode_snapshot_for_fields(&compatibility, &snapshot, Some(&record_id.to_string()))
        .map_err(history_schema_error)?;
    if !row_authorized(&decoded, context, entity)?
        || !row_probes_authorized(guarded, &decoded, context, entity).await?
    {
        return Ok(None);
    }
    let mut data = Map::new();
    for field_id in selected_fields
        .iter()
        .filter(|field| !disclosure.withheld_fields.contains(*field))
    {
        let field = compatibility
            .fields
            .get(field_id)
            .ok_or(ReadServiceError::Unavailable)?;
        let value = decoded
            .by_field_id
            .get(field_id)
            .ok_or(ReadServiceError::Unavailable)?;
        data.insert(field.active_api_name.clone(), value.clone());
    }
    // Open at the response edge while this exact revision's hash-bound
    // descriptor compatibility is still available. User JSON shape never
    // selects plaintext versus envelope handling.
    open_history_row_members(
        entity,
        &record_id.to_string(),
        &mut data,
        field_encryption,
        &compatibility,
    )?;
    // A withheld member reads as null, like a member the record never set.
    for field_id in selected_fields
        .iter()
        .filter(|field| disclosure.withheld_fields.contains(*field))
    {
        let field = compatibility
            .fields
            .get(field_id)
            .ok_or(ReadServiceError::Unavailable)?;
        data.insert(field.active_api_name.clone(), Value::Null);
    }
    let change_context = revision_change_context(
        guarded,
        row,
        entity,
        context,
        provenance_fields,
        disclosure,
        retained_plaintext_fields,
        descriptors,
        context_visibility,
    )
    .await?;
    let revision = u64::try_from(revision).map_err(|_| ReadServiceError::Unavailable)?;
    let predecessor_revision = predecessor
        .map(u64::try_from)
        .transpose()
        .map_err(|_| ReadServiceError::Unavailable)?;
    let created_at = OffsetDateTime::from(created_at)
        .format(&Rfc3339)
        .map_err(|_| ReadServiceError::Unavailable)?;
    Ok(Some(RevisionEnvelope {
        id: record_id.to_string(),
        revision,
        predecessor_revision,
        lifecycle,
        package_revision,
        operation_id,
        mutation_kind,
        created_at,
        actor_reference,
        request_reference,
        data,
        change_context,
        proposal: None,
    }))
}

async fn row_probes_authorized(
    guarded: &mut super::GuardedTransaction<'_>,
    decoded: &DecodedHistorySnapshot,
    context: &AuthorizedRequestContext,
    entity: &CompiledEntity,
) -> Result<bool, ReadServiceError> {
    let probes = crate::membership::row_probes(entity, context.selected_profile());
    if probes.is_empty() {
        return Ok(true);
    }
    guarded
        .switch_policy_role(
            crate::generated_ddl::PolicyRoleKind::Record,
            context.selected_profile(),
        )
        .await
        .map_err(|_| ReadServiceError::Unavailable)?;
    let authorized = async {
        for probe in probes {
            let mut matched = false;
            for field_id in &probe.fields {
                let Some(value) = decoded.by_field_id.get(field_id).and_then(Value::as_str) else {
                    continue;
                };
                let key = Uuid::parse_str(value).map_err(|_| ReadServiceError::Unavailable)?;
                let row = guarded
                    .transaction()
                    .query_one(&format!("SELECT {}", probe.sql("$1::uuid")), &[&key])
                    .await
                    .map_err(|_| ReadServiceError::Unavailable)?;
                if row.get::<_, bool>(0) {
                    matched = true;
                    break;
                }
            }
            if !matched {
                return Ok(false);
            }
        }
        Ok(true)
    }
    .await;
    guarded
        .leave_policy_role(authorized, ReadServiceError::Unavailable)
        .await
}

fn row_authorized(
    decoded: &DecodedHistorySnapshot,
    context: &AuthorizedRequestContext,
    entity: &CompiledEntity,
) -> Result<bool, ReadServiceError> {
    for boundary in context.row_boundaries() {
        let field_type = if boundary.field() == entity.canonical_id.id {
            &entity.canonical_id.field_type
        } else {
            &entity
                .fields
                .get(boundary.field())
                .ok_or(ReadServiceError::Unavailable)?
                .field_type
        };
        let value = decoded
            .by_field_id
            .get(boundary.field())
            .ok_or(ReadServiceError::Unavailable)?;
        let actual = canonicalize_json(value).map_err(|_| ReadServiceError::Unavailable)?;
        let actual = String::from_utf8(actual).map_err(|_| ReadServiceError::Unavailable)?;
        let expected = boundary
            .values()
            .iter()
            .map(|value| canonical_boundary_value(value, field_type))
            .collect::<Result<BTreeSet<_>, _>>()?;
        if expected.is_empty() {
            return Err(ReadServiceError::Unavailable);
        }
        let matched = match boundary.operator() {
            ApiRowBoundaryOperator::Equals if expected.len() == 1 => expected.contains(&actual),
            ApiRowBoundaryOperator::In => expected.contains(&actual),
            ApiRowBoundaryOperator::Equals => return Err(ReadServiceError::Unavailable),
        };
        if !matched {
            return Ok(false);
        }
    }
    Ok(true)
}

#[allow(clippy::too_many_arguments)] // The row, its schema descriptors, and the flip boundary travel together.
async fn revision_change_context(
    guarded: &mut super::GuardedTransaction<'_>,
    row: &tokio_postgres::Row,
    entity: &CompiledEntity,
    context: &AuthorizedRequestContext,
    provenance_fields: &[ProvenanceFieldSource],
    disclosure: &RevisionDisclosure<'_>,
    retained_plaintext_fields: &BTreeSet<String>,
    descriptors: &mut BTreeMap<String, HistorySchemaDescriptor>,
    context_visibility: &mut BTreeMap<i64, bool>,
) -> Result<Option<Map<String, Value>>, ReadServiceError> {
    if provenance_fields.is_empty() {
        return Ok(None);
    }
    let Some(commit_position) = row
        .try_get::<_, Option<i64>>(11)
        .map_err(|_| ReadServiceError::Unavailable)?
    else {
        return Ok(None);
    };
    if commit_position < 0 {
        return Err(ReadServiceError::Unavailable);
    }
    let Some(change_context) = row
        .try_get::<_, Option<Vec<u8>>>(12)
        .map_err(|_| ReadServiceError::Unavailable)?
    else {
        return Ok(None);
    };
    let visible = if let Some(visible) = context_visibility.get(&commit_position) {
        *visible
    } else {
        let visible = commit_context_visible(
            guarded,
            entity,
            context,
            &disclosure.plan,
            commit_position,
            retained_plaintext_fields,
            descriptors,
        )
        .await?;
        context_visibility.insert(commit_position, visible);
        visible
    };
    if !visible {
        return Ok(None);
    }
    project_change_context(&change_context, provenance_fields)
}

async fn commit_context_visible(
    guarded: &mut super::GuardedTransaction<'_>,
    entity: &CompiledEntity,
    context: &AuthorizedRequestContext,
    disclosure: &DisclosurePlan<'_>,
    commit_position: i64,
    retained_plaintext_fields: &BTreeSet<String>,
    descriptors: &mut BTreeMap<String, HistorySchemaDescriptor>,
) -> Result<bool, ReadServiceError> {
    let rows = guarded
        .transaction()
        .query(
            "SELECT revisions.entity_id, revisions.record_id, revisions.package_revision,
                    revisions.snapshot
               FROM registry_internal.registry_revision_commit_members AS member
               JOIN registry_internal.registry_revisions AS revisions
                 USING (entity_id, record_id, record_revision)
              WHERE member.commit_position = $1::bigint
              ORDER BY member.member_index ASC",
            &[&commit_position],
        )
        .await
        .map_err(|_| ReadServiceError::Unavailable)?;
    if rows.is_empty() {
        return Ok(false);
    }
    for row in rows {
        let member_entity_id = row
            .try_get::<_, String>(0)
            .map_err(|_| ReadServiceError::Unavailable)?;
        if member_entity_id != entity.id {
            return Ok(false);
        }
        let member_record_id = row
            .try_get::<_, Uuid>(1)
            .map_err(|_| ReadServiceError::Unavailable)?;
        // A commit shares one change context across its records. A record the
        // profile cannot see the history of must not lend its context to a
        // record it can.
        if !disclosure.is_empty() {
            let withheld = match latest_disclosure_state(
                guarded.transaction(),
                entity,
                disclosure,
                member_record_id,
                retained_plaintext_fields,
                descriptors,
            )
            .await
            {
                Ok(Some(state)) => disclosure.withholds_history(&state).unwrap_or(true),
                Ok(None) | Err(_) => true,
            };
            if withheld {
                return Ok(false);
            }
        }
        let package_revision = row
            .try_get::<_, String>(2)
            .map_err(|_| ReadServiceError::Unavailable)?;
        let snapshot = row
            .try_get::<_, Vec<u8>>(3)
            .map_err(|_| ReadServiceError::Unavailable)?;
        let descriptor =
            match descriptor_for_package(guarded.transaction(), descriptors, &package_revision)
                .await
            {
                Ok(descriptor) => descriptor.clone(),
                Err(_) => return Ok(false),
            };
        let mut row_authorization_fields = context
            .row_boundaries()
            .iter()
            .map(|boundary| boundary.field().to_owned())
            .collect::<Vec<_>>();
        row_authorization_fields.extend(crate::membership::fields(
            entity,
            context.selected_profile(),
        ));
        let required_fields = HistorySchemaDescriptor::required_history_fields(
            std::iter::empty::<&String>(),
            row_authorization_fields.iter(),
            std::iter::empty::<&String>(),
        );
        let authorizing_fields = row_authorization_fields.iter().cloned().collect();
        let compatibility = match descriptor.compatibility_for_fields_allowing_retained_plaintext(
            entity,
            &required_fields,
            &authorizing_fields,
            retained_plaintext_fields,
        ) {
            Ok(compatibility) => compatibility,
            Err(_) => return Ok(false),
        };
        let decoded = match descriptor.decode_snapshot_for_fields(
            &compatibility,
            &snapshot,
            Some(&member_record_id.to_string()),
        ) {
            Ok(decoded) => decoded,
            Err(_) => return Ok(false),
        };
        if !row_authorized(&decoded, context, entity)?
            || !row_probes_authorized(guarded, &decoded, context, entity).await?
        {
            return Ok(false);
        }
    }
    Ok(true)
}

/// The disclosure plan of a revision read and the fields it omits from every
/// revision, both decided from the latest state of the record.
struct RevisionDisclosure<'a> {
    plan: DisclosurePlan<'a>,
    withheld_fields: BTreeSet<String>,
}

/// The fields a disclosure condition of `plan` tests, as the latest retained
/// revision of `record_id` holds them. `None` when the record has no revision
/// or its latest snapshot was erased, which callers treat as withheld.
async fn latest_disclosure_state(
    transaction: &tokio_postgres::Transaction<'_>,
    entity: &CompiledEntity,
    plan: &DisclosurePlan<'_>,
    record_id: Uuid,
    retained_plaintext_fields: &BTreeSet<String>,
    descriptors: &mut BTreeMap<String, HistorySchemaDescriptor>,
) -> Result<Option<Map<String, Value>>, ReadServiceError> {
    let Some(row) = transaction
        .query_opt(
            "SELECT package_revision, snapshot
               FROM registry_internal.registry_revisions
              WHERE entity_id = $1::text AND record_id = $2::uuid
              ORDER BY record_revision DESC
              LIMIT 1",
            &[&entity.id, &record_id],
        )
        .await
        .map_err(|error| snapshot_read_error(&error, stored_bytes::Reader::RevisionRead))?
    else {
        return Ok(None);
    };
    let package_revision = bounded_text(&row, 0)?;
    let Some(snapshot) = row
        .try_get::<_, Option<Vec<u8>>>(1)
        .map_err(|_| ReadServiceError::Unavailable)?
    else {
        return Ok(None);
    };
    let descriptor = descriptor_for_package(transaction, descriptors, &package_revision)
        .await?
        .clone();
    let when_fields = disclosure_when_fields(plan);
    let required_fields = HistorySchemaDescriptor::required_history_fields(
        std::iter::empty::<&String>(),
        when_fields.iter(),
        std::iter::empty::<&String>(),
    );
    let compatibility = descriptor
        .compatibility_for_fields_allowing_retained_plaintext(
            entity,
            &required_fields,
            &when_fields,
            retained_plaintext_fields,
        )
        .map_err(history_schema_error)?;
    let decoded = descriptor
        .decode_snapshot_for_fields(&compatibility, &snapshot, Some(&record_id.to_string()))
        .map_err(history_schema_error)?;
    Ok(Some(decoded.by_field_id))
}

fn project_change_context(
    bytes: &[u8],
    provenance_fields: &[ProvenanceFieldSource],
) -> Result<Option<Map<String, Value>>, ReadServiceError> {
    let value = parse_json_strict(bytes).map_err(|_| ReadServiceError::Unavailable)?;
    let canonical = canonicalize_json(&value).map_err(|_| ReadServiceError::Unavailable)?;
    if canonical != bytes {
        return Err(ReadServiceError::Unavailable);
    }
    ChangeContext::parse_stored_json(&value).map_err(|_| ReadServiceError::Unavailable)?;
    let source = value.as_object().ok_or(ReadServiceError::Unavailable)?;
    let mut projected = Map::new();
    for field in provenance_fields {
        let key = match field {
            ProvenanceFieldSource::Kind => "kind",
            ProvenanceFieldSource::ReasonCode => "reasonCode",
            ProvenanceFieldSource::ReasonText => "reasonText",
            ProvenanceFieldSource::SourceReferences => "sourceReferences",
            ProvenanceFieldSource::ActingFor => "actingFor",
        };
        let Some(value) = source.get(key) else {
            continue;
        };
        match (field, value) {
            (
                ProvenanceFieldSource::Kind
                | ProvenanceFieldSource::ReasonCode
                | ProvenanceFieldSource::ReasonText
                | ProvenanceFieldSource::ActingFor,
                Value::String(_),
            )
            | (ProvenanceFieldSource::SourceReferences, Value::Array(_)) => {
                projected.insert(key.to_owned(), value.clone());
            }
            _ => return Err(ReadServiceError::Unavailable),
        }
    }
    Ok((!projected.is_empty()).then_some(projected))
}

fn bounded_text(row: &tokio_postgres::Row, index: usize) -> Result<String, ReadServiceError> {
    let value = row
        .try_get::<_, String>(index)
        .map_err(|_| ReadServiceError::Unavailable)?;
    if value.is_empty()
        || value.len() > MAX_JOURNAL_TEXT_BYTES
        || value.chars().any(char::is_control)
    {
        return Err(ReadServiceError::Unavailable);
    }
    Ok(value)
}

fn valid_revision_provenance(
    entity: &CompiledEntity,
    operation_id: &str,
    mutation_kind: &str,
    actor_reference: &str,
    request_reference: &str,
) -> bool {
    match mutation_kind {
        "create" | "patch" | "tombstone" => {
            operation_id == format!("records.{}.{}", entity.id, mutation_kind)
                && valid_hmac_reference(actor_reference)
                && valid_hmac_reference(request_reference)
        }
        "migration" => {
            actor_reference == HISTORY_MIGRATION_SYSTEM_ORIGIN
                && operation_id == request_reference
                && valid_migration_reference(request_reference)
        }
        _ => false,
    }
}

fn valid_migration_reference(value: &str) -> bool {
    let Some((descriptor_path, step_id)) = value.split_once('#') else {
        return false;
    };
    !descriptor_path.is_empty()
        && !step_id.is_empty()
        && descriptor_path.starts_with("modules/")
        && descriptor_path.ends_with("/descriptor.json")
        && !descriptor_path.contains("//")
        && !descriptor_path.contains("/../")
        && step_id.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'-' | b'_')
        })
}

fn valid_hmac_reference(value: &str) -> bool {
    value.len() == 76
        && value.starts_with("hmac-sha256:")
        && value[12..]
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

struct RevisionReadResult {
    response: Option<HeldReadResponse>,
    result_count: usize,
}

impl RevisionReadResult {
    fn missing() -> Self {
        Self {
            response: None,
            result_count: 0,
        }
    }

    fn from_rows(
        registry: &CompiledRegistry,
        entity: &CompiledEntity,
        representation: CursorRepresentation,
        kind: CompiledRevisionKind,
        rows: Vec<RevisionEnvelope>,
    ) -> Result<Self, ReadServiceError> {
        let result_count = rows.len();
        let representation = match representation {
            CursorRepresentation::Json => RecordRepresentation::Json,
            CursorRepresentation::JsonLd => RecordRepresentation::JsonLd,
            CursorRepresentation::GeoJson => return Err(ReadServiceError::Unavailable),
        };
        let response = match kind {
            CompiledRevisionKind::List if rows.is_empty() => return Ok(Self::missing()),
            CompiledRevisionKind::List => {
                let items = rows
                    .into_iter()
                    .map(RevisionEnvelope::into_record_member)
                    .collect::<Result<Vec<_>, _>>()?;
                let body = record_profile::collection_response(
                    registry.registry_id(),
                    entity,
                    items,
                    None,
                    Map::new(),
                    representation,
                )
                .map_err(|_| ReadServiceError::Unavailable)?;
                HeldReadResponse::from_registry_record(&body, representation)?
            }
            CompiledRevisionKind::Detail => {
                let Some(row) = rows.into_iter().next() else {
                    return Ok(Self::missing());
                };
                let member = row.into_record_member()?;
                let body = record_profile::single_response(
                    registry.registry_id(),
                    entity,
                    member,
                    representation,
                )
                .map_err(|_| ReadServiceError::Unavailable)?;
                HeldReadResponse::from_registry_record(&body, representation)?
            }
        };
        Ok(Self {
            response: Some(response),
            result_count,
        })
    }
}

fn field_set_reference(
    profile: &AuditProfile,
    package_revision: &str,
    selected_fields: &BTreeSet<String>,
) -> Result<String, crate::audit::RegistryAuditError> {
    let canonical = canonicalize_json(&json!({"selectedFields": selected_fields}))
        .map_err(|_| crate::audit::RegistryAuditError::InvalidContext)?;
    let canonical = std::str::from_utf8(&canonical)
        .map_err(|_| crate::audit::RegistryAuditError::InvalidContext)?;
    profile
        .key_hasher()
        .audit_reference_hash("breg-read-field-set-v1", package_revision, canonical)
        .map_err(|_| crate::audit::RegistryAuditError::InvalidContext)
}

fn row_boundary_reference(
    profile: &AuditProfile,
    package_revision: &str,
    claims: &ClaimContext,
) -> Result<String, crate::audit::RegistryAuditError> {
    let canonical = canonicalize_json(&json!(claims
        .row_boundaries()
        .iter()
        .map(|boundary| json!({
            "field": boundary.field(),
            "operator": boundary.operator().as_str(),
            "values": boundary.values(),
        }))
        .collect::<Vec<_>>()))
    .map_err(|_| crate::audit::RegistryAuditError::InvalidContext)?;
    let canonical = std::str::from_utf8(&canonical)
        .map_err(|_| crate::audit::RegistryAuditError::InvalidContext)?;
    profile
        .key_hasher()
        .audit_reference_hash("breg-revision-row-boundary-v1", package_revision, canonical)
        .map_err(|_| crate::audit::RegistryAuditError::InvalidContext)
}

#[cfg(feature = "postgres-test")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RevisionReadFaultPoint {
    BeforeTerminalAudit,
    HistoricalStatementTimeout,
}

#[cfg(not(feature = "postgres-test"))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RevisionReadFaultPoint {
    BeforeTerminalAudit,
}

#[derive(Clone, Copy)]
enum RevisionReadFaultControl {
    Disabled,
    #[cfg(feature = "postgres-test")]
    At(RevisionReadFaultPoint),
}

impl RevisionReadFaultControl {
    fn fail_at(self, point: RevisionReadFaultPoint) -> Result<(), ReadServiceError> {
        #[cfg(feature = "postgres-test")]
        if matches!(self, Self::At(configured) if configured == point) {
            return Err(ReadServiceError::Unavailable);
        }
        let _ = (self, point);
        Ok(())
    }
}

#[cfg(all(test, feature = "postgres-test"))]
mod tests {
    use crate::postgres::stored_bytes_probe::{expression_error, UNREADABLE};

    use super::{
        snapshot_boundary_expression, snapshot_read_error, stored_bytes, ReadServiceError,
    };

    /// A stored snapshot the JSON reader will not accept must refuse the
    /// revision read as the unreadable row it is, not as an outage the caller
    /// retries while the corrupted row stays unreported.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn unreadable_stored_snapshots_refuse_the_revision_read_as_corruption() {
        let expression = snapshot_boundary_expression(1);
        for stored in UNREADABLE {
            let error = expression_error(&expression, stored, &["jurisdiction"]).await;
            assert_eq!(
                snapshot_read_error(&error, stored_bytes::Reader::RevisionRead),
                ReadServiceError::SnapshotUnreadable,
                "unreadable stored bytes refuse the read as corruption"
            );
        }
    }
}
