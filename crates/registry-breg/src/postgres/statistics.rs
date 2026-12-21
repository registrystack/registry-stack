// SPDX-License-Identifier: Apache-2.0

//! PostgreSQL computation and immutable storage for governed statistical datasets.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use chrono::{DateTime, NaiveDate, Utc};
use registry_platform_canonical_json::canonicalize_json;
use tokio::sync::Semaphore;
use tokio_postgres::types::ToSql;

use crate::api::{AuthorizedRequestContext, ReadServiceError};
use crate::audit::RegistryAudit;
use crate::compiler::{MAX_NON_ADDITIVE_DIMENSIONS, MAX_STATISTICAL_DIMENSIONS};
use crate::contract::ReleaseEventTransition;
use crate::event_destination::ActivatedEventDestinationRegistry;
use crate::history_reference::SnapshotReference;
use crate::idempotency::{
    insert_result, lock_and_load, resolve_binding, HeldResponse, IdempotencyBinding,
    IdempotencyError, IdempotencyKeyDomain, IdempotencyPolicy, PermittedResponseHeader,
    StoredResultMetadata,
};
use crate::model::{
    CompiledEntity, CompiledRegistry, CompiledStatisticalDataset, CompiledStatisticalPeriod,
    CompiledStatisticalValidity, HttpMethod,
};
use crate::mutation::BoundValue;
use crate::statistics::{
    apply_protected_disclosure, build_exact_cells, canonical_document,
    canonical_document_and_digest, code_list_digest, code_lists_for_dataset, cube_table_specs,
    current_period, decode_and_verify_stored_document, dominance_predicate_sql, group_cube_cells,
    group_cube_cells_with_suppressions, is_valid_sha256_digest, maximum_measure_characters,
    period_for_code, period_range, Cell, CellDisclosureInput, CellFilter, CellSuppression,
    CellValue, Contributor, DatasetDocument, DimensionDocument, DimensionDomain,
    DisclosureDocument, DisclosureMethod, ExactDocument, GroupedCell, LiveDocument, Measure,
    Period, PeriodDocument, PeriodGranularity, PeriodKind, PeriodVersionHeader, ReadPeriods,
    ReleaseCodeList, ReleaseDefinitionSummary, ReleaseDocument, ReleaseStatus,
    ReleaseVersionHeader, StatisticsDocument, StatisticsError, StatisticsTable, WithdrawalDocument,
    WithdrawalReason, MAX_CELLS_PER_RESPONSE, STATISTICS_DOCUMENT_FORMAT_V2,
};

use super::cancellation::QueryCancellationGuard;
use super::read::{
    install_statistics_evaluation_date, read_predicates, strict_claim_context, ReadRelations,
};
use super::{
    begin_record_transaction, ClaimContext, ExpectedRegistryIdentity, GuardedTransaction,
    RegistryLockKey, RuntimePool,
};

const CONTENT_TYPE_JSON: &[u8] = b"application/json";

/// Where release hook events are delivered from and to.
#[derive(Clone)]
struct ReleaseEventBinding {
    destinations: Option<Arc<ActivatedEventDestinationRegistry>>,
    source: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StatisticsReleaseSelection {
    Any,
    Final,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum StatisticsReleaseRefusal {
    /// A summed field holds a negative value, which the dominance rule cannot
    /// protect.
    NegativeValue,
    PeriodNotEnded,
    BeforeFirstPeriod,
    ProvisionalAfterFinal,
    AlreadyWithdrawn,
    /// A code that a stored release of this series carries is absent from the
    /// active vocabulary of `dimension`. `missing_codes` is sorted and capped
    /// at five codes.
    CodeRemovedFromList {
        dimension: String,
        missing_codes: Vec<String>,
    },
    /// A protected dataset cannot publish a period while an unwithdrawn
    /// release of that period under another definition digest still exists.
    PeriodServedByEarlierSeries,
    /// A correction or dry run ran on the period's fixed code list, which is
    /// shorter than the active list for `dimension`, and found a Record
    /// carrying a code outside the period's list.
    CodeOutsidePeriodList {
        dimension: String,
    },
}

#[derive(Debug, thiserror::Error)]
pub enum StatisticsServiceError {
    #[error("statistical dataset is not available")]
    Concealed,
    #[error("statistical query is invalid")]
    QueryInvalid { field_path: &'static str },
    #[error("statistical release was refused")]
    ReleaseRefused(StatisticsReleaseRefusal),
    #[error("statistical release version conflicts with current state")]
    VersionConflict,
    #[error("statistical release version was withdrawn")]
    VersionWithdrawn { reason_code: String },
    #[error("statistical dimension domain was violated")]
    DomainViolation {
        dataset_id: String,
        dimension: String,
    },
    #[error("statistical request timed out")]
    Timeout,
    #[error("idempotency key is already bound to another request")]
    IdempotencyConflict,
    #[error("idempotency key is spent and its held response has expired")]
    IdempotencyExpired,
    #[error("statistical service is unavailable")]
    Unavailable,
    /// Every permit for a statistics computation is in use. Nothing was
    /// computed, so the same request can be sent again.
    #[error("statistical computations are at capacity")]
    Busy,
    /// A release or withdrawal reached its commit and its outcome is not
    /// proven: the commit itself failed, or the deadline passed while it was
    /// in flight. The attempt is answered `unfinished`, never refused, and
    /// callers see the same response as `Unavailable`.
    #[error("statistical release commit outcome is not proven")]
    CommitUnresolved,
}

pub struct StatisticsLiveRequest<'a> {
    pub context: &'a AuthorizedRequestContext,
    pub dataset_id: &'a str,
    pub from: Option<&'a str>,
    pub to: Option<&'a str>,
    pub today: NaiveDate,
    pub deadline: tokio::time::Instant,
}

pub struct StatisticsExactRequest<'a> {
    pub context: &'a AuthorizedRequestContext,
    pub dataset_id: &'a str,
    pub from: &'a str,
    pub to: &'a str,
    pub today: NaiveDate,
    pub deadline: tokio::time::Instant,
}

pub struct StatisticsPublishRequest<'a> {
    pub context: &'a AuthorizedRequestContext,
    pub dataset_id: &'a str,
    pub period_code: &'a str,
    pub status: ReleaseStatus,
    pub idempotency_key: &'a str,
    pub route_id: &'a str,
    pub canonical_request_digest: [u8; 32],
    pub computed_at: DateTime<Utc>,
    pub today: NaiveDate,
    pub deadline: tokio::time::Instant,
}

pub struct StatisticsDryRunRequest<'a> {
    pub context: &'a AuthorizedRequestContext,
    pub dataset_id: &'a str,
    pub period_code: &'a str,
    pub status: ReleaseStatus,
    pub computed_at: DateTime<Utc>,
    pub today: NaiveDate,
    pub deadline: tokio::time::Instant,
}

/// The document a publication made now would store, and the reason each
/// withheld cell is withheld, ordered by cell index. The reasons exist only
/// here: no stored or served release document carries them.
pub struct StatisticsDryRunOutcome {
    pub document: StatisticsDocument,
    pub suppressions: Vec<CellSuppression>,
    pub result_count: usize,
}

pub struct StatisticsWithdrawalRequest<'a> {
    pub context: &'a AuthorizedRequestContext,
    pub dataset_id: &'a str,
    pub period_code: &'a str,
    pub version: i64,
    pub reason: WithdrawalReason,
    pub idempotency_key: &'a str,
    pub route_id: &'a str,
    pub canonical_request_digest: [u8; 32],
    pub deadline: tokio::time::Instant,
}

pub struct StatisticsVersionReadRequest<'a> {
    pub context: &'a AuthorizedRequestContext,
    pub dataset_id: &'a str,
    pub period_code: &'a str,
    pub version: Option<i64>,
    pub selection: StatisticsReleaseSelection,
    pub definition_digest: Option<&'a str>,
    pub deadline: tokio::time::Instant,
}

pub struct StatisticsReleaseListRequest<'a> {
    pub context: &'a AuthorizedRequestContext,
    pub dataset_id: &'a str,
    pub definition_digest: Option<&'a str>,
    pub after: Option<StatisticsReleaseListCursor>,
    pub limit: u16,
    pub deadline: tokio::time::Instant,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StatisticsReleaseListCursor {
    pub period: String,
    pub version: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StatisticsReleasePage {
    pub items: Vec<ReleaseVersionHeader>,
    pub has_more: bool,
    pub next: Option<StatisticsReleaseListCursor>,
}

pub struct StatisticsReleaseDefinitionsRequest<'a> {
    pub context: &'a AuthorizedRequestContext,
    pub dataset_id: &'a str,
    pub deadline: tokio::time::Instant,
}

pub struct StatisticsSeriesRequest<'a> {
    pub context: &'a AuthorizedRequestContext,
    pub dataset_id: &'a str,
    pub from: &'a str,
    pub to: &'a str,
    pub selection: StatisticsReleaseSelection,
    pub definition_digest: Option<&'a str>,
    pub today: NaiveDate,
    pub deadline: tokio::time::Instant,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StatisticsStoredDocument {
    pub header: ReleaseVersionHeader,
    pub bytes: Vec<u8>,
}

#[derive(Clone)]
pub struct StatisticsMutationOutcome {
    pub response: HeldResponse,
    pub replayed: bool,
    pub header: ReleaseVersionHeader,
    pub result_count: usize,
}

#[cfg(feature = "postgres-test")]
#[doc(hidden)]
#[derive(Clone)]
pub struct StatisticsPublishPause {
    reached: Arc<tokio::sync::Semaphore>,
    resume: Arc<tokio::sync::Semaphore>,
}

#[cfg(feature = "postgres-test")]
impl Default for StatisticsPublishPause {
    fn default() -> Self {
        Self {
            reached: Arc::new(tokio::sync::Semaphore::new(0)),
            resume: Arc::new(tokio::sync::Semaphore::new(0)),
        }
    }
}

#[cfg(feature = "postgres-test")]
impl StatisticsPublishPause {
    pub async fn wait_until_reached(&self) {
        self.reached
            .acquire()
            .await
            .expect("statistics publish pause remains open")
            .forget();
    }

    pub fn resume(&self) {
        self.resume.add_permits(1);
    }
}

#[cfg(feature = "postgres-test")]
#[doc(hidden)]
#[derive(Clone)]
pub struct StatisticsWithdrawalPause {
    reached: Arc<tokio::sync::Semaphore>,
    resume: Arc<tokio::sync::Semaphore>,
}

#[cfg(feature = "postgres-test")]
impl Default for StatisticsWithdrawalPause {
    fn default() -> Self {
        Self {
            reached: Arc::new(tokio::sync::Semaphore::new(0)),
            resume: Arc::new(tokio::sync::Semaphore::new(0)),
        }
    }
}

#[cfg(feature = "postgres-test")]
impl StatisticsWithdrawalPause {
    pub async fn wait_until_reached(&self) {
        self.reached
            .acquire()
            .await
            .expect("statistics withdrawal pause remains open")
            .forget();
    }

    pub fn resume(&self) {
        self.resume.add_permits(1);
    }
}

impl StatisticsStoredDocument {
    #[must_use]
    pub fn repr_digest(&self) -> String {
        repr_digest(&self.bytes)
    }
}

#[derive(Clone)]
pub struct PostgresStatisticsService {
    pool: RuntimePool,
    registry: Arc<CompiledRegistry>,
    expected: ExpectedRegistryIdentity,
    lock_key: RegistryLockKey,
    lock_timeout: Duration,
    audit: RegistryAudit,
    idempotency: IdempotencyPolicy,
    release_events: Option<ReleaseEventBinding>,
    /// One permit for each computation that may run at once, shared by every
    /// clone of the service.
    computations: Arc<Semaphore>,
    #[cfg(feature = "postgres-test")]
    test_trace: Option<Arc<std::sync::Mutex<Vec<String>>>>,
    #[cfg(feature = "postgres-test")]
    publish_pause: Option<StatisticsPublishPause>,
    #[cfg(feature = "postgres-test")]
    withdrawal_pause: Option<StatisticsWithdrawalPause>,
    #[cfg(feature = "postgres-test")]
    computation_plans: Option<Arc<std::sync::Mutex<Vec<serde_json::Value>>>>,
}

impl PostgresStatisticsService {
    async fn publish_replay(
        &self,
        dataset: &CompiledStatisticalDataset,
        request: &StatisticsPublishRequest<'_>,
    ) -> Result<Option<StatisticsMutationOutcome>, StatisticsServiceError> {
        let claims = strict_claim_context(&self.registry, request.context, &dataset.unit_entity_id)
            .map_err(map_read_error)?;
        let response_fields = BTreeSet::new();
        let binding = IdempotencyBinding {
            key: request.idempotency_key,
            context: &claims,
            method: HttpMethod::Post,
            route: request.route_id,
            target_record: None,
            package_revision: &self.expected.activation_id,
            contract_reference: &crate::record_contract::dataset_contract(
                dataset,
                claims.access_profile(),
            ),
            response_fields: &response_fields,
            canonical_request_digest: request.canonical_request_digest,
            key_domain: IdempotencyKeyDomain::Caller,
        };
        let resolved = resolve_binding(self.audit.profile(), &self.idempotency, &binding)
            .map_err(map_idempotency)?;
        let mut client = self.pool.get().await.map_err(unavailable)?;
        let transaction = begin_record_transaction(
            &mut client,
            self.lock_key,
            self.lock_timeout.min(remaining_budget(request.deadline)?),
            &self.expected,
            &claims,
        )
        .await
        .map_err(unavailable)?;
        transaction
            .set_statement_budget(remaining_budget(request.deadline)?)
            .await
            .map_err(unavailable)?;
        let stored = lock_and_load(transaction.transaction(), &resolved)
            .await
            .map_err(map_idempotency)?;
        transaction.commit().await.map_err(unavailable)?;
        let Some(stored) = stored else {
            return Ok(None);
        };
        let matches = matches!(
            stored.metadata,
            StoredResultMetadata::Release {
                release_reference,
                release_version,
            } if release_reference == release_reference_for(dataset, request.period_code)
                && release_version > 0
        );
        if !matches {
            return Err(StatisticsServiceError::IdempotencyConflict);
        }
        Ok(Some(replayed_outcome(
            stored.response,
            dataset,
            request.period_code,
            Some(&dataset.definition_digest),
            published_cell_count(dataset)?,
        )?))
    }

    async fn persist_release(
        &self,
        dataset: &CompiledStatisticalDataset,
        code_lists: &BTreeMap<String, ReleaseCodeList>,
        period: Period,
        computation: Computation,
        request: StatisticsPublishRequest<'_>,
        commit: &CommitReach,
    ) -> Result<StatisticsMutationOutcome, StatisticsServiceError> {
        let claims = strict_claim_context(&self.registry, request.context, &dataset.unit_entity_id)
            .map_err(map_read_error)?;
        let response_fields = BTreeSet::new();
        let binding = IdempotencyBinding {
            key: request.idempotency_key,
            context: &claims,
            method: HttpMethod::Post,
            route: request.route_id,
            target_record: None,
            package_revision: &self.expected.activation_id,
            contract_reference: &crate::record_contract::dataset_contract(
                dataset,
                claims.access_profile(),
            ),
            response_fields: &response_fields,
            canonical_request_digest: request.canonical_request_digest,
            key_domain: IdempotencyKeyDomain::Caller,
        };
        let resolved = resolve_binding(self.audit.profile(), &self.idempotency, &binding)
            .map_err(map_idempotency)?;
        let mut client = self.pool.get().await.map_err(unavailable)?;
        let transaction = match begin_record_transaction(
            &mut client,
            self.lock_key,
            self.lock_timeout.min(remaining_budget(request.deadline)?),
            &self.expected,
            &claims,
        )
        .await
        {
            Ok(transaction) => transaction,
            Err(_) => {
                if remaining_budget(request.deadline).is_err() {
                    return Err(StatisticsServiceError::Timeout);
                }
                let verification_client = self.pool.get().await.map_err(unavailable)?;
                return match active_identity_matches(
                    &verification_client,
                    &self.expected,
                    self.lock_key.posture(),
                )
                .await?
                {
                    Some(false) => Err(StatisticsServiceError::VersionConflict),
                    Some(true) | None => Err(StatisticsServiceError::Unavailable),
                };
            }
        };
        transaction
            .set_statement_budget(remaining_budget(request.deadline)?)
            .await
            .map_err(unavailable)?;
        if let Some(stored) = lock_and_load(transaction.transaction(), &resolved)
            .await
            .map_err(map_idempotency)?
        {
            transaction.commit().await.map_err(unavailable)?;
            let matches = matches!(
                stored.metadata,
                StoredResultMetadata::Release {
                    release_reference,
                    release_version,
                } if release_reference == release_reference_for(dataset, &period.code)
                    && release_version > 0
            );
            return if matches {
                replayed_outcome(
                    stored.response,
                    dataset,
                    &period.code,
                    Some(&dataset.definition_digest),
                    published_cell_count(dataset)?,
                )
            } else {
                Err(StatisticsServiceError::IdempotencyConflict)
            };
        }
        lock_release_key(transaction.transaction(), dataset, &period.code).await?;
        let prepared = match self
            .prepare_release(
                transaction.transaction(),
                dataset,
                code_lists,
                &period,
                computation,
                request.status,
                request.computed_at,
            )
            .await
        {
            Ok(prepared) => prepared,
            Err(error) => {
                transaction.rollback().await.map_err(unavailable)?;
                return Err(error);
            }
        };
        let PreparedRelease {
            document,
            version,
            history_head,
            snapshot,
            ..
        } = prepared;
        let canonical = canonical_document_and_digest(&document).map_err(map_statistics_error)?;
        let result_count = document.cell_count();
        self.trace_for_test("publish.canonical");
        let snapshot_uuid = snapshot
            .as_deref()
            .map(crate::history_reference::SnapshotReference::parse)
            .transpose()
            .map_err(|_| StatisticsServiceError::Unavailable)?
            .map(|reference| reference.uuid());
        let inserted = transaction
            .transaction()
            .execute(
                "INSERT INTO registry_internal.registry_statistical_release_versions
                     (dataset_id, period_code, release_version, release_status,
                      history_head_position, snapshot_reference, computed_at,
                      package_digest, definition_digest, content_digest, code_lists)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
                &[
                    &dataset.id,
                    &period.code,
                    &version,
                    &release_status(request.status),
                    &history_head,
                    &snapshot_uuid,
                    &request.computed_at,
                    &self.expected.package_digest,
                    &dataset.definition_digest,
                    &canonical.content_digest,
                    &tokio_postgres::types::Json(code_lists),
                ],
            )
            .await
            .map_err(|error| {
                self.trace_error_for_test("publish.version-error", &error);
                unavailable(error)
            })?;
        self.trace_for_test("publish.version-inserted");
        let content_inserted = transaction
            .transaction()
            .execute(
                "INSERT INTO registry_internal.registry_statistical_release_contents
                     (dataset_id, period_code, release_version, document)
                 VALUES ($1, $2, $3, $4)",
                &[&dataset.id, &period.code, &version, &canonical.bytes],
            )
            .await
            .map_err(unavailable)?;
        self.trace_for_test("publish.content-inserted");
        if inserted != 1 || content_inserted != 1 {
            return Err(StatisticsServiceError::Unavailable);
        }
        self.trace_for_test("publish.release-inserted");
        let header = ReleaseVersionHeader {
            dataset: dataset.id.clone(),
            period: period.code.clone(),
            version: u64::try_from(version).map_err(unavailable)?,
            status: request.status,
            snapshot,
            computed_at: request.computed_at.to_rfc3339(),
            package_digest: self.expected.package_digest.clone(),
            definition_digest: dataset.definition_digest.clone(),
            content_digest: Some(canonical.content_digest),
            withdrawal: None,
        };
        let response =
            held_json_response(201, &serde_json::to_value(&header).map_err(unavailable)?)?;
        insert_result(
            transaction.transaction(),
            &resolved,
            &StoredResultMetadata::Release {
                release_reference: release_reference_for(dataset, &period.code),
                release_version: version,
            },
            &response,
        )
        .await
        .map_err(map_idempotency)?;
        self.trace_for_test("publish.idempotency-inserted");
        self.insert_release_events(
            transaction.transaction(),
            dataset,
            &period.code,
            version,
            release_status(request.status),
            ReleaseEventTransition::Published,
        )
        .await?;
        commit_release_write(transaction, commit).await?;
        self.trace_for_test("publish.committed");
        Ok(StatisticsMutationOutcome {
            response,
            replayed: false,
            header,
            result_count,
        })
    }

    /// Everything a publication stores, found in `transaction`: the next
    /// version, the snapshot as it stands now, and the disclosure-controlled
    /// release document. Publication and the dry run both build the document
    /// here, so they cannot diverge. Takes no lock itself: the transaction holds
    /// the shared registry lock, `persist_release` adds the release key's, and
    /// the dry run takes no release lock, so it reports the version a
    /// publication would take if no other lands first.
    #[allow(clippy::too_many_arguments)]
    async fn prepare_release(
        &self,
        transaction: &tokio_postgres::Transaction<'_>,
        dataset: &CompiledStatisticalDataset,
        used_code_lists: &BTreeMap<String, ReleaseCodeList>,
        period: &Period,
        mut computation: Computation,
        status: ReleaseStatus,
        computed_at: DateTime<Utc>,
    ) -> Result<PreparedRelease, StatisticsServiceError> {
        let history_head = computation
            .history_head
            .ok_or(StatisticsServiceError::Unavailable)?;
        let snapshot = computation.snapshot.take();
        if status == ReleaseStatus::Provisional {
            let final_exists = transaction
                .query_one(
                    "SELECT EXISTS (
                         SELECT 1
                           FROM registry_internal.registry_statistical_release_versions
                          WHERE dataset_id = $1 AND period_code = $2
                            AND definition_digest = $3 AND release_status = 'final'
                     )",
                    &[&dataset.id, &period.code, &dataset.definition_digest],
                )
                .await
                .map_err(unavailable)?
                .get::<_, bool>(0);
            if final_exists {
                return Err(StatisticsServiceError::ReleaseRefused(
                    StatisticsReleaseRefusal::ProvisionalAfterFinal,
                ));
            }
        }
        ensure_no_earlier_series_serves_period(transaction, dataset, &period.code).await?;
        let row = transaction
            .query_one(
                "SELECT COALESCE(max(release_version), 0),
                        COALESCE(max(history_head_position)
                            FILTER (WHERE definition_digest = $3), -1)
                   FROM registry_internal.registry_statistical_release_versions
                  WHERE dataset_id = $1 AND period_code = $2",
                &[&dataset.id, &period.code, &dataset.definition_digest],
            )
            .await
            .map_err(unavailable)?;
        let previous_version = row.get::<_, i64>(0);
        let previous_head = row.get::<_, i64>(1);
        if previous_head > history_head {
            return Err(StatisticsServiceError::VersionConflict);
        }
        if let Some(current_fixed) =
            read_period_code_lists(transaction, dataset, &period.code).await?
        {
            if current_fixed != *used_code_lists {
                return Err(StatisticsServiceError::VersionConflict);
            }
        }
        let active_dataset = self.dataset(&dataset.id)?;
        ensure_active_code_lists_cover_series(transaction, active_dataset).await?;
        let snapshot = revalidate_snapshot_for_persist(transaction, history_head, snapshot).await?;
        let version = previous_version
            .checked_add(1)
            .ok_or(StatisticsServiceError::Unavailable)?;
        let mut cells = computation.cells;
        let cube_suppressions = match &dataset.disclosure {
            method @ DisclosureMethod::MinimumCountAndRounding { .. } => {
                let inputs = computation
                    .inputs
                    .unwrap_or_else(|| vec![CellDisclosureInput::default(); cells.len()]);
                let no_sums = BTreeSet::new();
                let integer_sums = dataset
                    .sum_disclosure
                    .as_ref()
                    .map_or(&no_sums, |sums| &sums.integer_sums);
                apply_protected_disclosure(
                    &mut cells,
                    &inputs,
                    method,
                    &dataset.measures,
                    integer_sums,
                )
                .map_err(map_statistics_error)?
            }
            DisclosureMethod::ExactPublicValues => Vec::new(),
        };
        let dim_ids: Vec<String> = dataset
            .dimensions
            .iter()
            .map(|dimension| dimension.field.clone())
            .collect();
        let (tables, suppressions) =
            group_cube_cells_with_suppressions(&dim_ids, cells, &cube_suppressions)
                .map_err(map_statistics_error)?;
        let document = document_for_tables(
            dataset,
            vec![period.clone()],
            tables,
            Some(ReleaseDocument {
                period: period.code.clone(),
                version: u64::try_from(version).map_err(|_| StatisticsServiceError::Unavailable)?,
                status,
                snapshot: snapshot.clone(),
                computed_at: computed_at.to_rfc3339(),
                package_digest: self.expected.package_digest.clone(),
            }),
            None,
            Some(DisclosureDocument::for_release(
                &dataset.disclosure,
                dataset.sum_disclosure.as_ref(),
            )),
            None,
        )?;
        Ok(PreparedRelease {
            document,
            suppressions,
            version,
            history_head,
            snapshot,
        })
    }

    /// What a publication made now would store, and why each withheld cell is
    /// withheld, without storing or reserving anything. Same eligibility,
    /// computation and refusals as `publish`.
    pub async fn dry_run(
        &self,
        request: StatisticsDryRunRequest<'_>,
    ) -> Result<StatisticsDryRunOutcome, StatisticsServiceError> {
        within_deadline(request.deadline, self.dry_run_inner(request)).await
    }

    async fn dry_run_inner(
        &self,
        request: StatisticsDryRunRequest<'_>,
    ) -> Result<StatisticsDryRunOutcome, StatisticsServiceError> {
        let dataset = self.publisher_dataset(request.dataset_id, request.context)?;
        let period = release_period(dataset, request.period_code, request.today)?;
        let (effective_dataset, used_code_lists) = self
            .ensure_release_eligible(dataset, &period, request.status, request.deadline)
            .await?;
        let computation = self
            .compute(
                &effective_dataset,
                request.context,
                std::slice::from_ref(&period),
                period.reference_date,
                request.deadline,
                true,
                effective_dataset.releases_contributor_counts(),
            )
            .await
            .map_err(|error| map_period_computation_error(dataset, &effective_dataset, error))?;
        let mut client = self.pool.get().await.map_err(unavailable)?;
        let transaction = begin_release_transaction(
            &mut client,
            self.lock_key,
            self.lock_timeout,
            &self.expected,
            request.deadline,
        )
        .await?;
        let prepared = self
            .prepare_release(
                &transaction,
                &effective_dataset,
                &used_code_lists,
                &period,
                computation,
                request.status,
                request.computed_at,
            )
            .await;
        // Nothing was written; the transaction only gave the reads one snapshot.
        transaction.rollback().await.map_err(unavailable)?;
        let PreparedRelease {
            document,
            suppressions,
            ..
        } = prepared?;
        // The dry run answers with the document a publication would store, so
        // it passes the checks publish applies before storing one.
        canonical_document(&document).map_err(map_statistics_error)?;
        Ok(StatisticsDryRunOutcome {
            result_count: document.cell_count(),
            document,
            suppressions,
        })
    }

    #[allow(clippy::too_many_arguments)]
    async fn compute(
        &self,
        dataset: &CompiledStatisticalDataset,
        context: &AuthorizedRequestContext,
        periods: &[Period],
        evaluation_date: NaiveDate,
        deadline: tokio::time::Instant,
        capture_history: bool,
        protected: bool,
    ) -> Result<Computation, StatisticsServiceError> {
        let entity = self
            .registry
            .entities()
            .get(&dataset.unit_entity_id)
            .ok_or(StatisticsServiceError::Unavailable)?;
        let operation = self
            .registry
            .queries()
            .operations
            .iter()
            .find(|operation| {
                operation.entity_id == dataset.unit_entity_id
                    && operation.profile_id == context.selected_profile()
                    && operation.kind == crate::model::CompiledQueryKind::List
                    && operation.read_path.is_none()
                    && operation.allow_count
            })
            .ok_or(StatisticsServiceError::Concealed)?;
        let filter =
            crate::api::compile_statistics_population(entity, operation, &dataset.population)
                .map_err(map_read_error)?;
        let required_fields = dataset
            .referenced_fields
            .iter()
            .cloned()
            .collect::<Vec<_>>();
        let relations =
            ReadRelations::statistics(entity, &required_fields).map_err(map_read_error)?;
        let predicates =
            read_predicates(entity, &relations, filter.as_ref(), None).map_err(map_read_error)?;
        let claims = strict_claim_context(&self.registry, context, &dataset.unit_entity_id)
            .map_err(map_read_error)?;
        let sql = grouped_sql(
            dataset,
            entity,
            &relations,
            &predicates.where_sql,
            periods,
            capture_history,
            protected,
        )?;
        let parameters = predicates
            .values
            .iter()
            .map(BoundValue::as_parameter)
            .collect::<Vec<&(dyn ToSql + Sync)>>();
        // A full engine refuses before it queues for a connection that record
        // reads need. The permit itself is taken once the connection is held,
        // so a computation waiting for the pool never keeps one.
        if self.computations.available_permits() == 0 {
            return Err(StatisticsServiceError::Busy);
        }
        let client = self.pool.get().await.map_err(unavailable)?;
        let permit = Arc::clone(&self.computations)
            .try_acquire_owned()
            .map_err(|_| StatisticsServiceError::Busy)?;
        // A computation abandoned by its caller stops its statement, and its
        // permit returns only once the session has stopped.
        let mut session = QueryCancellationGuard::new(self.pool.clone(), client).holding(permit);
        let rows = self
            .computed_rows(
                session.client(),
                &claims,
                evaluation_date,
                deadline,
                &sql,
                &parameters,
            )
            .await;
        session.disarm();
        let rows = rows?;
        // The longest text each decimal measure can take; a longer value is a
        // fault.
        let field_type = |field: &str| {
            relations
                .field_expression(entity, field)
                .ok()
                .map(|expression| expression.field_type.clone())
        };
        let mut decimal_bounds = Vec::with_capacity(dataset.measures.len());
        for measure in &dataset.measures {
            if measure.is_count_like() {
                decimal_bounds.push(None);
                continue;
            }
            decimal_bounds.push(Some(
                maximum_measure_characters(measure, &dataset.measures, &field_type)
                    .ok_or(StatisticsServiceError::Unavailable)?,
            ));
        }
        let mut grouped = Vec::new();
        let mut inputs = BTreeMap::new();
        let mut history_head = None;
        let mut snapshot = None;
        for row in rows {
            if capture_history {
                let position = row.get::<_, i64>(0);
                let reference = snapshot_reference(row.get::<_, Option<String>>(1))?;
                let inconsistent_head = history_head
                    .replace(position)
                    .is_some_and(|prior| prior != position);
                let inconsistent_snapshot = snapshot
                    .replace(reference.clone())
                    .is_some_and(|prior| prior != reference);
                if inconsistent_head || inconsistent_snapshot {
                    return Err(StatisticsServiceError::Unavailable);
                }
            }
            let offset = if capture_history { 2 } else { 0 };
            let Some(period) = row.get::<_, Option<String>>(offset) else {
                continue;
            };
            let mut codes = Vec::with_capacity(dataset.dimensions.len());
            for index in 0..dataset.dimensions.len() {
                let code = row
                    .get::<_, Option<String>>(offset + 1 + index)
                    .ok_or(StatisticsServiceError::Unavailable)?;
                codes.push(code);
            }
            let first_value = offset + 1 + dataset.dimensions.len();
            let mut values = Vec::with_capacity(dataset.measures.len());
            for (index, (measure, bound)) in
                dataset.measures.iter().zip(&decimal_bounds).enumerate()
            {
                let column = first_value + index;
                values.push(match (measure, bound) {
                    (Measure::Count { .. } | Measure::DistinctCount { .. }, _) => {
                        let count = row
                            .get::<_, Option<i64>>(column)
                            .ok_or(StatisticsServiceError::Unavailable)?;
                        Some(CellValue::Count(
                            u64::try_from(count)
                                .map_err(|_| StatisticsServiceError::Unavailable)?,
                        ))
                    }
                    (_, bound) => {
                        let text = row.get::<_, Option<String>>(column);
                        if text
                            .as_ref()
                            .is_some_and(|text| bound.is_none_or(|bound| text.len() > bound))
                        {
                            return Err(StatisticsServiceError::Unavailable);
                        }
                        text.map(CellValue::Decimal)
                    }
                });
            }
            if protected {
                let (input, negative) =
                    protected_row_inputs(&row, first_value + dataset.measures.len(), dataset)?;
                if negative {
                    return Err(StatisticsServiceError::ReleaseRefused(
                        StatisticsReleaseRefusal::NegativeValue,
                    ));
                }
                inputs.insert((period.clone(), codes.clone()), input);
            }
            grouped.push(GroupedCell {
                period,
                codes,
                values,
            });
        }
        if capture_history && history_head.is_none() {
            return Err(StatisticsServiceError::Unavailable);
        }
        let cells = build_exact_cells(
            &dataset.id,
            periods,
            &dimensions(dataset),
            &dataset.measures,
            &grouped,
        )
        .map_err(map_statistics_error)?;
        let inputs = protected.then(|| cell_inputs(dataset, &cells, &inputs));
        Ok(Computation {
            cells,
            inputs,
            history_head,
            snapshot: snapshot.flatten(),
        })
    }

    /// Runs one computation statement in its own transaction, within the
    /// request deadline.
    async fn computed_rows(
        &self,
        client: &mut deadpool_postgres::Client,
        claims: &ClaimContext,
        evaluation_date: NaiveDate,
        deadline: tokio::time::Instant,
        sql: &str,
        parameters: &[&(dyn ToSql + Sync)],
    ) -> Result<Vec<tokio_postgres::Row>, StatisticsServiceError> {
        let mut transaction = super::context::begin_record_read_transaction(
            client,
            self.lock_key,
            self.lock_timeout.min(remaining_budget(deadline)?),
            &self.expected,
            claims,
        )
        .await
        .map_err(unavailable)?;
        transaction
            .set_statement_budget(remaining_budget(deadline)?)
            .await
            .map_err(unavailable)?;
        install_statistics_evaluation_date(transaction.transaction(), &evaluation_date.to_string())
            .await
            .map_err(map_read_error)?;
        self.explain_computation_for_test(transaction.transaction(), sql, parameters)
            .await?;
        let rows = transaction
            .transaction()
            .query(sql, parameters)
            .await
            .map_err(map_statement_error)?;
        transaction.reset_policy_role().await.map_err(unavailable)?;
        transaction.commit().await.map_err(unavailable)?;
        Ok(rows)
    }

    #[must_use]
    pub fn new(
        pool: RuntimePool,
        registry: Arc<CompiledRegistry>,
        expected: ExpectedRegistryIdentity,
        lock_key: RegistryLockKey,
        lock_timeout: Duration,
        audit: RegistryAudit,
    ) -> Self {
        let computations = Arc::new(Semaphore::new(computation_limit(pool.status().max_size)));
        Self {
            pool,
            registry,
            expected,
            lock_key,
            lock_timeout,
            audit,
            idempotency: IdempotencyPolicy::default(),
            release_events: None,
            computations,
            #[cfg(feature = "postgres-test")]
            test_trace: None,
            #[cfg(feature = "postgres-test")]
            publish_pause: None,
            #[cfg(feature = "postgres-test")]
            withdrawal_pause: None,
            #[cfg(feature = "postgres-test")]
            computation_plans: None,
        }
    }

    /// Scope spent idempotency keys under the verified token issuer and keep
    /// held responses for the configured receipt horizon.
    #[must_use]
    pub fn with_idempotency_policy(mut self, policy: IdempotencyPolicy) -> Self {
        self.idempotency = policy;
        self
    }

    /// Bind the destinations release hooks deliver to and the event source
    /// every captured envelope carries. `instance_id` is the runtime file's
    /// `identity.instanceId`. Without this binding a release that a hook
    /// observes is refused rather than committed without its event.
    #[must_use]
    pub fn with_event_destinations(
        mut self,
        destinations: Option<Arc<ActivatedEventDestinationRegistry>>,
        instance_id: &str,
    ) -> Self {
        self.release_events = Some(ReleaseEventBinding {
            destinations,
            source: crate::hooks::delivery_source(&self.expected.package_id, instance_id),
        });
        self
    }

    /// Capture the release hook events of one release change inside the
    /// release transaction, after the idempotency result and before commit.
    async fn insert_release_events(
        &self,
        transaction: &tokio_postgres::Transaction<'_>,
        dataset: &CompiledStatisticalDataset,
        period_code: &str,
        version: i64,
        status: &str,
        transition: ReleaseEventTransition,
    ) -> Result<(), StatisticsServiceError> {
        let reference = release_reference_for(dataset, period_code);
        crate::release_hooks::insert_release_events(
            transaction,
            &self.registry,
            self.release_events
                .as_ref()
                .map(|binding| binding.source.as_str()),
            self.release_events
                .as_ref()
                .and_then(|binding| binding.destinations.as_deref()),
            crate::release_hooks::ReleaseEvent {
                dataset,
                period_code,
                version,
                status,
                transition,
                reference: &reference,
                package_revision: &self.expected.activation_id,
                schema_fingerprint: &self.expected.schema_fingerprint,
            },
        )
        .await
        .map_err(|_| StatisticsServiceError::Unavailable)
    }

    #[cfg(feature = "postgres-test")]
    #[doc(hidden)]
    #[must_use]
    pub fn with_trace_for_test(mut self, trace: Arc<std::sync::Mutex<Vec<String>>>) -> Self {
        self.test_trace = Some(trace);
        self
    }

    #[cfg(feature = "postgres-test")]
    #[doc(hidden)]
    #[must_use]
    pub fn with_publish_pause_for_test(mut self, pause: StatisticsPublishPause) -> Self {
        self.publish_pause = Some(pause);
        self
    }

    #[cfg(feature = "postgres-test")]
    #[doc(hidden)]
    #[must_use]
    pub fn with_withdrawal_pause_for_test(mut self, pause: StatisticsWithdrawalPause) -> Self {
        self.withdrawal_pause = Some(pause);
        self
    }

    fn trace_for_test(&self, stage: &'static str) {
        #[cfg(feature = "postgres-test")]
        if let Some(trace) = &self.test_trace {
            trace
                .lock()
                .expect("statistics test trace lock")
                .push(stage.to_owned());
        }
        #[cfg(not(feature = "postgres-test"))]
        let _ = stage;
    }

    fn trace_error_for_test(&self, stage: &'static str, error: &tokio_postgres::Error) {
        #[cfg(feature = "postgres-test")]
        if let Some(trace) = &self.test_trace {
            let detail = error.as_db_error().map_or_else(
                || error.to_string(),
                |database| {
                    format!(
                        "{} {} constraint={:?}",
                        database.code().code(),
                        database.message(),
                        database.constraint()
                    )
                },
            );
            trace
                .lock()
                .expect("statistics test trace lock")
                .push(format!("{stage}: {detail}"));
        }
        #[cfg(not(feature = "postgres-test"))]
        let _ = (stage, error);
    }

    /// Run every computation once more under `EXPLAIN ANALYZE` first and keep
    /// its plan, in the transaction and with the parameters it computes with.
    #[cfg(feature = "postgres-test")]
    #[doc(hidden)]
    #[must_use]
    pub fn with_computation_plans_for_test(
        mut self,
        plans: Arc<std::sync::Mutex<Vec<serde_json::Value>>>,
    ) -> Self {
        self.computation_plans = Some(plans);
        self
    }

    async fn explain_computation_for_test(
        &self,
        transaction: &tokio_postgres::Transaction<'_>,
        sql: &str,
        parameters: &[&(dyn ToSql + Sync)],
    ) -> Result<(), StatisticsServiceError> {
        #[cfg(feature = "postgres-test")]
        if let Some(plans) = &self.computation_plans {
            let plan = transaction
                .query_one(
                    &format!("EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) {sql}"),
                    parameters,
                )
                .await
                .map_err(map_statement_error)?
                .get(0);
            plans
                .lock()
                .expect("statistics computation plans lock")
                .push(plan);
        }
        #[cfg(not(feature = "postgres-test"))]
        let _ = (transaction, sql, parameters);
        Ok(())
    }

    async fn pause_before_persist_for_test(&self) {
        #[cfg(feature = "postgres-test")]
        if let Some(pause) = &self.publish_pause {
            pause.reached.add_permits(1);
            pause
                .resume
                .acquire()
                .await
                .expect("statistics publish pause remains open")
                .forget();
        }
    }

    async fn pause_before_withdrawal_persist_for_test(&self) {
        #[cfg(feature = "postgres-test")]
        if let Some(pause) = &self.withdrawal_pause {
            pause.reached.add_permits(1);
            pause
                .resume
                .acquire()
                .await
                .expect("statistics withdrawal pause remains open")
                .forget();
        }
    }

    pub(crate) fn audit(&self) -> &RegistryAudit {
        &self.audit
    }

    pub(crate) fn expected(&self) -> &ExpectedRegistryIdentity {
        &self.expected
    }

    pub async fn live(
        &self,
        request: StatisticsLiveRequest<'_>,
    ) -> Result<StatisticsDocument, StatisticsServiceError> {
        within_deadline(request.deadline, self.live_inner(request)).await
    }

    async fn live_inner(
        &self,
        request: StatisticsLiveRequest<'_>,
    ) -> Result<StatisticsDocument, StatisticsServiceError> {
        let dataset = self.live_dataset(request.dataset_id, request.context)?;
        let periods = requested_periods(dataset, request.from, request.to, request.today)?;
        enforce_response_cell_limit(dataset, periods.len())?;
        let computation = self
            .compute(
                dataset,
                request.context,
                &periods,
                request.today,
                request.deadline,
                false,
                false,
            )
            .await?;
        document_for(
            dataset,
            periods,
            computation.cells,
            None,
            Some(LiveDocument {
                evaluated_at: request.today.to_string(),
                access_profile: request.context.selected_profile().to_owned(),
            }),
            None,
            None,
        )
    }

    /// Exact values for ended periods, computed under the dataset's
    /// `exactReads` profile for a caller holding `read-exact`.
    pub async fn exact(
        &self,
        request: StatisticsExactRequest<'_>,
    ) -> Result<StatisticsDocument, StatisticsServiceError> {
        within_deadline(request.deadline, self.exact_inner(request)).await
    }

    async fn exact_inner(
        &self,
        request: StatisticsExactRequest<'_>,
    ) -> Result<StatisticsDocument, StatisticsServiceError> {
        let dataset = self.exact_dataset(request.dataset_id, request.context)?;
        let exact_reads = dataset
            .exact_reads
            .as_ref()
            .ok_or(StatisticsServiceError::Concealed)?;
        let periods = ended_periods(dataset, request.from, request.to, request.today)?;
        // A dependent dataset's values hold at one reference date, so the
        // range is one period evaluated at that period's reference date.
        let evaluation_date = if dataset.evaluation_date_dependent {
            match periods.as_slice() {
                [period] => period.reference_date,
                _ => return Err(StatisticsServiceError::QueryInvalid { field_path: "to" }),
            }
        } else {
            request.today
        };
        enforce_response_cell_limit(dataset, periods.len())?;
        // The caller authenticated under its own profile; the visibility
        // the values compute under is the anchor's, which the compiler
        // proved independent of the caller.
        let anchor = AuthorizedRequestContext::new(
            request.context.principal().map(str::to_owned),
            request.context.purpose().map(str::to_owned),
            exact_reads.access_profile.clone(),
            Default::default(),
        );
        let computation = self
            .compute(
                dataset,
                &anchor,
                &periods,
                evaluation_date,
                request.deadline,
                false,
                false,
            )
            .await?;
        document_for(
            dataset,
            periods,
            computation.cells,
            None,
            None,
            None,
            Some(ExactDocument {
                evaluated_at: evaluation_date.to_string(),
                access_profile: request.context.selected_profile().to_owned(),
            }),
        )
    }

    pub async fn publish(
        &self,
        request: StatisticsPublishRequest<'_>,
    ) -> Result<StatisticsMutationOutcome, StatisticsServiceError> {
        let commit = CommitReach::default();
        write_within_deadline(
            request.deadline,
            &commit,
            self.publish_inner(request, &commit),
        )
        .await
    }

    async fn publish_inner(
        &self,
        request: StatisticsPublishRequest<'_>,
        commit: &CommitReach,
    ) -> Result<StatisticsMutationOutcome, StatisticsServiceError> {
        let dataset = self.publisher_dataset(request.dataset_id, request.context)?;
        if let Some(response) = self.publish_replay(dataset, &request).await? {
            return Ok(response);
        }
        let period = release_period(dataset, request.period_code, request.today)?;
        let (effective_dataset, used_code_lists) = self
            .ensure_release_eligible(dataset, &period, request.status, request.deadline)
            .await?;
        let computation = self
            .compute(
                &effective_dataset,
                request.context,
                std::slice::from_ref(&period),
                period.reference_date,
                request.deadline,
                true,
                effective_dataset.releases_contributor_counts(),
            )
            .await
            .map_err(|error| map_period_computation_error(dataset, &effective_dataset, error))?;
        self.trace_for_test("publish.computed");
        self.pause_before_persist_for_test().await;
        self.persist_release(
            &effective_dataset,
            &used_code_lists,
            period,
            computation,
            request,
            commit,
        )
        .await
    }

    pub async fn withdraw(
        &self,
        request: StatisticsWithdrawalRequest<'_>,
    ) -> Result<StatisticsMutationOutcome, StatisticsServiceError> {
        let commit = CommitReach::default();
        write_within_deadline(
            request.deadline,
            &commit,
            self.withdraw_inner(request, &commit),
        )
        .await
    }

    async fn withdraw_inner(
        &self,
        request: StatisticsWithdrawalRequest<'_>,
        commit: &CommitReach,
    ) -> Result<StatisticsMutationOutcome, StatisticsServiceError> {
        let dataset = self.publisher_dataset(request.dataset_id, request.context)?;
        let reason_code = withdrawal_reason(request.reason);
        let claims = strict_claim_context(&self.registry, request.context, &dataset.unit_entity_id)
            .map_err(map_read_error)?;
        let response_fields = BTreeSet::new();
        let binding = IdempotencyBinding {
            key: request.idempotency_key,
            context: &claims,
            method: HttpMethod::Post,
            route: request.route_id,
            target_record: None,
            package_revision: &self.expected.activation_id,
            contract_reference: &crate::record_contract::dataset_contract(
                dataset,
                claims.access_profile(),
            ),
            response_fields: &response_fields,
            canonical_request_digest: request.canonical_request_digest,
            key_domain: IdempotencyKeyDomain::Caller,
        };
        let resolved = resolve_binding(self.audit.profile(), &self.idempotency, &binding)
            .map_err(map_idempotency)?;
        let mut client = self.pool.get().await.map_err(unavailable)?;
        let transaction = begin_record_transaction(
            &mut client,
            self.lock_key,
            self.lock_timeout.min(remaining_budget(request.deadline)?),
            &self.expected,
            &claims,
        )
        .await
        .map_err(unavailable)?;
        transaction
            .set_statement_budget(remaining_budget(request.deadline)?)
            .await
            .map_err(unavailable)?;
        if let Some(stored) = lock_and_load(transaction.transaction(), &resolved)
            .await
            .map_err(map_idempotency)?
        {
            let matches = matches!(
                stored.metadata,
                StoredResultMetadata::Release {
                    release_reference,
                    release_version,
                } if release_reference == release_reference_for(dataset, request.period_code)
                    && release_version == request.version
            );
            if !matches {
                transaction.rollback().await.map_err(unavailable)?;
                return Err(StatisticsServiceError::IdempotencyConflict);
            }
            transaction.commit().await.map_err(unavailable)?;
            return replayed_outcome(stored.response, dataset, request.period_code, None, 0);
        }
        // A withdrawal reaches every stored release. The period code is not
        // read against the active granularity or first period: an earlier
        // definition can have used another, and its releases stay readable.
        if infer_period_granularity(request.period_code).is_none() || request.version <= 0 {
            transaction.rollback().await.map_err(unavailable)?;
            return Err(StatisticsServiceError::Concealed);
        }
        self.pause_before_withdrawal_persist_for_test().await;
        lock_release_key(transaction.transaction(), dataset, request.period_code).await?;
        let state = transaction
            .transaction()
            .query_opt(
                "SELECT version.release_version, version.release_status,
                        version.snapshot_reference::text, version.computed_at,
                        version.package_digest, version.definition_digest,
                        version.content_digest, withdrawal.reason_code,
                        withdrawal.withdrawn_at
                   FROM registry_internal.registry_statistical_release_versions AS version
              LEFT JOIN registry_internal.registry_statistical_release_withdrawals AS withdrawal
                     USING (dataset_id, period_code, release_version)
                  WHERE version.dataset_id = $1 AND version.period_code = $2
                    AND version.release_version = $3",
                &[&dataset.id, &request.period_code, &request.version],
            )
            .await
            .map_err(unavailable)?;
        // The stored definition is not compared with the active one: a release
        // must stay withdrawable after its dataset's definition has changed.
        let Some(state) = state else {
            transaction.rollback().await.map_err(unavailable)?;
            return Err(StatisticsServiceError::Concealed);
        };
        if state.get::<_, Option<String>>(7).is_some() {
            transaction.rollback().await.map_err(unavailable)?;
            return Err(StatisticsServiceError::ReleaseRefused(
                StatisticsReleaseRefusal::AlreadyWithdrawn,
            ));
        }
        let changed: bool = transaction
            .transaction()
            .query_one(
                "SELECT registry_internal.withdraw_statistical_release($1, $2, $3, $4)",
                &[
                    &dataset.id,
                    &request.period_code,
                    &request.version,
                    &reason_code,
                ],
            )
            .await
            .map_err(unavailable)?
            .get(0);
        if !changed {
            transaction.rollback().await.map_err(unavailable)?;
            return Err(StatisticsServiceError::ReleaseRefused(
                StatisticsReleaseRefusal::AlreadyWithdrawn,
            ));
        }
        let withdrawn_at = transaction
            .transaction()
            .query_one(
                "SELECT withdrawn_at
                   FROM registry_internal.registry_statistical_release_withdrawals
                  WHERE dataset_id = $1 AND period_code = $2 AND release_version = $3",
                &[&dataset.id, &request.period_code, &request.version],
            )
            .await
            .map_err(unavailable)?
            .get::<_, DateTime<Utc>>(0);
        let header = header_from_row(
            dataset,
            request.period_code,
            &state,
            Some(WithdrawalDocument {
                withdrawn_at: withdrawn_at.to_rfc3339(),
                reason: request.reason,
            }),
        )?;
        let response =
            held_json_response(200, &serde_json::to_value(&header).map_err(unavailable)?)?;
        insert_result(
            transaction.transaction(),
            &resolved,
            &StoredResultMetadata::Release {
                release_reference: release_reference_for(dataset, request.period_code),
                release_version: request.version,
            },
            &response,
        )
        .await
        .map_err(map_idempotency)?;
        self.insert_release_events(
            transaction.transaction(),
            dataset,
            request.period_code,
            request.version,
            &state.get::<_, String>(1),
            ReleaseEventTransition::Withdrawn,
        )
        .await?;
        commit_release_write(transaction, commit).await?;
        Ok(StatisticsMutationOutcome {
            response,
            replayed: false,
            header,
            result_count: 0,
        })
    }

    pub async fn read_version(
        &self,
        request: StatisticsVersionReadRequest<'_>,
    ) -> Result<StatisticsStoredDocument, StatisticsServiceError> {
        within_deadline(request.deadline, self.read_version_inner(request)).await
    }

    async fn read_version_inner(
        &self,
        request: StatisticsVersionReadRequest<'_>,
    ) -> Result<StatisticsStoredDocument, StatisticsServiceError> {
        let dataset = self.reader_dataset(request.dataset_id, request.context)?;
        if request
            .definition_digest
            .is_some_and(|digest| !is_valid_sha256_digest(digest))
        {
            return Err(StatisticsServiceError::QueryInvalid {
                field_path: "definitionDigest",
            });
        }
        let target_digest = request
            .definition_digest
            .unwrap_or(dataset.definition_digest.as_str());
        let is_active = target_digest == dataset.definition_digest;
        if is_active {
            let _period = release_period(dataset, request.period_code, NaiveDate::MAX)?;
            if request.period_code < first_period(dataset).as_str() {
                return Err(StatisticsServiceError::Concealed);
            }
        } else if infer_period_granularity(request.period_code).is_none() {
            return Err(StatisticsServiceError::Concealed);
        }
        if request.version.is_some_and(|version| version <= 0) {
            return Err(StatisticsServiceError::Concealed);
        }
        let mut client = self.pool.get().await.map_err(unavailable)?;
        let transaction = begin_release_transaction(
            &mut client,
            self.lock_key,
            self.lock_timeout,
            &self.expected,
            request.deadline,
        )
        .await?;
        let status = selection_status(request.selection);
        let parameters: [&(dyn ToSql + Sync); 5] = [
            &dataset.id,
            &request.period_code,
            &target_digest,
            &request.version,
            &status,
        ];
        let row = transaction
            .query_opt(
                "SELECT version.release_version, version.release_status,
                        version.snapshot_reference::text, version.computed_at,
                        version.package_digest, version.definition_digest,
                        version.content_digest, withdrawal.reason_code,
                        withdrawal.withdrawn_at, content.document
                   FROM registry_internal.registry_statistical_release_versions AS version
              LEFT JOIN registry_internal.registry_statistical_release_withdrawals AS withdrawal
                     USING (dataset_id, period_code, release_version)
              LEFT JOIN registry_internal.registry_statistical_release_contents AS content
                     USING (dataset_id, period_code, release_version)
                  WHERE version.dataset_id = $1 AND version.period_code = $2
                    AND version.definition_digest = $3
                    AND ($4::bigint IS NULL OR version.release_version = $4)
                    AND ($5::text IS NULL OR version.release_status = $5)
                    AND ($4::bigint IS NOT NULL OR withdrawal.dataset_id IS NULL)
               ORDER BY version.release_version DESC LIMIT 1",
                &parameters,
            )
            .await
            .map_err(unavailable)?;
        let Some(row) = row else {
            transaction.rollback().await.map_err(unavailable)?;
            return Err(StatisticsServiceError::Concealed);
        };
        let reason = row.get::<_, Option<String>>(7);
        if let Some(reason_code) = reason {
            transaction.rollback().await.map_err(unavailable)?;
            return Err(StatisticsServiceError::VersionWithdrawn { reason_code });
        }
        let bytes = row
            .get::<_, Option<Vec<u8>>>(9)
            .ok_or(StatisticsServiceError::Unavailable)?;
        let header = header_from_row(dataset, request.period_code, &row, None)?;
        let expected_digest = header
            .content_digest
            .as_deref()
            .ok_or(StatisticsServiceError::Unavailable)?;
        let verified = decode_and_verify_stored_document(&bytes, expected_digest)
            .map_err(map_statistics_error)?;
        if header.definition_digest != target_digest
            || verified.document.dataset.id != dataset.id
            || verified.document.dataset.definition_digest != target_digest
            || verified.document.periods.len() != 1
            || verified.document.periods[0].code != request.period_code
        {
            return Err(StatisticsServiceError::Unavailable);
        }
        if below_minimum_count_floor(&verified.document) {
            return Err(StatisticsServiceError::Concealed);
        }
        let response_bytes = if verified.is_current_format {
            bytes
        } else {
            canonical_document(&verified.document).map_err(map_statistics_error)?
        };
        transaction.commit().await.map_err(unavailable)?;
        Ok(StatisticsStoredDocument {
            header,
            bytes: response_bytes,
        })
    }

    pub async fn list_releases(
        &self,
        request: StatisticsReleaseListRequest<'_>,
    ) -> Result<StatisticsReleasePage, StatisticsServiceError> {
        within_deadline(request.deadline, self.list_releases_inner(request)).await
    }

    async fn list_releases_inner(
        &self,
        request: StatisticsReleaseListRequest<'_>,
    ) -> Result<StatisticsReleasePage, StatisticsServiceError> {
        let dataset = self.reader_dataset(request.dataset_id, request.context)?;
        if request
            .definition_digest
            .is_some_and(|digest| !is_valid_sha256_digest(digest))
        {
            return Err(StatisticsServiceError::QueryInvalid {
                field_path: "definitionDigest",
            });
        }
        if request.limit == 0 || request.limit > 100 {
            return Err(StatisticsServiceError::QueryInvalid {
                field_path: "limit",
            });
        }
        let target_digest = request
            .definition_digest
            .unwrap_or(dataset.definition_digest.as_str());
        let min_period =
            (target_digest == dataset.definition_digest).then_some(first_period(dataset).as_str());
        let (after_period, after_version) = if let Some(after) = &request.after {
            let version =
                i64::try_from(after.version).map_err(|_| StatisticsServiceError::QueryInvalid {
                    field_path: "cursor",
                })?;
            (Some(after.period.as_str()), Some(version))
        } else {
            (None, None)
        };
        let mut client = self.pool.get().await.map_err(unavailable)?;
        let transaction = begin_release_transaction(
            &mut client,
            self.lock_key,
            self.lock_timeout,
            &self.expected,
            request.deadline,
        )
        .await?;
        let fetch = i64::from(request.limit) + 1;
        let parameters: [&(dyn ToSql + Sync); 6] = [
            &dataset.id,
            &target_digest,
            &after_period,
            &after_version,
            &fetch,
            &min_period,
        ];
        let rows = transaction
            .query(
                "SELECT version.period_code, version.release_version, version.release_status,
                        version.snapshot_reference::text, version.computed_at,
                        version.package_digest, version.definition_digest,
                        version.content_digest, withdrawal.reason_code,
                        withdrawal.withdrawn_at
                   FROM registry_internal.registry_statistical_release_versions AS version
              LEFT JOIN registry_internal.registry_statistical_release_withdrawals AS withdrawal
                     USING (dataset_id, period_code, release_version)
                  WHERE version.dataset_id = $1 AND version.definition_digest = $2
                    AND ($6::text IS NULL OR version.period_code >= $6)
                    AND ($3::text IS NULL OR
                         (version.period_code, version.release_version)
                           < ($3::text, $4::bigint))
               ORDER BY version.period_code DESC, version.release_version DESC
                  LIMIT $5",
                &parameters,
            )
            .await
            .map_err(unavailable)?;
        let has_more = rows.len() > usize::from(request.limit);
        let mut headers = Vec::with_capacity(rows.len().min(usize::from(request.limit)));
        for row in rows.into_iter().take(usize::from(request.limit)) {
            let reason = row.get::<_, Option<String>>(8);
            let withdrawn_at = row.get::<_, Option<DateTime<Utc>>>(9);
            let withdrawn = withdrawal(reason, withdrawn_at)?;
            headers.push(ReleaseVersionHeader {
                dataset: dataset.id.clone(),
                period: row.get(0),
                version: u64::try_from(row.get::<_, i64>(1))
                    .map_err(|_| StatisticsServiceError::Unavailable)?,
                status: parse_release_status(row.get::<_, String>(2).as_str())?,
                snapshot: snapshot_reference(row.get::<_, Option<String>>(3))?,
                computed_at: row.get::<_, DateTime<Utc>>(4).to_rfc3339(),
                package_digest: row.get(5),
                definition_digest: row.get(6),
                content_digest: withdrawn.is_none().then(|| row.get(7)),
                withdrawal: withdrawn,
            });
        }
        let next =
            has_more
                .then(|| headers.last())
                .flatten()
                .map(|header| StatisticsReleaseListCursor {
                    period: header.period.clone(),
                    version: header.version,
                });
        transaction.commit().await.map_err(unavailable)?;
        Ok(StatisticsReleasePage {
            items: headers,
            has_more,
            next,
        })
    }

    pub async fn list_release_definitions(
        &self,
        request: StatisticsReleaseDefinitionsRequest<'_>,
    ) -> Result<Vec<ReleaseDefinitionSummary>, StatisticsServiceError> {
        within_deadline(
            request.deadline,
            self.list_release_definitions_inner(request),
        )
        .await
    }

    async fn list_release_definitions_inner(
        &self,
        request: StatisticsReleaseDefinitionsRequest<'_>,
    ) -> Result<Vec<ReleaseDefinitionSummary>, StatisticsServiceError> {
        let dataset = self.reader_dataset(request.dataset_id, request.context)?;
        let mut client = self.pool.get().await.map_err(unavailable)?;
        let transaction = begin_release_transaction(
            &mut client,
            self.lock_key,
            self.lock_timeout,
            &self.expected,
            request.deadline,
        )
        .await?;
        let rows = transaction
            .query(
                "SELECT version.definition_digest,
                        min(version.period_code),
                        max(version.period_code),
                        count(*)::bigint,
                        count(withdrawal.dataset_id)::bigint
                   FROM registry_internal.registry_statistical_release_versions AS version
              LEFT JOIN registry_internal.registry_statistical_release_withdrawals AS withdrawal
                     USING (dataset_id, period_code, release_version)
                  WHERE version.dataset_id = $1
                    AND (version.definition_digest <> $2 OR version.period_code >= $3)
               GROUP BY version.definition_digest
               ORDER BY (version.definition_digest = $2) DESC,
                        max(version.created_at) DESC,
                        version.definition_digest ASC
                  LIMIT 100",
                &[
                    &dataset.id,
                    &dataset.definition_digest,
                    first_period(dataset),
                ],
            )
            .await
            .map_err(unavailable)?;
        let mut definitions = Vec::with_capacity(rows.len());
        for row in rows {
            let definition_digest: String = row.get(0);
            let active = definition_digest == dataset.definition_digest;
            definitions.push(ReleaseDefinitionSummary {
                definition_digest,
                active,
                first_period: row.get(1),
                last_period: row.get(2),
                releases: u64::try_from(row.get::<_, i64>(3))
                    .map_err(|_| StatisticsServiceError::Unavailable)?,
                withdrawn: u64::try_from(row.get::<_, i64>(4))
                    .map_err(|_| StatisticsServiceError::Unavailable)?,
            });
        }
        transaction.commit().await.map_err(unavailable)?;
        Ok(definitions)
    }

    pub async fn read_series(
        &self,
        request: StatisticsSeriesRequest<'_>,
    ) -> Result<StatisticsDocument, StatisticsServiceError> {
        within_deadline(request.deadline, self.read_series_inner(request)).await
    }

    async fn read_series_inner(
        &self,
        request: StatisticsSeriesRequest<'_>,
    ) -> Result<StatisticsDocument, StatisticsServiceError> {
        let dataset = self.reader_dataset(request.dataset_id, request.context)?;
        if request
            .definition_digest
            .is_some_and(|digest| !is_valid_sha256_digest(digest))
        {
            return Err(StatisticsServiceError::QueryInvalid {
                field_path: "definitionDigest",
            });
        }
        let target_digest = request
            .definition_digest
            .unwrap_or(dataset.definition_digest.as_str());
        let is_active = target_digest == dataset.definition_digest;
        let target_granularity = if is_active {
            granularity(dataset)
        } else {
            infer_period_granularity(request.from)
                .ok_or(StatisticsServiceError::QueryInvalid { field_path: "from" })?
        };
        let periods = period_range(target_granularity, request.from, request.to, request.today)
            .map_err(|error| map_period_range_error(error, request.from, request.to))?;
        if is_active {
            enforce_first_period(dataset, &periods)?;
        }
        let period_codes = periods
            .iter()
            .map(|period| period.code.clone())
            .collect::<Vec<_>>();
        let mut client = self.pool.get().await.map_err(unavailable)?;
        let transaction = begin_release_transaction(
            &mut client,
            self.lock_key,
            self.lock_timeout,
            &self.expected,
            request.deadline,
        )
        .await?;
        let status = selection_status(request.selection);
        let fetch_limit = if is_active {
            i64::try_from(series_release_fetch_limit(dataset)?)
                .map_err(|_| StatisticsServiceError::Unavailable)?
        } else {
            i64::try_from(periods.len()).map_err(|_| StatisticsServiceError::Unavailable)?
        };
        // The active dataset says how many cells a release holds, which bounds
        // the releases fetched. An earlier definition's size is known only from
        // its stored documents, so their stored bytes bound the fetch: the
        // database returns releases until the document byte limit is passed.
        let stored_byte_limit = (!is_active)
            .then(|| i64::try_from(crate::compiler::MAX_STATISTICAL_RELEASE_DOCUMENT_BYTES))
            .transpose()
            .map_err(|_| StatisticsServiceError::Unavailable)?;
        let parameters: [&(dyn ToSql + Sync); 6] = [
            &dataset.id,
            &target_digest,
            &period_codes,
            &status,
            &fetch_limit,
            &stored_byte_limit,
        ];
        let rows = transaction
            .query(
                "SELECT period_code, release_version, release_status, snapshot_reference,
                        content_digest, document
                   FROM (
                     SELECT latest.*,
                            coalesce(sum(octet_length(latest.document)) OVER (
                                ORDER BY latest.period_code
                                ROWS BETWEEN UNBOUNDED PRECEDING AND 1 PRECEDING
                            ), 0) AS stored_bytes_before
                       FROM (
                         SELECT DISTINCT ON (version.period_code)
                                version.period_code, version.release_version,
                                version.release_status,
                                version.snapshot_reference::text AS snapshot_reference,
                                version.content_digest, content.document
                           FROM registry_internal.registry_statistical_release_versions AS version
                           JOIN registry_internal.registry_statistical_release_contents AS content
                             USING (dataset_id, period_code, release_version)
                      LEFT JOIN registry_internal.registry_statistical_release_withdrawals
                                AS withdrawal
                             USING (dataset_id, period_code, release_version)
                          WHERE version.dataset_id = $1 AND version.definition_digest = $2
                            AND version.period_code = ANY($3)
                            AND ($4::text IS NULL OR version.release_status = $4)
                            AND withdrawal.dataset_id IS NULL
                       ORDER BY version.period_code, version.release_version DESC
                       ) AS latest
                   ) AS bounded
                  WHERE $6::bigint IS NULL OR stored_bytes_before <= $6
               ORDER BY period_code
                  LIMIT $5",
                &parameters,
            )
            .await
            .map_err(unavailable)?;
        if !is_active {
            if rows.is_empty() {
                transaction.rollback().await.map_err(unavailable)?;
                return Err(StatisticsServiceError::Concealed);
            }
            let stored_bytes = rows.iter().try_fold(0_usize, |sum, row| {
                sum.checked_add(row.get::<_, &[u8]>(5).len())
            });
            if stored_bytes
                .is_none_or(|bytes| bytes > crate::compiler::MAX_STATISTICAL_RELEASE_DOCUMENT_BYTES)
            {
                transaction.rollback().await.map_err(unavailable)?;
                return Err(StatisticsServiceError::QueryInvalid {
                    field_path: "period",
                });
            }
        }
        let mut versions = BTreeMap::new();
        let mut merged_tables: Option<Vec<StatisticsTable>> = is_active.then(|| {
            let dim_ids: Vec<String> = dataset
                .dimensions
                .iter()
                .map(|dimension| dimension.field.clone())
                .collect();
            cube_table_specs(&dim_ids)
                .into_iter()
                .map(|(id, dimensions)| StatisticsTable {
                    id,
                    dimensions,
                    cells: Vec::new(),
                })
                .collect()
        });
        let mut stored_dataset: Option<DatasetDocument> = None;
        let mut stored_disclosure: Option<DisclosureDocument> = None;
        let mut latest_dimensions: Option<Vec<DimensionDocument>> = None;
        let mut total_cells = 0_usize;
        for row in rows {
            let period_code = row.get::<_, String>(0);
            let version = row.get::<_, i64>(1);
            let status = parse_release_status(row.get::<_, String>(2).as_str())?;
            let snapshot = snapshot_reference(row.get::<_, Option<String>>(3))?;
            let content_digest = row.get::<_, String>(4);
            let bytes = row.get::<_, Vec<u8>>(5);
            let verified = decode_and_verify_stored_document(&bytes, &content_digest)
                .map_err(map_statistics_error)?;
            let document = verified.document;
            if below_minimum_count_floor(&document) {
                return Err(StatisticsServiceError::Concealed);
            }
            if document.dataset.definition_digest != target_digest
                || document.dataset.id != dataset.id
                || document.dataset.granularity != target_granularity
                || document.periods.len() != 1
                || document.periods[0].code != period_code
            {
                return Err(StatisticsServiceError::Unavailable);
            }
            if !is_active {
                let Some(disclosure) = document.disclosure else {
                    return Err(StatisticsServiceError::Unavailable);
                };
                match &stored_dataset {
                    Some(expected) if *expected != document.dataset => {
                        return Err(StatisticsServiceError::Unavailable);
                    }
                    None => stored_dataset = Some(document.dataset),
                    _ => {}
                }
                match &stored_disclosure {
                    Some(expected) if *expected != disclosure => {
                        return Err(StatisticsServiceError::Unavailable);
                    }
                    None => stored_disclosure = Some(disclosure),
                    _ => {}
                }
                latest_dimensions = Some(document.dimensions);
            }
            let tables = merged_tables.get_or_insert_with(|| {
                document
                    .tables
                    .iter()
                    .map(|table| StatisticsTable {
                        id: table.id.clone(),
                        dimensions: table.dimensions.clone(),
                        cells: Vec::new(),
                    })
                    .collect()
            });
            if document.tables.len() != tables.len() {
                return Err(StatisticsServiceError::Unavailable);
            }
            for (target, source) in tables.iter_mut().zip(document.tables) {
                if target.id != source.id || target.dimensions != source.dimensions {
                    return Err(StatisticsServiceError::Unavailable);
                }
                total_cells = total_cells
                    .checked_add(source.cells.len())
                    .ok_or(StatisticsServiceError::Unavailable)?;
                target.cells.extend(source.cells);
            }
            if total_cells > MAX_CELLS_PER_RESPONSE {
                return Err(StatisticsServiceError::QueryInvalid {
                    field_path: "period",
                });
            }
            versions.insert(
                period_code,
                PeriodVersionHeader {
                    version: u64::try_from(version)
                        .map_err(|_| StatisticsServiceError::Unavailable)?,
                    status,
                    content_digest,
                    snapshot,
                },
            );
        }
        transaction.commit().await.map_err(unavailable)?;
        let merged_tables = merged_tables.ok_or(StatisticsServiceError::Unavailable)?;
        let mut document = if is_active {
            document_for_tables(
                dataset,
                periods,
                merged_tables,
                None,
                None,
                Some(DisclosureDocument::for_release(
                    &dataset.disclosure,
                    dataset.sum_disclosure.as_ref(),
                )),
                None,
            )?
        } else {
            StatisticsDocument {
                format: STATISTICS_DOCUMENT_FORMAT_V2.to_owned(),
                dataset: stored_dataset.ok_or(StatisticsServiceError::Unavailable)?,
                periods: periods.iter().map(PeriodDocument::from).collect(),
                dimensions: latest_dimensions.ok_or(StatisticsServiceError::Unavailable)?,
                tables: merged_tables,
                release: None,
                live: None,
                exact: None,
                disclosure: stored_disclosure,
                selection: None,
            }
        };
        for period in &mut document.periods {
            period.version = versions.remove(&period.code);
        }
        Ok(document)
    }

    /// The cells one read of `dataset_id` would return under `filter`,
    /// counted before any statement runs: its periods times the cells per
    /// period the selection keeps. The single read's work bounds are
    /// unchanged by a selection. A read this count cannot be made for, an
    /// unknown dataset or an invalid period range, is refused by the read
    /// itself and predicts no cells.
    pub fn predicted_cells(
        &self,
        dataset_id: &str,
        periods: ReadPeriods<'_>,
        filter: &CellFilter,
        today: NaiveDate,
    ) -> usize {
        let Ok(dataset) = self.dataset(dataset_id) else {
            return 0;
        };
        let period_count = match periods {
            ReadPeriods::Live { from, to } => requested_periods(dataset, from, to, today)
                .map(|periods| periods.len())
                .unwrap_or(0),
            ReadPeriods::Exact {
                from: Some(from),
                to: Some(to),
            } => ended_periods(dataset, from, to, today)
                .map(|periods| periods.len())
                .unwrap_or(0),
            ReadPeriods::Series {
                from: Some(from),
                to: Some(to),
            } => period_range(granularity(dataset), from, to, today)
                .map(|periods| periods.len())
                .unwrap_or(0),
            ReadPeriods::Exact { .. } | ReadPeriods::Series { .. } => 0,
            ReadPeriods::Release => 1,
        };
        period_count
            .saturating_mul(filter.cells_per_period(&dataset.measures, &dimensions(dataset)))
    }

    fn dataset(&self, id: &str) -> Result<&CompiledStatisticalDataset, StatisticsServiceError> {
        self.registry
            .statistical_datasets()
            .get(id)
            .ok_or(StatisticsServiceError::Concealed)
    }

    fn live_dataset(
        &self,
        id: &str,
        context: &AuthorizedRequestContext,
    ) -> Result<&CompiledStatisticalDataset, StatisticsServiceError> {
        let dataset = self.dataset(id)?;
        dataset
            .live_profiles
            .contains(context.selected_profile())
            .then_some(dataset)
            .ok_or(StatisticsServiceError::Concealed)
    }

    fn exact_dataset(
        &self,
        id: &str,
        context: &AuthorizedRequestContext,
    ) -> Result<&CompiledStatisticalDataset, StatisticsServiceError> {
        let dataset = self.dataset(id)?;
        dataset
            .exact_reads
            .as_ref()
            .is_some_and(|exact| exact.readers.contains(context.selected_profile()))
            .then_some(dataset)
            .ok_or(StatisticsServiceError::Concealed)
    }

    fn publisher_dataset(
        &self,
        id: &str,
        context: &AuthorizedRequestContext,
    ) -> Result<&CompiledStatisticalDataset, StatisticsServiceError> {
        let dataset = self.dataset(id)?;
        dataset
            .releases
            .as_ref()
            .is_some_and(|release| release.publisher == context.selected_profile())
            .then_some(dataset)
            .ok_or(StatisticsServiceError::Concealed)
    }

    fn reader_dataset(
        &self,
        id: &str,
        context: &AuthorizedRequestContext,
    ) -> Result<&CompiledStatisticalDataset, StatisticsServiceError> {
        let dataset = self.dataset(id)?;
        let profile = context.selected_profile();
        let allowed = dataset.releases.as_ref().is_some_and(|release| {
            release.readers.contains(profile)
                || release.publisher == profile
                || dataset.live_profiles.contains(profile)
        });
        allowed
            .then_some(dataset)
            .ok_or(StatisticsServiceError::Concealed)
    }
}

async fn revalidate_snapshot_for_persist(
    transaction: &tokio_postgres::Transaction<'_>,
    captured_head: i64,
    snapshot: Option<String>,
) -> Result<Option<String>, StatisticsServiceError> {
    let Some(snapshot) = snapshot else {
        // Publication computed while coverage was unavailable. A later
        // rebaseline must not retroactively attach a bookmark to those counts.
        return Ok(None);
    };
    let reference =
        SnapshotReference::parse(&snapshot).map_err(|_| StatisticsServiceError::Unavailable)?;
    let row = transaction
        .query_opt(
            "SELECT head.history_lineage, head.latest_position,
                    head.coverage_baseline_position, head.coverage_ready,
                    head.unavailable_after_position,
                    commit.commit_position, commit.history_lineage
               FROM registry_internal.registry_commit_head AS head
          LEFT JOIN registry_internal.registry_revision_commits AS commit
                 ON commit.snapshot_reference = $1
              WHERE head.singleton",
            &[&reference.uuid()],
        )
        .await
        .map_err(unavailable)?
        .ok_or(StatisticsServiceError::Unavailable)?;
    let head_lineage = row.get::<_, uuid::Uuid>(0);
    let latest_position = row.get::<_, i64>(1);
    let coverage_baseline = row.get::<_, i64>(2);
    let coverage_ready = row.get::<_, bool>(3);
    let unavailable_after = row.get::<_, Option<i64>>(4);
    let position = row
        .get::<_, Option<i64>>(5)
        .ok_or(StatisticsServiceError::Unavailable)?;
    let lineage = row
        .get::<_, Option<uuid::Uuid>>(6)
        .ok_or(StatisticsServiceError::Unavailable)?;
    if lineage != head_lineage || position > latest_position || position != captured_head {
        return Err(StatisticsServiceError::Unavailable);
    }
    if !coverage_ready
        || position < coverage_baseline
        || unavailable_after.is_some_and(|boundary| position > boundary)
    {
        Ok(None)
    } else {
        Ok(Some(snapshot))
    }
}

/// What `prepare_release` found; see there.
struct PreparedRelease {
    document: StatisticsDocument,
    suppressions: Vec<CellSuppression>,
    version: i64,
    history_head: i64,
    snapshot: Option<String>,
}

struct Computation {
    cells: Vec<Cell>,
    /// The disclosure inputs of each cell, in cell order, for a protected
    /// release. Never part of a document.
    inputs: Option<Vec<CellDisclosureInput>>,
    history_head: Option<i64>,
    snapshot: Option<String>,
}

impl PostgresStatisticsService {
    async fn ensure_release_eligible(
        &self,
        dataset: &CompiledStatisticalDataset,
        period: &Period,
        status: ReleaseStatus,
        deadline: tokio::time::Instant,
    ) -> Result<
        (
            CompiledStatisticalDataset,
            BTreeMap<String, ReleaseCodeList>,
        ),
        StatisticsServiceError,
    > {
        if !period.ended {
            return Err(StatisticsServiceError::ReleaseRefused(
                StatisticsReleaseRefusal::PeriodNotEnded,
            ));
        }
        if period.code < *first_period(dataset) {
            return Err(StatisticsServiceError::ReleaseRefused(
                StatisticsReleaseRefusal::BeforeFirstPeriod,
            ));
        }
        let mut client = self.pool.get().await.map_err(unavailable)?;
        let transaction = begin_release_transaction(
            &mut client,
            self.lock_key,
            self.lock_timeout,
            &self.expected,
            deadline,
        )
        .await?;
        if status == ReleaseStatus::Provisional {
            let exists = transaction
                .query_one(
                    "SELECT EXISTS (
                         SELECT 1
                           FROM registry_internal.registry_statistical_release_versions
                          WHERE dataset_id = $1 AND period_code = $2
                            AND definition_digest = $3 AND release_status = 'final'
                     )",
                    &[&dataset.id, &period.code, &dataset.definition_digest],
                )
                .await
                .map_err(unavailable)?
                .get::<_, bool>(0);
            if exists {
                transaction.rollback().await.map_err(unavailable)?;
                return Err(StatisticsServiceError::ReleaseRefused(
                    StatisticsReleaseRefusal::ProvisionalAfterFinal,
                ));
            }
        }
        if let Err(error) =
            ensure_no_earlier_series_serves_period(&transaction, dataset, &period.code).await
        {
            transaction.rollback().await.map_err(unavailable)?;
            return Err(error);
        }
        if let Err(error) = ensure_active_code_lists_cover_series(&transaction, dataset).await {
            transaction.rollback().await.map_err(unavailable)?;
            return Err(error);
        }
        let fixed_lists = read_period_code_lists(&transaction, dataset, &period.code).await?;
        transaction.commit().await.map_err(unavailable)?;
        dataset_for_period_lists(dataset, fixed_lists.as_ref())
    }
}

/// When computation ran on a period's fixed code list that is shorter than the
/// active list for dimension `D` and failed with a domain violation on `D`,
/// report the release refusal instead of an internal store fault.
fn map_period_computation_error(
    active: &CompiledStatisticalDataset,
    effective: &CompiledStatisticalDataset,
    error: StatisticsServiceError,
) -> StatisticsServiceError {
    if let StatisticsServiceError::DomainViolation { ref dimension, .. } = error {
        let period_shorter = effective
            .dimensions
            .iter()
            .find(|item| item.field == *dimension)
            .zip(
                active
                    .dimensions
                    .iter()
                    .find(|item| item.field == *dimension),
            )
            .is_some_and(|(period_dim, active_dim)| {
                period_dim.codes.len() < active_dim.codes.len()
            });
        if period_shorter {
            return StatisticsServiceError::ReleaseRefused(
                StatisticsReleaseRefusal::CodeOutsidePeriodList {
                    dimension: dimension.clone(),
                },
            );
        }
    }
    error
}

/// Refuse a protected dataset from publishing or dry-running a period while
/// another series of the same dataset still has an unwithdrawn release for it.
async fn ensure_no_earlier_series_serves_period(
    transaction: &tokio_postgres::Transaction<'_>,
    dataset: &CompiledStatisticalDataset,
    period_code: &str,
) -> Result<(), StatisticsServiceError> {
    if !matches!(
        dataset.disclosure,
        DisclosureMethod::MinimumCountAndRounding { .. }
    ) {
        return Ok(());
    }
    let served: bool = transaction
        .query_one(
            "SELECT EXISTS (
                 SELECT 1
                   FROM registry_internal.registry_statistical_release_versions AS version
                   JOIN registry_internal.registry_statistical_release_contents AS content
                     USING (dataset_id, period_code, release_version)
              LEFT JOIN registry_internal.registry_statistical_release_withdrawals AS withdrawal
                     USING (dataset_id, period_code, release_version)
                  WHERE version.dataset_id = $1
                    AND version.period_code = $2
                    AND version.definition_digest <> $3
                    AND withdrawal.dataset_id IS NULL
             )",
            &[&dataset.id, &period_code, &dataset.definition_digest],
        )
        .await
        .map_err(unavailable)?
        .get(0);
    if served {
        return Err(StatisticsServiceError::ReleaseRefused(
            StatisticsReleaseRefusal::PeriodServedByEarlierSeries,
        ));
    }
    Ok(())
}

/// Refuse when any active vocabulary dimension lacks a code carried by a stored
/// release of the same series, withdrawn releases included.
async fn ensure_active_code_lists_cover_series(
    transaction: &tokio_postgres::Transaction<'_>,
    active_dataset: &CompiledStatisticalDataset,
) -> Result<(), StatisticsServiceError> {
    if !active_dataset.dimensions.iter().any(|dimension| {
        matches!(
            dimension.domain,
            crate::model::CompiledStatisticalDimensionDomain::Vocabulary { .. }
        )
    }) {
        return Ok(());
    }
    let rows = transaction
        .query(
            "SELECT DISTINCT dim.key, code.value
               FROM registry_internal.registry_statistical_release_versions AS version,
                    LATERAL jsonb_each(version.code_lists) AS dim(key, entry),
                    LATERAL jsonb_array_elements_text(dim.entry -> 'codes') AS code(value)
              WHERE version.dataset_id = $1
                AND version.definition_digest = $2
                AND version.code_lists IS NOT NULL
              ORDER BY dim.key, code.value",
            &[&active_dataset.id, &active_dataset.definition_digest],
        )
        .await
        .map_err(unavailable)?;
    let mut stored_by_dimension: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for row in rows {
        stored_by_dimension
            .entry(row.get::<_, String>(0))
            .or_default()
            .push(row.get::<_, String>(1));
    }
    for dimension in &active_dataset.dimensions {
        if !matches!(
            dimension.domain,
            crate::model::CompiledStatisticalDimensionDomain::Vocabulary { .. }
        ) {
            continue;
        }
        let Some(stored_codes) = stored_by_dimension.get(&dimension.field) else {
            continue;
        };
        let active: BTreeSet<&str> = dimension.codes.iter().map(String::as_str).collect();
        let missing_codes: Vec<String> = stored_codes
            .iter()
            .filter(|code| !active.contains(code.as_str()))
            .take(5)
            .cloned()
            .collect();
        if !missing_codes.is_empty() {
            return Err(StatisticsServiceError::ReleaseRefused(
                StatisticsReleaseRefusal::CodeRemovedFromList {
                    dimension: dimension.field.clone(),
                    missing_codes,
                },
            ));
        }
    }
    Ok(())
}

/// Read the code lists fixed by the first stored release of `(dataset, period)`
/// in the active series. Withdrawn releases keep their header row and still fix
/// the period's lists.
async fn read_period_code_lists(
    transaction: &tokio_postgres::Transaction<'_>,
    dataset: &CompiledStatisticalDataset,
    period_code: &str,
) -> Result<Option<BTreeMap<String, ReleaseCodeList>>, StatisticsServiceError> {
    let row = transaction
        .query_opt(
            "SELECT code_lists
               FROM registry_internal.registry_statistical_release_versions
              WHERE dataset_id = $1
                AND period_code = $2
                AND definition_digest = $3
              ORDER BY release_version ASC
              LIMIT 1",
            &[&dataset.id, &period_code, &dataset.definition_digest],
        )
        .await
        .map_err(unavailable)?;
    let Some(row) = row else {
        return Ok(None);
    };
    let stored = row
        .try_get::<_, Option<tokio_postgres::types::Json<BTreeMap<String, ReleaseCodeList>>>>(0)
        .map_err(|_| StatisticsServiceError::Unavailable)?
        .map(|json| json.0);
    match stored {
        Some(lists) => Ok(Some(lists)),
        None => {
            if dataset.dimensions.iter().any(|dimension| {
                matches!(
                    dimension.domain,
                    crate::model::CompiledStatisticalDimensionDomain::Vocabulary { .. }
                )
            }) {
                Err(StatisticsServiceError::Unavailable)
            } else {
                Ok(Some(BTreeMap::new()))
            }
        }
    }
}

/// Derive a copy of `dataset` whose vocabulary dimensions carry `fixed` when
/// the period already has a stored release in this series, or the active lists
/// when this is the period's first release.
fn dataset_for_period_lists(
    dataset: &CompiledStatisticalDataset,
    fixed: Option<&BTreeMap<String, ReleaseCodeList>>,
) -> Result<
    (
        CompiledStatisticalDataset,
        BTreeMap<String, ReleaseCodeList>,
    ),
    StatisticsServiceError,
> {
    let Some(fixed) = fixed else {
        let active = code_lists_for_dataset(dataset).map_err(map_statistics_error)?;
        return Ok((dataset.clone(), active));
    };
    let mut derived = dataset.clone();
    let mut vocab_fields = BTreeSet::new();
    for dimension in &mut derived.dimensions {
        if let crate::model::CompiledStatisticalDimensionDomain::Vocabulary { vocabulary } =
            &dimension.domain
        {
            vocab_fields.insert(dimension.field.clone());
            let list = fixed
                .get(&dimension.field)
                .ok_or(StatisticsServiceError::Unavailable)?;
            if list.vocabulary != *vocabulary {
                return Err(StatisticsServiceError::Unavailable);
            }
            let expected_digest = code_list_digest(&list.codes).map_err(map_statistics_error)?;
            if list.digest != expected_digest {
                return Err(StatisticsServiceError::Unavailable);
            }
            dimension.codes = list.codes.clone();
        }
    }
    if fixed.len() != vocab_fields.len() {
        return Err(StatisticsServiceError::Unavailable);
    }
    Ok((derived, fixed.clone()))
}

async fn begin_release_transaction<'a>(
    client: &'a mut deadpool_postgres::Client,
    lock_key: RegistryLockKey,
    lock_timeout: Duration,
    expected: &ExpectedRegistryIdentity,
    deadline: tokio::time::Instant,
) -> Result<deadpool_postgres::Transaction<'a>, StatisticsServiceError> {
    if lock_timeout.is_zero() || lock_timeout > Duration::from_secs(30) {
        return Err(StatisticsServiceError::Unavailable);
    }
    let statement_budget = remaining_budget(deadline)?;
    let lock_budget = lock_timeout.min(statement_budget);
    let transaction = client.transaction().await.map_err(unavailable)?;
    transaction
        .execute(
            "SELECT set_config('lock_timeout', $1, true),
                    set_config('statement_timeout', $2, true),
                    set_config('TimeZone', 'UTC', true)",
            &[
                &format!("{}ms", lock_budget.as_millis()),
                &format!("{}ms", statement_budget.as_millis()),
            ],
        )
        .await
        .map_err(unavailable)?;
    transaction
        .execute(
            "SELECT pg_advisory_xact_lock_shared($1)",
            &[&lock_key.get()],
        )
        .await
        .map_err(unavailable)?;
    let identity = transaction
        .query_opt(
            "SELECT package_id, database_id, active_package_digest,
                    active_activation_id::text, schema_fingerprint, maintenance_status,
                    coalesce(to_jsonb(registry_state) ->> 'posture', 'production'),
                    coalesce(to_jsonb(registry_state) ->> 'policy_layout', 'legacy')
               FROM registry_internal.registry_state WHERE singleton",
            &[],
        )
        .await
        .map_err(unavailable)?
        .ok_or(StatisticsServiceError::Unavailable)?;
    super::PolicyLayout::parse(identity.get::<_, &str>(7)).map_err(unavailable)?;
    let matches = identity.get::<_, String>(0) == expected.package_id
        && identity.get::<_, String>(1) == expected.database_id
        && identity.get::<_, String>(2) == expected.package_digest
        && identity.get::<_, String>(3) == expected.activation_id
        && identity.get::<_, String>(4) == expected.schema_fingerprint
        && identity.get::<_, String>(5) == "ready"
        && identity.get::<_, String>(6) == lock_key.posture().as_str();
    if !matches {
        return Err(StatisticsServiceError::Unavailable);
    }
    Ok(transaction)
}

async fn active_identity_matches(
    client: &deadpool_postgres::Client,
    expected: &ExpectedRegistryIdentity,
    posture: registry_platform_config::Posture,
) -> Result<Option<bool>, StatisticsServiceError> {
    let row = client
        .query_opt(
            "SELECT package_id, database_id, active_package_digest,
                    active_activation_id::text, schema_fingerprint,
                    coalesce(to_jsonb(registry_state) ->> 'posture', 'production')
               FROM registry_internal.registry_state WHERE singleton",
            &[],
        )
        .await
        .map_err(unavailable)?;
    Ok(row
        .filter(|identity| identity.get::<_, String>(5) == posture.as_str())
        .map(|identity| {
            identity.get::<_, String>(0) == expected.package_id
                && identity.get::<_, String>(1) == expected.database_id
                && identity.get::<_, String>(2) == expected.package_digest
                && identity.get::<_, String>(3) == expected.activation_id
                && identity.get::<_, String>(4) == expected.schema_fingerprint
        }))
}

async fn lock_release_key(
    transaction: &tokio_postgres::Transaction<'_>,
    dataset: &CompiledStatisticalDataset,
    period_code: &str,
) -> Result<(), StatisticsServiceError> {
    transaction
        .execute(
            "SELECT pg_advisory_xact_lock(pg_catalog.hashtextextended($1, 0))",
            &[&format!("statistics/{}/{}", dataset.id, period_code)],
        )
        .await
        .map_err(unavailable)?;
    Ok(())
}

fn selection_status(selection: StatisticsReleaseSelection) -> Option<&'static str> {
    match selection {
        StatisticsReleaseSelection::Any => None,
        StatisticsReleaseSelection::Final => Some("final"),
    }
}

fn parse_release_status(value: &str) -> Result<ReleaseStatus, StatisticsServiceError> {
    match value {
        "provisional" => Ok(ReleaseStatus::Provisional),
        "final" => Ok(ReleaseStatus::Final),
        _ => Err(StatisticsServiceError::Unavailable),
    }
}

fn release_status(value: ReleaseStatus) -> &'static str {
    match value {
        ReleaseStatus::Provisional => "provisional",
        ReleaseStatus::Final => "final",
    }
}

fn withdrawal_reason(value: WithdrawalReason) -> &'static str {
    match value {
        WithdrawalReason::ComputationError => "computation-error",
        WithdrawalReason::SourceDataError => "source-data-error",
        WithdrawalReason::DisclosureRisk => "disclosure-risk",
    }
}

fn snapshot_reference(value: Option<String>) -> Result<Option<String>, StatisticsServiceError> {
    value
        .map(|value| {
            let uuid =
                uuid::Uuid::parse_str(&value).map_err(|_| StatisticsServiceError::Unavailable)?;
            Ok(crate::history_reference::SnapshotReference::for_uuid(uuid).as_string())
        })
        .transpose()
}

fn header_from_row(
    dataset: &CompiledStatisticalDataset,
    period_code: &str,
    row: &tokio_postgres::Row,
    withdrawal: Option<WithdrawalDocument>,
) -> Result<ReleaseVersionHeader, StatisticsServiceError> {
    Ok(ReleaseVersionHeader {
        dataset: dataset.id.clone(),
        period: period_code.to_owned(),
        version: u64::try_from(row.get::<_, i64>(0))
            .map_err(|_| StatisticsServiceError::Unavailable)?,
        status: parse_release_status(row.get::<_, String>(1).as_str())?,
        snapshot: snapshot_reference(row.get::<_, Option<String>>(2))?,
        computed_at: row.get::<_, DateTime<Utc>>(3).to_rfc3339(),
        package_digest: row.get(4),
        definition_digest: row.get(5),
        content_digest: withdrawal.is_none().then(|| row.get(6)),
        withdrawal,
    })
}

fn withdrawal(
    reason: Option<String>,
    withdrawn_at: Option<DateTime<Utc>>,
) -> Result<Option<WithdrawalDocument>, StatisticsServiceError> {
    match (reason, withdrawn_at) {
        (None, None) => Ok(None),
        (Some(reason), Some(withdrawn_at)) => Ok(Some(WithdrawalDocument {
            withdrawn_at: withdrawn_at.to_rfc3339(),
            reason: match reason.as_str() {
                "computation-error" => WithdrawalReason::ComputationError,
                "source-data-error" => WithdrawalReason::SourceDataError,
                "disclosure-risk" => WithdrawalReason::DisclosureRisk,
                _ => return Err(StatisticsServiceError::Unavailable),
            },
        })),
        _ => Err(StatisticsServiceError::Unavailable),
    }
}

fn release_reference_for(dataset: &CompiledStatisticalDataset, period_code: &str) -> String {
    format!("{}/{}", dataset.id, period_code)
}

fn map_read_error(_: ReadServiceError) -> StatisticsServiceError {
    StatisticsServiceError::Unavailable
}

fn map_idempotency(error: IdempotencyError) -> StatisticsServiceError {
    match error {
        IdempotencyError::Conflict => StatisticsServiceError::IdempotencyConflict,
        IdempotencyError::Expired => StatisticsServiceError::IdempotencyExpired,
        IdempotencyError::InvalidInput => StatisticsServiceError::QueryInvalid {
            field_path: "Idempotency-Key",
        },
        IdempotencyError::Timeout => StatisticsServiceError::Timeout,
        IdempotencyError::CachedResponseUnreadable | IdempotencyError::Unavailable => {
            StatisticsServiceError::Unavailable
        }
    }
}

fn unavailable<T: std::any::Any>(error: T) -> StatisticsServiceError {
    (&error as &dyn std::any::Any)
        .downcast_ref::<tokio_postgres::Error>()
        .map_or(StatisticsServiceError::Unavailable, |error| {
            if error
                .code()
                .is_some_and(|code| code == &tokio_postgres::error::SqlState::QUERY_CANCELED)
            {
                StatisticsServiceError::Timeout
            } else {
                StatisticsServiceError::Unavailable
            }
        })
}

fn held_json_response(
    status: u16,
    body: &serde_json::Value,
) -> Result<HeldResponse, StatisticsServiceError> {
    let bytes = canonicalize_json(body).map_err(unavailable)?;
    HeldResponse::from_json(
        status,
        body,
        BTreeMap::from([
            (
                PermittedResponseHeader::ContentType,
                CONTENT_TYPE_JSON.to_vec(),
            ),
            (
                PermittedResponseHeader::ReprDigest,
                repr_digest(&bytes).into_bytes(),
            ),
        ]),
    )
    .map_err(map_idempotency)
}

/// A minimum count below the authored floor lets a suppressed cell identify
/// one unit. No active dataset declares one, and a release stored under an
/// earlier definition that did is not served. It stays listed among the
/// definitions and can be withdrawn.
fn below_minimum_count_floor(document: &StatisticsDocument) -> bool {
    matches!(
        &document.disclosure,
        Some(DisclosureDocument::MinimumCountAndRounding { minimum_count, .. })
            if *minimum_count < crate::compiler::AUTHORED_MINIMUM_COUNT_FLOOR
    )
}

/// A replayed publication carries the definition it was published under,
/// which is the active one. A replayed withdrawal carries the definition of
/// the release it withdrew, which can be an earlier one, so it names none.
fn replayed_outcome(
    response: HeldResponse,
    dataset: &CompiledStatisticalDataset,
    period_code: &str,
    published_under: Option<&str>,
    result_count: usize,
) -> Result<StatisticsMutationOutcome, StatisticsServiceError> {
    let header: ReleaseVersionHeader =
        serde_json::from_slice(response.body()).map_err(|_| StatisticsServiceError::Unavailable)?;
    if header.dataset != dataset.id
        || header.period != period_code
        || header.version == 0
        || published_under.is_some_and(|digest| header.definition_digest != digest)
    {
        return Err(StatisticsServiceError::Unavailable);
    }
    Ok(StatisticsMutationOutcome {
        response,
        replayed: true,
        header,
        result_count,
    })
}

fn published_cell_count(
    dataset: &CompiledStatisticalDataset,
) -> Result<usize, StatisticsServiceError> {
    dataset
        .dimensions
        .iter()
        .try_fold(dataset.measures.len(), |count, dimension| {
            let codes = dimension
                .codes
                .len()
                .checked_add(usize::from(dimension.include_unknown))
                .and_then(|value| value.checked_add(1))
                .ok_or(StatisticsServiceError::Unavailable)?;
            count
                .checked_mul(codes)
                .filter(|value| *value <= MAX_CELLS_PER_RESPONSE)
                .ok_or(StatisticsServiceError::Unavailable)
        })
}

fn series_release_fetch_limit(
    dataset: &CompiledStatisticalDataset,
) -> Result<usize, StatisticsServiceError> {
    MAX_CELLS_PER_RESPONSE
        .checked_div(published_cell_count(dataset)?)
        .and_then(|within_cap| within_cap.checked_add(1))
        .ok_or(StatisticsServiceError::Unavailable)
}

fn enforce_response_cell_limit(
    dataset: &CompiledStatisticalDataset,
    period_count: usize,
) -> Result<(), StatisticsServiceError> {
    period_count
        .checked_mul(published_cell_count(dataset)?)
        .filter(|cells| *cells <= MAX_CELLS_PER_RESPONSE)
        .map(|_| ())
        .ok_or(StatisticsServiceError::QueryInvalid {
            field_path: "response",
        })
}

async fn within_deadline<T>(
    deadline: tokio::time::Instant,
    future: impl std::future::Future<Output = Result<T, StatisticsServiceError>>,
) -> Result<T, StatisticsServiceError> {
    tokio::time::timeout_at(deadline, future)
        .await
        .map_err(|_| StatisticsServiceError::Timeout)?
}

/// Whether a release write has reached its COMMIT. The write and the deadline
/// around it share one, so a deadline that passes while COMMIT is in flight is
/// not reported as a timeout that proves nothing committed.
#[derive(Default)]
struct CommitReach(AtomicBool);

impl CommitReach {
    fn reach(&self) {
        self.0.store(true, Ordering::Release);
    }

    fn reached(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }
}

/// Commits a release or withdrawal. From here the outcome is not proven until
/// COMMIT is acknowledged, so a failure is `CommitUnresolved`, never a refusal.
async fn commit_release_write(
    transaction: GuardedTransaction<'_>,
    commit: &CommitReach,
) -> Result<(), StatisticsServiceError> {
    commit.reach();
    transaction
        .commit()
        .await
        .map_err(|_| StatisticsServiceError::CommitUnresolved)
}

/// Bounds a release write by its deadline. A deadline that passes before the
/// write reaches its COMMIT is a timeout; one that passes afterwards leaves
/// the outcome unproven, like a COMMIT that fails.
async fn write_within_deadline<T>(
    deadline: tokio::time::Instant,
    commit: &CommitReach,
    future: impl std::future::Future<Output = Result<T, StatisticsServiceError>>,
) -> Result<T, StatisticsServiceError> {
    match tokio::time::timeout_at(deadline, future).await {
        Ok(result) => result,
        Err(_) if commit.reached() => Err(StatisticsServiceError::CommitUnresolved),
        Err(_) => Err(StatisticsServiceError::Timeout),
    }
}

fn remaining_budget(deadline: tokio::time::Instant) -> Result<Duration, StatisticsServiceError> {
    let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
    if remaining < Duration::from_millis(1) {
        Err(StatisticsServiceError::Timeout)
    } else {
        Ok(remaining.min(Duration::from_secs(30)))
    }
}

/// How many statistics computations run at once over a pool of `pool_size`
/// connections: half of it, so record reads keep the other half.
fn computation_limit(pool_size: usize) -> usize {
    (pool_size / 2).max(1)
}

fn granularity(dataset: &CompiledStatisticalDataset) -> PeriodGranularity {
    match &dataset.period {
        CompiledStatisticalPeriod::Flow { granularity, .. }
        | CompiledStatisticalPeriod::Stock { granularity, .. } => *granularity,
    }
}

fn first_period(dataset: &CompiledStatisticalDataset) -> &String {
    match &dataset.period {
        CompiledStatisticalPeriod::Flow { first_period, .. }
        | CompiledStatisticalPeriod::Stock { first_period, .. } => first_period,
    }
}

fn requested_periods(
    dataset: &CompiledStatisticalDataset,
    from: Option<&str>,
    to: Option<&str>,
    today: NaiveDate,
) -> Result<Vec<Period>, StatisticsServiceError> {
    let current = current_period(granularity(dataset), today).map_err(map_statistics_error)?;
    let from = from.unwrap_or(current.code.as_str());
    let to = to.unwrap_or(current.code.as_str());
    let periods = period_range(granularity(dataset), from, to, today)
        .map_err(|error| map_period_range_error(error, from, to))?;
    enforce_first_period(dataset, &periods)?;
    if periods
        .last()
        .is_some_and(|period| period.start > current.start)
    {
        return Err(StatisticsServiceError::QueryInvalid { field_path: "to" });
    }
    if dataset.evaluation_date_dependent
        && periods
            .first()
            .is_some_and(|period| period.start < current.start)
    {
        return Err(StatisticsServiceError::QueryInvalid { field_path: "from" });
    }
    Ok(periods)
}

/// The periods of an exact read: both bounds are named, and every period has
/// ended, by the rule that governs a release.
fn ended_periods(
    dataset: &CompiledStatisticalDataset,
    from: &str,
    to: &str,
    today: NaiveDate,
) -> Result<Vec<Period>, StatisticsServiceError> {
    let periods = period_range(granularity(dataset), from, to, today)
        .map_err(|error| map_period_range_error(error, from, to))?;
    enforce_first_period(dataset, &periods)?;
    if periods.iter().any(|period| !period.ended) {
        return Err(StatisticsServiceError::ReleaseRefused(
            StatisticsReleaseRefusal::PeriodNotEnded,
        ));
    }
    Ok(periods)
}

fn enforce_first_period(
    dataset: &CompiledStatisticalDataset,
    periods: &[Period],
) -> Result<(), StatisticsServiceError> {
    let first = period_for_code(granularity(dataset), first_period(dataset), NaiveDate::MAX)
        .map_err(|_| StatisticsServiceError::Unavailable)?;
    if periods
        .first()
        .is_some_and(|period| period.start < first.start)
    {
        return Err(StatisticsServiceError::QueryInvalid { field_path: "from" });
    }
    Ok(())
}

fn release_period(
    dataset: &CompiledStatisticalDataset,
    code: &str,
    today: NaiveDate,
) -> Result<Period, StatisticsServiceError> {
    period_for_code(granularity(dataset), code, today)
        .map_err(|_| StatisticsServiceError::Concealed)
}

fn infer_period_granularity(code: &str) -> Option<PeriodGranularity> {
    [
        PeriodGranularity::Day,
        PeriodGranularity::Month,
        PeriodGranularity::Quarter,
        PeriodGranularity::Year,
    ]
    .into_iter()
    .find(|&candidate| period_for_code(candidate, code, NaiveDate::MAX).is_ok())
}

fn dimensions(dataset: &CompiledStatisticalDataset) -> Vec<DimensionDomain> {
    crate::statistics::dimension_domains(dataset)
}

fn period_kind(dataset: &CompiledStatisticalDataset) -> PeriodKind {
    match dataset.period {
        CompiledStatisticalPeriod::Flow { .. } => PeriodKind::Flow,
        CompiledStatisticalPeriod::Stock { .. } => PeriodKind::Stock,
    }
}

fn document_for(
    dataset: &CompiledStatisticalDataset,
    periods: Vec<Period>,
    cells: Vec<Cell>,
    release: Option<ReleaseDocument>,
    live: Option<LiveDocument>,
    disclosure: Option<DisclosureDocument>,
    exact: Option<ExactDocument>,
) -> Result<StatisticsDocument, StatisticsServiceError> {
    let dim_ids: Vec<String> = dataset
        .dimensions
        .iter()
        .map(|dimension| dimension.field.clone())
        .collect();
    let tables = group_cube_cells(&dim_ids, cells).map_err(map_statistics_error)?;
    document_for_tables(dataset, periods, tables, release, live, disclosure, exact)
}

fn document_for_tables(
    dataset: &CompiledStatisticalDataset,
    periods: Vec<Period>,
    tables: Vec<StatisticsTable>,
    release: Option<ReleaseDocument>,
    live: Option<LiveDocument>,
    disclosure: Option<DisclosureDocument>,
    exact: Option<ExactDocument>,
) -> Result<StatisticsDocument, StatisticsServiceError> {
    let domains = dimensions(dataset);
    let population_value = crate::predicate::site::canonical_predicate_value(&dataset.population);
    let population_bytes =
        canonicalize_json(&population_value).map_err(|_| StatisticsServiceError::Unavailable)?;
    let population =
        String::from_utf8(population_bytes).map_err(|_| StatisticsServiceError::Unavailable)?;
    Ok(StatisticsDocument {
        format: STATISTICS_DOCUMENT_FORMAT_V2.to_owned(),
        dataset: DatasetDocument {
            id: dataset.id.clone(),
            unit_type: dataset.unit_entity_id.clone(),
            measures: dataset.measures.clone(),
            period_kind: period_kind(dataset),
            granularity: granularity(dataset),
            population,
            definition_digest: dataset.definition_digest.clone(),
        },
        periods: periods.iter().map(PeriodDocument::from).collect(),
        dimensions: domains.iter().map(DimensionDomain::document).collect(),
        tables,
        release,
        live,
        exact,
        disclosure,
        selection: None,
    })
}

/// What one result row says about its cell: the inputs of the disclosure rules
/// (`columns` is where `released` begins, see `ContributorInputs`) and whether any
/// summed value is negative.
fn protected_row_inputs(
    row: &tokio_postgres::Row,
    first: usize,
    dataset: &CompiledStatisticalDataset,
) -> Result<(RowDisclosure, bool), StatisticsServiceError> {
    let count = |column: usize| -> Result<u64, StatisticsServiceError> {
        row.get::<_, Option<i64>>(column)
            .map(u64::try_from)
            .transpose()
            .map_err(|_| StatisticsServiceError::Unavailable)?
            .ok_or(StatisticsServiceError::Unavailable)
    };
    let contributors = count(first)?;
    let mut column = first + 1;
    let mut sums = BTreeMap::new();
    for (position, measure) in dataset.measures.iter().enumerate() {
        if measure.is_sum() {
            let sum_contributors = count(column)?;
            let dominant = row.get::<_, Option<bool>>(column + 1).unwrap_or(false);
            sums.insert(position, (sum_contributors, dominant));
            column += 2;
        }
    }
    let negative = row
        .get::<_, Option<bool>>(column)
        .ok_or(StatisticsServiceError::Unavailable)?;
    Ok((RowDisclosure { contributors, sums }, negative))
}

/// The disclosure inputs `compute` read for one cell of the grid.
struct RowDisclosure {
    /// Distinct contributors among the cell's records.
    contributors: u64,
    /// By measure position: the distinct contributors with a value for the
    /// summed field, and the p% rule's result.
    sums: BTreeMap<usize, (u64, bool)>,
}

/// One input per cell, in cell order. A cell no row came back for has no
/// records, so no contributors.
fn cell_inputs(
    dataset: &CompiledStatisticalDataset,
    cells: &[Cell],
    rows: &BTreeMap<(String, Vec<String>), RowDisclosure>,
) -> Vec<CellDisclosureInput> {
    cells
        .iter()
        .map(|cell| {
            let codes = dataset
                .dimensions
                .iter()
                .map(|dimension| cell.dimensions.get(&dimension.field).cloned())
                .collect::<Option<Vec<_>>>();
            let row = codes.and_then(|codes| rows.get(&(cell.period.clone(), codes)));
            let position = dataset
                .measures
                .iter()
                .position(|measure| measure.id() == cell.measure);
            match (row, position) {
                (Some(row), Some(position)) => match row.sums.get(&position) {
                    Some((contributors, dominant)) => CellDisclosureInput {
                        contributors: Some(*contributors),
                        cell_contributors: Some(row.contributors),
                        dominant: *dominant,
                    },
                    None => CellDisclosureInput {
                        contributors: Some(row.contributors),
                        cell_contributors: Some(row.contributors),
                        dominant: false,
                    },
                },
                _ => CellDisclosureInput {
                    contributors: Some(0),
                    cell_contributors: Some(0),
                    dominant: false,
                },
            }
        })
        .collect()
}

fn map_period_range_error(error: StatisticsError, from: &str, to: &str) -> StatisticsServiceError {
    match error {
        StatisticsError::InvalidPeriodCode { code, .. } => StatisticsServiceError::QueryInvalid {
            field_path: if code == to && code != from {
                "to"
            } else {
                "from"
            },
        },
        StatisticsError::ReversedPeriodRange
        | StatisticsError::TooManyPeriods
        | StatisticsError::TooManyCells => {
            StatisticsServiceError::QueryInvalid { field_path: "from" }
        }
        other => map_statistics_error(other),
    }
}

fn map_statistics_error(error: StatisticsError) -> StatisticsServiceError {
    match error {
        StatisticsError::InvalidPeriodCode { .. }
        | StatisticsError::ReversedPeriodRange
        | StatisticsError::TooManyPeriods
        | StatisticsError::TooManyCells => StatisticsServiceError::QueryInvalid {
            field_path: "period",
        },
        StatisticsError::UnknownCode { dataset, dimension } => {
            StatisticsServiceError::DomainViolation {
                dataset_id: dataset,
                dimension,
            }
        }
        StatisticsError::DimensionCount { .. }
        | StatisticsError::UnknownPeriod { .. }
        | StatisticsError::DuplicateGroupedCell { .. }
        | StatisticsError::MeasureValueCount { .. }
        | StatisticsError::InvalidMeasureValue { .. }
        | StatisticsError::InconsistentTotal { .. }
        | StatisticsError::InvalidDimensionDomain { .. }
        | StatisticsError::CountOverflow
        | StatisticsError::InvalidDisclosureParameters
        | StatisticsError::InvalidDocument(_)
        | StatisticsError::Canonicalization => StatisticsServiceError::Unavailable,
    }
}

fn grouped_sql(
    dataset: &CompiledStatisticalDataset,
    entity: &CompiledEntity,
    relations: &ReadRelations,
    population_where: &str,
    periods: &[Period],
    capture_history: bool,
    protected: bool,
) -> Result<String, StatisticsServiceError> {
    if periods.is_empty() {
        return Err(StatisticsServiceError::QueryInvalid {
            field_path: "period",
        });
    }
    // A cube over more dimensions than the compiler allows is never generated.
    if dataset.dimensions.len() > MAX_STATISTICAL_DIMENSIONS {
        return Err(StatisticsServiceError::Unavailable);
    }
    // A dataset with a non-additive measure computes every total over the unit
    // rows, which costs more per dimension than a cube over base cells.
    //
    // A release that counts contributors (see `ContributorInputs`) does too,
    // since the contributor counts and largest contributions of a cell are not
    // recoverable from the base cells.
    let non_additive = protected
        || dataset
            .measures
            .iter()
            .any(|measure| !measure.is_additive());
    if non_additive && dataset.dimensions.len() > MAX_NON_ADDITIVE_DIMENSIONS {
        return Err(StatisticsServiceError::Unavailable);
    }

    let period_values = periods
        .iter()
        .map(|period| {
            format!(
                "({}, DATE {}, DATE {}, DATE {})",
                sql_literal(&period.code),
                sql_literal(&period.start.to_string()),
                sql_literal(&period.end.to_string()),
                sql_literal(&period.reference_date.to_string()),
            )
        })
        .collect::<Vec<_>>()
        .join(", ");
    let mut dimension_sql = Vec::with_capacity(dataset.dimensions.len());
    for dimension in &dataset.dimensions {
        let expression = relations
            .field_expression(entity, &dimension.field)
            .map_err(map_read_error)?;
        if expression.encrypted {
            return Err(StatisticsServiceError::Unavailable);
        }
        dimension_sql.push(format!("COALESCE(({})::text, '_U')", expression.sql));
    }
    let dimension_select = dimension_sql
        .iter()
        .enumerate()
        .map(|(index, expression)| format!("{expression} AS dimension_{index}"))
        .collect::<Vec<_>>();
    // Each distinct measure field is read once, however many measures read it.
    // A field's index is its position in this list.
    let mut measure_fields: Vec<(&str, String)> = Vec::new();
    for measure in &dataset.measures {
        let (Measure::Sum { field, .. }
        | Measure::Mean { field, .. }
        | Measure::Percentile { field, .. }
        | Measure::DistinctCount { field, .. }) = measure
        else {
            continue;
        };
        if measure_fields.iter().any(|(known, _)| known == field) {
            continue;
        }
        let expression = relations
            .field_expression(entity, field)
            .map_err(map_read_error)?;
        if expression.encrypted {
            return Err(StatisticsServiceError::Unavailable);
        }
        measure_fields.push((field, expression.sql));
    }
    let field_index = |field: &str| {
        measure_fields
            .iter()
            .position(|(known, _)| *known == field)
            .expect("every measure field was collected")
    };
    let protected_inputs = protected
        .then(|| ContributorInputs::new(dataset, entity, relations, &field_index))
        .transpose()?;
    let mut base_select = vec!["periods.code AS period_code".to_owned()];
    base_select.extend(dimension_select);
    // Without dimensions the base cells are the finished cells, unless a
    // protected release needs the rows for its contributor counts.
    let direct = dataset.dimensions.is_empty() && !protected;
    if direct {
        // Without dimensions the base cells are the finished cells.
        for (index, measure) in dataset.measures.iter().enumerate() {
            let measure_sql = measure_sql(
                measure,
                &dataset.measures,
                "count(*)::bigint",
                |field| {
                    let expression = &measure_fields[field_index(field)].1;
                    (
                        format!("sum(({expression})::numeric)"),
                        format!("count({expression})::numeric"),
                    )
                },
                |field| {
                    let expression = &measure_fields[field_index(field)].1;
                    format!("count(DISTINCT {expression})::bigint")
                },
                |field| {
                    let expression = &measure_fields[field_index(field)].1;
                    format!("({expression})::numeric")
                },
            );
            base_select.push(format!("{measure_sql} AS measure_{index}"));
        }
    } else if non_additive {
        // One row per record: the cube below computes every measure from rows.
        for (index, (_, expression)) in measure_fields.iter().enumerate() {
            base_select.push(format!("({expression}) AS field_{index}"));
        }
        if let Some(inputs) = &protected_inputs {
            base_select.push(format!("({}) AS contributor", inputs.contributor));
        }
    } else {
        base_select.push("count(*)::bigint AS cell_count".to_owned());
        for (index, (_, expression)) in measure_fields.iter().enumerate() {
            base_select.push(format!("sum(({expression})::numeric) AS field_sum_{index}"));
            base_select.push(format!("count({expression}) AS field_count_{index}"));
        }
    }
    let mut base_by = vec!["periods.code".to_owned()];
    base_by.extend(dimension_sql);
    let (period_join, period_predicate) = match &dataset.period {
        CompiledStatisticalPeriod::Flow { field, .. } => {
            let expression = relations
                .field_expression(entity, field)
                .map_err(map_read_error)?;
            (
                format!(
                    "JOIN periods ON {field} >= periods.start_date AND {field} < periods.end_date",
                    field = expression.sql
                ),
                None,
            )
        }
        CompiledStatisticalPeriod::Stock { validity, .. } => {
            let (from, until, closing) = match validity {
                CompiledStatisticalValidity::Temporal {
                    from,
                    until,
                    last_day,
                } => (
                    from.as_str(),
                    Some(until.as_str()),
                    if *last_day { "<=" } else { "<" },
                ),
                CompiledStatisticalValidity::Fields {
                    from,
                    until,
                    last_day,
                } => (
                    from.as_str(),
                    until.as_deref(),
                    if *last_day { "<=" } else { "<" },
                ),
            };
            let from = relations
                .field_expression(entity, from)
                .map_err(map_read_error)?
                .sql;
            let validity = if let Some(until) = until {
                let until = relations
                    .field_expression(entity, until)
                    .map_err(map_read_error)?
                    .sql;
                format!(
                    "{from} <= periods.reference_date AND ({until} IS NULL OR periods.reference_date {closing} {until})"
                )
            } else {
                format!("{from} <= periods.reference_date")
            };
            ("CROSS JOIN periods".to_owned(), Some(validity))
        }
    };
    let where_sql = period_predicate
        .map(|period| format!("({population_where}) AND ({period})"))
        .unwrap_or_else(|| population_where.to_owned());
    // One pass over the unit rows counts the base cells, and sums and counts each
    // measure field. (A dataset with a non-additive measure instead selects the
    // rows and lets the cube aggregate them.) PostgreSQL then returns every cell as a finished value: the
    // totals (a dimension column of `_T`) are a cube over the base cells, which adds
    // the counts and sums, and divides the added sums by the added counts for a
    // mean, without a second pass over the rows.
    let dimension_count = dataset.dimensions.len();
    // A dataset with a non-additive measure keeps the unit rows: its cube runs
    // over one row per period and record, since the distinct values of a group
    // are not recoverable from the base cells.
    let group_by = if non_additive && !direct {
        String::new()
    } else {
        format!("GROUP BY {}", base_by.join(", "))
    };
    let base = format!(
        "periods(code, start_date, end_date, reference_date) AS (VALUES {period_values}),
         {base_name} AS (
             SELECT {select}
               FROM {from_sql}
               {period_join}
              WHERE {where_sql}
           {group_by}
         )",
        base_name = if direct { "grouped" } else { "base" },
        select = base_select.join(", "),
        from_sql = relations.from_sql,
    );
    let grouped = if direct {
        base
    } else {
        let cube_select = (0..dimension_count)
            .map(|index| {
                format!(
                    "CASE WHEN GROUPING(base.dimension_{index}) = 1 THEN '_T' ELSE base.dimension_{index} END AS dimension_{index}"
                )
            })
            .collect::<Vec<_>>()
            .join(", ");
        let cube_columns = (0..dimension_count)
            .map(|index| format!("base.dimension_{index}"))
            .collect::<Vec<_>>()
            .join(", ");
        let measure_select = dataset
            .measures
            .iter()
            .enumerate()
            .map(|(index, measure)| {
                let measure_sql = if non_additive {
                    measure_sql(
                        measure,
                        &dataset.measures,
                        "count(*)::bigint",
                        |field| {
                            let index = field_index(field);
                            (
                                format!("sum((base.field_{index})::numeric)"),
                                format!("count(base.field_{index})::numeric"),
                            )
                        },
                        |field| {
                            format!("count(DISTINCT base.field_{})::bigint", field_index(field))
                        },
                        |field| format!("(base.field_{})::numeric", field_index(field)),
                    )
                } else {
                    measure_sql(
                        measure,
                        &dataset.measures,
                        "sum(base.cell_count)::bigint",
                        |field| {
                            let index = field_index(field);
                            (
                                format!("sum(base.field_sum_{index})"),
                                format!("sum(base.field_count_{index})::numeric"),
                            )
                        },
                        |_| unreachable!("a distinct count makes the dataset non-additive"),
                        |_| unreachable!("a percentile makes the dataset non-additive"),
                    )
                };
                format!("{measure_sql} AS measure_{index}")
            })
            .collect::<Vec<_>>()
            .join(", ");
        // Without dimensions (a protected release only) the one cell of a
        // period is the group of its rows, so there is nothing to cube.
        let (cube_select, cube_clause) = if dimension_count == 0 {
            (String::new(), String::new())
        } else {
            (
                format!("{cube_select}, "),
                format!(", CUBE({cube_columns})"),
            )
        };
        format!(
            "{base},
         grouped AS (
             SELECT base.period_code, {cube_select}{measure_select}
               FROM base
           GROUP BY base.period_code{cube_clause}
         )"
        )
    };
    // A protected release adds, per cell, the inputs of its disclosure rules.
    let (grouped, source_cte, input_columns) = match &protected_inputs {
        Some(inputs) => (
            format!("{grouped},\n{}", inputs.ctes(dimension_count)),
            "released",
            inputs.result_columns(),
        ),
        None => (grouped, "grouped", String::new()),
    };
    let grouped_columns = (0..dataset.dimensions.len())
        .map(|index| format!("grouped.dimension_{index}"))
        .collect::<Vec<_>>();
    let result_columns = std::iter::once("grouped.period_code".to_owned())
        .chain(grouped_columns)
        .chain((0..dataset.measures.len()).map(|index| format!("grouped.measure_{index}")))
        .chain((!input_columns.is_empty()).then_some(input_columns))
        .collect::<Vec<_>>()
        .join(", ");
    if capture_history {
        Ok(format!(
            "WITH {grouped},
             marker AS (
                 SELECT head.latest_position,
                        CASE
                            WHEN head.coverage_ready
                             AND (head.unavailable_after_position IS NULL
                                  OR head.latest_position <= head.unavailable_after_position)
                            THEN commit.snapshot_reference::text
                            ELSE NULL
                        END AS snapshot_reference
                   FROM registry_internal.registry_commit_head AS head
                   JOIN registry_internal.registry_revision_commits AS commit
                     ON commit.commit_position = head.latest_position
                  WHERE head.singleton
             )
             SELECT marker.latest_position, marker.snapshot_reference, {result_columns}
               FROM marker LEFT JOIN {source_cte} AS grouped ON true
           ORDER BY grouped.period_code, {order_dimensions}",
            grouped = grouped,
            source_cte = source_cte,
            order_dimensions = if dataset.dimensions.is_empty() {
                "grouped.period_code".to_owned()
            } else {
                (0..dataset.dimensions.len())
                    .map(|index| format!("grouped.dimension_{index}"))
                    .collect::<Vec<_>>()
                    .join(", ")
            },
        ))
    } else {
        Ok(format!(
            "WITH {grouped}
             SELECT {result_columns} FROM {source_cte} AS grouped
             ORDER BY grouped.period_code, {order_dimensions}",
            grouped = grouped,
            source_cte = source_cte,
            order_dimensions = if dataset.dimensions.is_empty() {
                "grouped.period_code".to_owned()
            } else {
                (0..dataset.dimensions.len())
                    .map(|index| format!("grouped.dimension_{index}"))
                    .collect::<Vec<_>>()
                    .join(", ")
            },
        ))
    }
}

/// The SQL of a protected release's disclosure inputs, for a release that
/// counts contributors (`CompiledStatisticalDataset::releases_contributor_counts`):
/// for every cell, how many distinct contributors it has and, for each sum,
/// whether the p% rule holds. A dataset with no sum has no summed field, and
/// its inputs are the contributor counts alone.
///
/// The rows are grouped to one row per period, dimension codes and contributor
/// (`contrib_fine`), whose sums add up across totals; a cube over those rows
/// (`contrib_cube`) gives every cell's per-contributor sums, and one more
/// grouping per cell (`disclosure_inputs`) counts the contributors and ranks
/// their sums. Cubing the per-contributor rows rather than the records keeps the
/// cube's input to one row per contributor and base cell. A record with no
/// contributor value groups with the others like it (`GROUP BY` treats NULLs as
/// one group), so they are one contributor together and cannot collide with a
/// real reference value. The two largest sums are read from an ordered array
/// per cell, which holds one element per contributor of that cell at a time.
///
/// Only the publish and dry-run paths generate this. The percentage is part of
/// the statement text sent to PostgreSQL and is returned in no row.
struct ContributorInputs {
    contributor: String,
    /// p of the p% rule; `None` exactly when the dataset releases no sum.
    percent: Option<u8>,
    /// The distinct summed fields, by position in the measure fields.
    fields: Vec<usize>,
    /// For each sum measure: its position among the measures and its field.
    sums: Vec<(usize, usize)>,
}

impl ContributorInputs {
    fn new(
        dataset: &CompiledStatisticalDataset,
        entity: &CompiledEntity,
        relations: &ReadRelations,
        field_index: &dyn Fn(&str) -> usize,
    ) -> Result<Self, StatisticsServiceError> {
        let DisclosureMethod::MinimumCountAndRounding { contributor, .. } = &dataset.disclosure
        else {
            return Err(StatisticsServiceError::Unavailable);
        };
        let contributor = match contributor {
            Contributor::EachRecord => format!("({})::text", relations.id_expression),
            Contributor::Field { field } => {
                let expression = relations
                    .field_expression(entity, field)
                    .map_err(map_read_error)?;
                if expression.encrypted {
                    return Err(StatisticsServiceError::Unavailable);
                }
                format!("({})::text", expression.sql)
            }
        };
        let mut fields = Vec::new();
        let mut sums = Vec::new();
        for (position, measure) in dataset.measures.iter().enumerate() {
            if let Measure::Sum { field, .. } = measure {
                let index = field_index(field);
                if !fields.contains(&index) {
                    fields.push(index);
                }
                sums.push((position, index));
            }
        }
        let percent = dataset
            .sum_disclosure
            .as_ref()
            .map(|sums| sums.dominance_percent);
        // A sum is released with its dominance rule, and a dominance rule
        // only with a sum.
        if fields.is_empty() != percent.is_none() {
            return Err(StatisticsServiceError::Unavailable);
        }
        Ok(Self {
            contributor,
            percent,
            fields,
            sums,
        })
    }

    fn ctes(&self, dimension_count: usize) -> String {
        let dimensions = (0..dimension_count)
            .map(|index| format!("dimension_{index}"))
            .collect::<Vec<_>>();
        let list = |alias: &str| {
            dimensions
                .iter()
                .map(|column| format!("{alias}.{column}"))
                .collect::<Vec<_>>()
        };
        let select_list = |alias: &str| {
            std::iter::once(format!("{alias}.period_code"))
                .chain(list(alias))
                .collect::<Vec<_>>()
                .join(", ")
        };
        let fine_keys = std::iter::once("base.period_code".to_owned())
            .chain(list("base"))
            .chain(std::iter::once("base.contributor".to_owned()))
            .collect::<Vec<_>>();
        let fine_select = fine_keys
            .iter()
            .cloned()
            .chain(self.fields.iter().map(|field| {
                format!(
                    "sum((base.field_{field})::numeric) AS sum_{field},
                     count(base.field_{field}) AS n_{field},
                     min((base.field_{field})::numeric) AS min_{field}"
                )
            }))
            .collect::<Vec<_>>()
            .join(", ");
        let fine_keys = fine_keys.join(", ");
        let cube_dimensions = (0..dimension_count)
            .map(|index| {
                format!(
                    "CASE WHEN GROUPING(fine.dimension_{index}) = 1 THEN '_T' ELSE fine.dimension_{index} END AS dimension_{index}"
                )
            })
            .collect::<Vec<_>>();
        let cube_fields = self
            .fields
            .iter()
            .map(|field| {
                format!("sum(fine.sum_{field}) AS sum_{field}, sum(fine.n_{field}) AS n_{field}")
            })
            .collect::<Vec<_>>();
        let cube_clause = if dimension_count == 0 {
            String::new()
        } else {
            format!(", CUBE({})", list("fine").join(", "))
        };
        let cube_select = std::iter::once("fine.period_code".to_owned())
            .chain(cube_dimensions)
            .chain(std::iter::once("fine.contributor".to_owned()))
            .chain(cube_fields)
            .collect::<Vec<_>>()
            .join(", ");
        let input_fields = self
            .fields
            .iter()
            .map(|field| {
                format!(
                    "count(*) FILTER (WHERE cc.n_{field} > 0)::bigint AS contributors_{field},
                     COALESCE(sum(cc.sum_{field}), 0) AS total_{field},
                     array_agg(cc.sum_{field} ORDER BY cc.sum_{field} DESC)
                         FILTER (WHERE cc.n_{field} > 0) AS ranked_{field}"
                )
            })
            .collect::<Vec<_>>();
        let input_select = std::iter::once(select_list("cc"))
            .chain(std::iter::once(
                "count(*)::bigint AS contributors".to_owned(),
            ))
            .chain(input_fields)
            .collect::<Vec<_>>()
            .join(", ");
        let join = std::iter::once("grouped.period_code = inputs.period_code".to_owned())
            .chain(
                dimensions
                    .iter()
                    .map(|column| format!("grouped.{column} = inputs.{column}")),
            )
            .collect::<Vec<_>>()
            .join(" AND ");
        // `new` admits sums only with a percentage, so a dataset with no sum
        // adds no column here.
        let sum_columns = self
            .percent
            .into_iter()
            .flat_map(|percent| self.sums.iter().map(move |sum| (percent, sum)))
            .map(|(percent, (position, field))| {
                let predicate = dominance_predicate_sql(
                    &format!("inputs.total_{field}"),
                    &format!("COALESCE(inputs.ranked_{field}[1], 0)"),
                    &format!("COALESCE(inputs.ranked_{field}[2], 0)"),
                    &percent.to_string(),
                );
                format!(
                    "inputs.contributors_{field} AS input_contributors_{position},
                     {predicate} AS input_dominant_{position}"
                )
            })
            .collect::<Vec<_>>();
        let negative = if self.fields.is_empty() {
            "false".to_owned()
        } else {
            let any = self
                .fields
                .iter()
                .map(|field| format!("fine.min_{field} < 0"))
                .collect::<Vec<_>>()
                .join(" OR ");
            format!("(SELECT COALESCE(bool_or({any}), false) FROM contrib_fine AS fine)")
        };
        let released_columns = std::iter::once("grouped.*".to_owned())
            .chain(std::iter::once(
                "inputs.contributors AS input_contributors".to_owned(),
            ))
            .chain(sum_columns)
            .chain(std::iter::once(format!("{negative} AS input_negative")))
            .collect::<Vec<_>>()
            .join(", ");
        format!(
            "contrib_fine AS (
                 SELECT {fine_select}
                   FROM base
               GROUP BY {fine_keys}
             ),
             contrib_cube AS (
                 SELECT {cube_select}
                   FROM contrib_fine AS fine
               GROUP BY fine.period_code, fine.contributor{cube_clause}
             ),
             disclosure_inputs AS (
                 SELECT {input_select}
                   FROM contrib_cube AS cc
               GROUP BY {group_keys}
             ),
             released AS (
                 SELECT {released_columns}
                   FROM grouped
              LEFT JOIN disclosure_inputs AS inputs ON {join}
             )",
            group_keys = select_list("cc"),
        )
    }

    /// The columns `released` adds, in the order `compute` reads them: the
    /// cell's contributor count, then a contributor count and the p% result
    /// for each sum measure, then whether any summed value is negative.
    fn result_columns(&self) -> String {
        std::iter::once("grouped.input_contributors".to_owned())
            .chain(self.sums.iter().flat_map(|(position, _)| {
                [
                    format!("grouped.input_contributors_{position}"),
                    format!("grouped.input_dominant_{position}"),
                ]
            }))
            .chain(std::iter::once("grouped.input_negative".to_owned()))
            .collect::<Vec<_>>()
            .join(", ")
    }
}

/// The SQL of one measure's value over a group of cells, as text for any
/// measure but a count. `measures` are the dataset's, which a ratio reads its
/// operands from. `count` is the group's record count; `sum_and_count` gives the
/// group's sum of a field and the number of records that have a value for it;
/// `distinct_count` gives the number of distinct values of a field;
/// `field_value` gives a field's value in one record, as `numeric`.
fn measure_sql(
    measure: &Measure,
    measures: &[Measure],
    count: &str,
    sum_and_count: impl Fn(&str) -> (String, String),
    distinct_count: impl Fn(&str) -> String,
    field_value: impl Fn(&str) -> String,
) -> String {
    match measure {
        Measure::Count { .. } => count.to_owned(),
        Measure::DistinctCount { field, .. } => distinct_count(field),
        Measure::Sum { field, scale, .. } => {
            let (sum, _) = sum_and_count(field);
            format!("round(COALESCE({sum}, 0), {scale})::text")
        }
        Measure::Mean { field, scale, .. } => {
            let (sum, values) = sum_and_count(field);
            rounded_quotient(&sum, &values, *scale)
        }
        Measure::Ratio {
            numerator,
            denominator,
            scale,
            ..
        } => {
            // The operands' unrounded values, never their rounded text.
            let operand = |id: &str| {
                let operand = measures
                    .iter()
                    .find(|candidate| candidate.id() == id)
                    .expect("the compiler resolved every ratio operand");
                match operand {
                    Measure::Count { .. } => format!("({count})::numeric"),
                    Measure::DistinctCount { field, .. } => {
                        format!("({})::numeric", distinct_count(field))
                    }
                    Measure::Sum { field, .. } => {
                        let (sum, _) = sum_and_count(field);
                        format!("COALESCE({sum}, 0)")
                    }
                    Measure::Mean { .. } | Measure::Ratio { .. } | Measure::Percentile { .. } => {
                        unreachable!("the compiler admits a count, distinct count or sum operand")
                    }
                }
            };
            rounded_quotient(&operand(numerator), &operand(denominator), *scale)
        }
        Measure::Percentile {
            field,
            percentile,
            scale,
            ..
        } => {
            // Hyndman and Fan definition 2, exact in `numeric`: with n values
            // sorted ascending, `percentile_disc(q)` is x[ceil(n q)] and, over the
            // descending order, `percentile_disc(1 - q)` is x[floor(n q) + 1].
            // They are the same value unless n q is an integer j, when they are
            // x[j] and x[j + 1], whose mean is the definition.
            //
            // PostgreSQL finds the row as ceil(fraction * n) in double precision,
            // and k / 100 is not exact in binary, so for an integer n q the
            // product can land just above it and pick the next row. Each fraction
            // is therefore lowered by 10^-12, written as an exact decimal literal.
            // The lowering is below 1 / (100 n) for every n under 10^10 rows, so
            // it never crosses a true boundary (the fractional part of n q is a
            // multiple of 1 / 100), and it far exceeds the double-precision error
            // of the product, so it always undoes the overshoot.
            let value = field_value(field);
            let ascending = lowered_fraction(u32::from(*percentile));
            let descending = lowered_fraction(100 - u32::from(*percentile));
            let low = format!("percentile_disc({ascending}) WITHIN GROUP (ORDER BY {value})");
            let high =
                format!("percentile_disc({descending}) WITHIN GROUP (ORDER BY {value} DESC)");
            rounded_quotient(&format!("({low} + {high})"), "2", *scale)
        }
    }
}

/// `hundredths` / 100 less 10^-12, as an exact decimal literal.
fn lowered_fraction(hundredths: u32) -> String {
    format!("0.{:012}", u64::from(hundredths) * 10_u64.pow(10) - 1)
}

/// The SQL text of `numerator` / `denominator` rounded half away from zero to
/// `scale` fractional digits, or NULL when the denominator is zero.
///
/// Both are exact `numeric` expressions, and the rounding is integer
/// arithmetic: `div` truncates, so `div(2 * abs(N) * 10^s + abs(D), 2 * abs(D))`
/// is `floor(abs(N) * 10^s / abs(D) + 1/2)`, and the signs of both restore the
/// sign. `round(N / D, s)` would divide at a precision PostgreSQL picks, and
/// `avg` would round the quotient early.
fn rounded_quotient(numerator: &str, denominator: &str, scale: u8) -> String {
    // A literal operand is cast so that `sign` and `abs` stay exact `numeric`
    // rather than becoming double precision.
    let numerator = format!("({numerator})::numeric");
    let denominator = format!("({denominator})::numeric");
    let scale = usize::from(scale);
    let power = format!("1{}", "0".repeat(scale));
    let unscale = if scale == 0 {
        String::new()
    } else {
        format!(" * 0.{}1", "0".repeat(scale - 1))
    };
    format!(
        "CASE WHEN ({denominator}) = 0 THEN NULL
              ELSE ((sign({numerator}) * sign({denominator}) * div(abs({numerator}) * 2 * {power} + abs({denominator}), 2 * abs({denominator}))){unscale})::text
         END"
    )
}

fn sql_literal(value: &str) -> String {
    format!("'{}'", value.replace('\'', "''"))
}

fn repr_digest(bytes: &[u8]) -> String {
    use sha2::Digest as _;
    let digest = sha2::Sha256::digest(bytes);
    format!(
        "sha-256=:{}:",
        base64::engine::general_purpose::STANDARD.encode(digest)
    )
}

fn map_statement_error(error: tokio_postgres::Error) -> StatisticsServiceError {
    if error
        .code()
        .is_some_and(|code| code == &tokio_postgres::error::SqlState::QUERY_CANCELED)
    {
        StatisticsServiceError::Timeout
    } else {
        StatisticsServiceError::Unavailable
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "postgres-test")]
    #[tokio::test]
    async fn postgres_posture_statistics_transactions_require_a_match() {
        use crate::postgres::posture_test_support::*;

        let database = TestDatabase::create(2).await;
        let expected = install_ready_identity(&database).await;
        let pool = database.migration_config.build_pool().unwrap();
        let mut client = pool.get().await.unwrap();
        let key = RegistryLockKey::derive(&expected.package_id).unwrap();
        let lock_timeout = Duration::from_secs(2);
        for (recorded, declared) in MISMATCHES {
            record_posture(&database, recorded).await;
            assert_eq!(
                active_identity_matches(&client, &expected, declared)
                    .await
                    .unwrap(),
                None
            );
            assert!(
                matches!(
                    begin_release_transaction(
                        &mut client,
                        key.for_posture(declared),
                        lock_timeout,
                        &expected,
                        tokio::time::Instant::now() + lock_timeout
                    )
                    .await,
                    Err(StatisticsServiceError::Unavailable)
                ),
                "{recorded:?} / {declared:?}"
            );
        }
        assert_eq!(
            active_identity_matches(&client, &expected, key.posture())
                .await
                .unwrap(),
            Some(true)
        );
        begin_release_transaction(
            &mut client,
            key,
            lock_timeout,
            &expected,
            tokio::time::Instant::now() + lock_timeout,
        )
        .await
        .unwrap()
        .rollback()
        .await
        .unwrap();
        drop(client);
        drop(pool);
        database.cleanup().await;
    }

    #[tokio::test]
    async fn a_write_deadline_is_a_timeout_only_before_the_commit_is_reached() {
        let commit = CommitReach::default();
        let before: Result<(), _> = write_within_deadline(
            tokio::time::Instant::now() + Duration::from_millis(10),
            &commit,
            std::future::pending(),
        )
        .await;
        assert!(matches!(before, Err(StatisticsServiceError::Timeout)));

        let during: Result<(), _> = write_within_deadline(
            tokio::time::Instant::now() + Duration::from_millis(10),
            &commit,
            async {
                commit.reach();
                std::future::pending().await
            },
        )
        .await;
        assert!(matches!(
            during,
            Err(StatisticsServiceError::CommitUnresolved)
        ));
    }
}
