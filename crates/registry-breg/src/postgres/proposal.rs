// SPDX-License-Identifier: Apache-2.0

//! Pool orchestration keeps authenticated external review observations outside
//! PostgreSQL transactions and connections. The coordinator owns effects.
use super::*;
use crate::action_evidence_client::EvidenceRecoveryClass;
use crate::api::proposals::ReviewDocumentSource;
use crate::api::proposals::{ProposalListQuery, ProposalMutationInput, ProposalTargetRead};
use crate::api::VerifiedRequestClaims;
use crate::idempotency::PartyBinding;
use crate::model::{ProposalOperation, ProposalParty};
use crate::mutation::{link_readable, CheckedProposalTaskAuthority, ProposalApplyPreflight};
use crate::postgres::{ProposalAuthority, ProposalAuthorityOperation};
use crate::proposal_store;
use std::collections::{BTreeMap, BTreeSet};

#[path = "proposal_messages.rs"]
mod messages;

const REVIEW_PROGRESS_LOOKUP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(1);
const REVIEW_PROGRESS_FINAL_READ_RESERVE: std::time::Duration =
    std::time::Duration::from_millis(250);

struct ProposalReviewSnapshot {
    document: proposal_store::ProposalDocument,
    value: Value,
    etag: String,
    progress_binding: Option<crate::review_store::ReviewProgressBinding>,
}

const PROPOSAL_CANDIDATE_BATCH: i64 = 32;

// Keep status selection in the single candidate query before its scan bound.
// Party binding is exact here, so another holder's Proposal never reaches a
// per-candidate read; `$4` and `$7` pair each `$1` Action with the caller's
// owner or subject reference, both NULL when that authority is bound to no
// party. `$5` and `$6`
// are the caller's optional `action` and `state` filters: they only narrow rows
// the collection authority already lists, so applying them here spends the scan
// budget on candidates that can match without revealing anything further.
// The indexed target predicate also leaves candidates for a matching subject
// authority, whose readable input set can only be checked per document.
const PROPOSAL_LIST_CANDIDATES: &str = "SELECT p.proposal_id,p.action_id,p.workflow_revision,({open_ask}) AS ask_open,p.owner_reference,p.subject_reference FROM registry_internal.registry_proposal_state p
                WHERE p.action_id=ANY($1) AND ($2::uuid IS NULL OR p.proposal_id>$2)
                  AND ($5::text IS NULL OR p.action_id=$5)
                  AND ($6::text IS NULL OR p.state=$6)
                  AND ($10::uuid[] IS NULL OR p.proposal_id=ANY($10))
                  AND {target_candidates}
                  AND EXISTS (SELECT 1 FROM unnest($1::text[],$4::text[],$7::text[]) AS a(action_id,owner_reference,subject_reference)
                    WHERE a.action_id=p.action_id
                      AND ((a.owner_reference IS NULL AND a.subject_reference IS NULL)
                        OR a.owner_reference=p.owner_reference
                        OR a.subject_reference=p.subject_reference))
                  AND (NOT $3 OR (p.state='submitted' AND p.blocked_reason IS NULL AND EXISTS (
                    SELECT 1 FROM registry_internal.registry_proposal_submissions s
                    LEFT JOIN registry_internal.registry_proposal_review_submissions review
                      USING(action_id,proposal_id,submission_version)
                    LEFT JOIN registry_internal.registry_proposal_review_results r
                      USING(action_id,proposal_id,submission_version)
                    WHERE s.action_id=p.action_id AND s.proposal_id=p.proposal_id
                      AND s.submission_version=p.submission_version
                      AND s.snapshot->'applicationPolicy'->>'mode'='manual'
                      AND (s.snapshot->'reviewRequirement'->>'type'='none'
                        OR (NOT review.withdrawn AND r.status='approved' AND r.available_until>statement_timestamp()))
                  )))
                ORDER BY p.proposal_id LIMIT $9";

fn proposal_list_candidates_sql(has_subject_authority: bool) -> String {
    let target_candidates = if has_subject_authority {
        // Keep the stored-target branch indexable independently of the
        // per-document exception for candidates governed by a subject grant.
        "p.proposal_id IN (
            SELECT t.proposal_id FROM registry_internal.registry_proposal_state t
            WHERE t.action_id=ANY($1)
              AND ($2::uuid IS NULL OR t.proposal_id>$2)
              AND jsonb_path_query_array(t.input_targets, '$[*][1]') @> $8::jsonb
            UNION ALL
            SELECT t.proposal_id FROM registry_internal.registry_proposal_state t
            JOIN unnest($1::text[], $11::text[], $12::text[])
                AS subject(action_id, subject_reference, overriding_owner)
              ON subject.action_id=t.action_id
             AND subject.subject_reference=t.subject_reference
             AND subject.overriding_owner IS DISTINCT FROM t.owner_reference
            WHERE $2::uuid IS NULL OR t.proposal_id>$2
        )"
    } else {
        "($8::jsonb IS NULL OR jsonb_path_query_array(p.input_targets, '$[*][1]') @> $8)"
    };
    PROPOSAL_LIST_CANDIDATES
        .replace("{open_ask}", proposal_store::OPEN_ASK_SQL)
        .replace("{target_candidates}", target_candidates)
}

impl PostgresRecordMutationService {
    #[cfg(feature = "postgres-test")]
    pub async fn pending_manual_list_plan_for_test(
        &self,
        actions: &[String],
    ) -> Result<Value, MutationError> {
        let client = self
            .pool
            .get()
            .await
            .map_err(|_| MutationError::Unavailable)?;
        let row = client
            .query_one(
                &format!(
                    "EXPLAIN (ANALYZE, FORMAT JSON) {}",
                    proposal_list_candidates_sql(false)
                ),
                &[
                    &actions,
                    &Option::<Uuid>::None,
                    &true,
                    &vec![None::<String>; actions.len()],
                    &Option::<String>::None,
                    &Option::<String>::None,
                    &vec![None::<String>; actions.len()],
                    &Option::<Value>::None,
                    &PROPOSAL_CANDIDATE_BATCH,
                    &Option::<Vec<Uuid>>::None,
                ],
            )
            .await
            .map_err(|_| MutationError::Unavailable)?;
        Ok(row.get(0))
    }
    #[cfg(feature = "postgres-test")]
    async fn pause_proposal_read_for_test(&self) {
        if let Some(barrier) = &self.proposal_read_barrier_for_test {
            barrier.loaded.notify_one();
            barrier.resume.notified().await;
        }
    }

    #[cfg(feature = "postgres-test")]
    async fn pause_task_context_for_test(&self) {
        if let Some(barrier) = &self.task_context_barrier_for_test {
            barrier.loaded.notify_one();
            barrier.resume.notified().await;
        }
    }

    async fn admitted_proposal_read_client(
        &self,
        authority: &ProposalAuthority,
        method: crate::model::HttpMethod,
        correlation: &crate::correlation::RequestCorrelation,
        deadline: tokio::time::Instant,
    ) -> Result<deadpool_postgres::Client, MutationError> {
        let result = self.proposal_read_client(authority, deadline).await;
        if result.is_err() {
            self.coordinator
                .record_proposal_refusal(authority, method, correlation)
                .await?;
        }
        result
    }

    async fn proposal_read_client(
        &self,
        authority: &ProposalAuthority,
        deadline: tokio::time::Instant,
    ) -> Result<deadpool_postgres::Client, MutationError> {
        tokio::time::timeout_at(deadline, async {
            if let Some(binding) = &authority.task_grant {
                self.coordinator.check_task_authority(binding).await?;
            }
            self.pool
                .get()
                .await
                .map_err(|_| MutationError::Unavailable)
        })
        .await
        .map_err(|_| MutationError::Unavailable)
        .and_then(|result| result)
    }
    pub(crate) async fn record_proposal_http_refusal(
        &self,
        authority: &ProposalAuthority,
        method: crate::model::HttpMethod,
        correlation: &crate::correlation::RequestCorrelation,
    ) -> Result<(), MutationError> {
        self.coordinator
            .record_proposal_refusal(authority, method, correlation)
            .await
    }
    #[cfg(feature = "postgres-test")]
    #[doc(hidden)]
    pub fn with_proposal_review_substitute_for_test(
        mut self,
        authorities: std::sync::Arc<crate::review_store::ReviewAuthorityRegistry>,
        source: std::sync::Arc<dyn crate::review_store::ReviewResultSource>,
    ) -> Self {
        self.coordinator = self.coordinator.with_review_authorities(authorities);
        self.review_result_source = Some(source);
        self
    }
    #[cfg(feature = "postgres-test")]
    #[doc(hidden)]
    pub async fn run_automatic_proposal_once_for_test(&self) -> Result<bool, MutationError> {
        self.run_automatic_proposal_once().await
    }
    /// One bounded engine-owned automatic attempt. Claim and final effects are
    /// separately fenced; no caller token or profile is replayed by the worker.
    pub(crate) async fn run_automatic_proposal_once(&self) -> Result<bool, MutationError> {
        let claim = {
            let mut client = self
                .pool
                .get()
                .await
                .map_err(|_| MutationError::Unavailable)?;
            let guarded = crate::postgres::context::begin_registry_transaction(
                &mut client,
                self.lock_key,
                self.lock_timeout,
                &self.expected,
            )
            .await
            .map_err(|_| MutationError::Unavailable)?;
            let tx = guarded.transaction();
            tx.execute("UPDATE registry_internal.registry_proposal_application_jobs
                SET state='blocked',claim_token=NULL,
                    last_error_code=CASE
                        WHEN state='applying' AND last_error_code IN
                            ('dependency-outage','source-unavailable','executor-unavailable')
                        THEN 'dependency-outage'
                        ELSE 'application-attempts-exhausted'
                    END,
                    updated_at=transaction_timestamp()
                WHERE executor='builtin' AND attempt_count>=maximum_attempts
                  AND (state='queued' OR (state='applying' AND next_attempt_at<=transaction_timestamp()))",&[])
                .await.map_err(|_|MutationError::Unavailable)?;
            let token = Uuid::new_v4();
            let lease = i64::try_from(self.action_timeout.as_millis().saturating_add(30_000))
                .map_err(|_| MutationError::Unavailable)?;
            #[cfg(feature = "postgres-test")]
            let lease = self
                .automatic_proposal_lease_for_test
                .map(|override_lease| i64::try_from(override_lease.as_millis()).unwrap_or(lease))
                .unwrap_or(lease);
            let deadline = tokio::time::Instant::now() + self.action_timeout;
            let row=tx.query_opt("UPDATE registry_internal.registry_proposal_application_jobs j
                SET state='applying',attempt_count=j.attempt_count+1,claim_token=$1,
                    next_attempt_at=clock_timestamp()+($2::bigint*interval '1 millisecond'),updated_at=clock_timestamp()
                WHERE (j.action_id,j.proposal_id,j.submission_version)=(
                    SELECT q.action_id,q.proposal_id,q.submission_version
                    FROM registry_internal.registry_proposal_application_jobs q
                    JOIN registry_internal.registry_proposal_state s USING(action_id,proposal_id)
                    WHERE q.executor='builtin' AND q.state IN ('queued','applying')
                      AND q.attempt_count<q.maximum_attempts AND q.next_attempt_at<=transaction_timestamp()
                      AND s.state='submitted' AND s.submission_version=q.submission_version
                      AND s.blocked_reason IS NULL AND s.detail_erased_at IS NULL
                    ORDER BY q.next_attempt_at,q.created_at FOR UPDATE OF q SKIP LOCKED LIMIT 1)
                RETURNING j.action_id,j.proposal_id,j.submission_version,j.job_id,j.proposal_digest,j.system_grant_revision,
                          j.attempt_count,j.maximum_attempts",
                &[&token,&lease]).await.map_err(|_|MutationError::Unavailable)?;
            let row = if let Some(row) = row {
                let action_id: String = row.get(0);
                let id: Uuid = row.get(1);
                let version: i64 = row.get(2);
                let workflow = proposal_store::load(tx, &action_id, id, false).await?;
                let frozen = workflow
                    .current_proposal()
                    .ok_or(MutationError::PreconditionFailed)?
                    .clone();
                if i64::from(frozen.version().get()) != version
                    || frozen.effect_digest().as_str() != row.get::<_, String>(4)
                    || frozen.system_grant_revision() != Some(row.get::<_, String>(5).as_str())
                    || !crate::mutation::application_budget_matches(
                        frozen.application_policy().maximum_attempts(),
                        "applying",
                        row.get(6),
                        row.get(7),
                    )
                {
                    return Err(MutationError::PreconditionFailed);
                }
                Some((
                    action_id,
                    id,
                    row.get::<_, Uuid>(3),
                    token,
                    frozen,
                    deadline,
                ))
            } else {
                None
            };
            guarded
                .commit()
                .await
                .map_err(|_| MutationError::Unavailable)?;
            row
        };
        let Some((action_id, id, job_id, claim_token, frozen, deadline)) = claim else {
            return Ok(false);
        };
        let result = async {
            // A submission this release cannot evaluate is refused before any
            // authority or Evidence is asked for.
            frozen.evaluable()?;
            let authority = {
                let mut client = tokio::time::timeout_at(deadline, self.pool.get())
                    .await
                    .map_err(|_| MutationError::Unavailable)?
                    .map_err(|_| MutationError::Unavailable)?;
                let guarded = crate::postgres::context::begin_registry_transaction(
                    &mut client,
                    self.lock_key,
                    self.lock_timeout,
                    &self.expected,
                )
                .await
                .map_err(|_| MutationError::Unavailable)?;
                guarded
                    .set_statement_budget(
                        deadline.saturating_duration_since(tokio::time::Instant::now()),
                    )
                    .await
                    .map_err(|_| MutationError::Unavailable)?;
                let authority = ProposalAuthority::for_system(
                    guarded.transaction(),
                    &self.expected,
                    &self.registry,
                    &action_id,
                    id,
                    &frozen,
                )
                .await
                .map_err(|_| MutationError::PreconditionFailed)?;
                guarded
                    .commit()
                    .await
                    .map_err(|_| MutationError::Unavailable)?;
                authority
            };
            #[cfg(feature = "postgres-test")]
            if let Some(barrier) = &self.automatic_apply_barrier_for_test {
                barrier.loaded.notify_one();
                barrier.resume.notified().await;
            }
            let correlation = crate::correlation::RequestCorrelation::breg_created();
            let key = format!("breg-proposal-automatic-{job_id}");
            self.proposal_mutation_with_deadline(
                ProposalMutationInput {
                    receipt: None,
                    action_id: &action_id,
                    proposal_id: Some(id),
                    operation: ProposalAuthorityOperation::Lifecycle(ProposalOperation::Apply),
                    authority: &authority,
                    idempotency_key: &key,
                    // The claimed lease, the submission version and the
                    // frozen effect digest fence this Apply inside its own
                    // transaction. A Proposal ETag read earlier would also
                    // fence on thread activity, which never changes what is
                    // applied.
                    expected_etag: None,
                    input: None,
                    submission_version: Some(frozen.version().get()),
                    effect_digest: Some(frozen.effect_digest().as_str()),
                    reason: None,
                    executor_lease: Some(crate::api::proposals::ExecutorLease {
                        job_id,
                        claim_token,
                    }),
                    rebase_start_authority: None,
                    attachment: None,
                    form: None,
                    answer: None,
                    message: None,
                    correlation: &correlation,
                    human_identity: None,
                    claims: None,
                    access_headers: None,
                },
                deadline,
            )
            .await
        }
        .await;
        if let Err(error) = result {
            // A completed Evidence check decides recovery even if the lease
            // elapsed while waiting for the provider. The claim token still
            // fences this update against a replacement worker.
            let evidence = match &error {
                MutationError::ActionEvidenceFailure { failure, .. } => {
                    Some(failure.recovery_class())
                }
                _ => None,
            };
            let exhausted = matches!(error, MutationError::ProposalIdentifierExhausted);
            let (retry, code) = match evidence {
                None if exhausted => (false, "identifier-exhausted"),
                Some(EvidenceRecoveryClass::Outage) => (true, "dependency-outage"),
                // Evidence may have moved to a configuration revision this
                // package does not name yet. The approval stands, and the job
                // waits for the activation that adopts it, or for a retry.
                Some(EvidenceRecoveryClass::NotAccepted) => {
                    self.hold_unaccepted_evidence(
                        &action_id,
                        id,
                        i64::from(frozen.version().get()),
                        job_id,
                        claim_token,
                    )
                    .await?;
                    return Ok(true);
                }
                Some(EvidenceRecoveryClass::NotSatisfied) => (false, "application-refused"),
                None if matches!(
                    error,
                    MutationError::Unavailable
                        | MutationError::CommitUnresolved
                        | MutationError::RetryableConflict
                ) =>
                {
                    (true, "dependency-outage")
                }
                None => match crate::mutation::ApplicationRefusal::for_error(&error) {
                    Some(refusal) => (false, refusal.storage_code()),
                    None => {
                        // The job is blocked `application-refused` and the
                        // Proposal stores no blocked reason. The operator sees
                        // the error by its class, which carries no request or
                        // record value.
                        tracing::warn!(
                            target: "registry_breg::proposal_application",
                            error_class = mutation_error_class(&error),
                            "automatic Proposal application failed with an unmapped error"
                        );
                        (false, "application-refused")
                    }
                },
            };
            let client = self
                .pool
                .get()
                .await
                .map_err(|_| MutationError::Unavailable)?;
            client.execute("UPDATE registry_internal.registry_proposal_application_jobs
                SET state=CASE WHEN ($6 OR ($8 AND next_attempt_at<=clock_timestamp())) AND attempt_count<maximum_attempts THEN 'queued' ELSE 'blocked' END,
                    claim_token=NULL,last_error_code=CASE WHEN $8 AND next_attempt_at<=clock_timestamp() THEN 'lease-expired' ELSE $7 END,
                    next_attempt_at=transaction_timestamp()+interval '5 seconds',updated_at=transaction_timestamp()
                WHERE action_id=$1 AND proposal_id=$2 AND submission_version=$3 AND job_id=$4 AND claim_token=$5 AND state='applying'",
                &[&action_id,&id,&i64::from(frozen.version().get()),&job_id,&claim_token,&retry,&code,&(evidence.is_none() && !exhausted)])
                .await.map_err(|_|MutationError::Unavailable)?;
        }
        Ok(true)
    }

    /// Block a leased application whose Evidence answer BReg did not accept,
    /// and tell the Action's hooks once, in one transaction. A replaced lease
    /// or a closed job changes nothing.
    async fn hold_unaccepted_evidence(
        &self,
        action_id: &str,
        proposal_id: Uuid,
        version: i64,
        job_id: Uuid,
        claim_token: Uuid,
    ) -> Result<(), MutationError> {
        let mut client = self
            .pool
            .get()
            .await
            .map_err(|_| MutationError::Unavailable)?;
        let guarded = crate::postgres::context::begin_registry_transaction(
            &mut client,
            self.lock_key,
            self.lock_timeout,
            &self.expected,
        )
        .await
        .map_err(|_| MutationError::Unavailable)?;
        let tx = guarded.transaction();
        // Every writer locks the Proposal before its application job.
        proposal_store::load_document(tx, proposal_id, proposal_store::DocumentLock::Update)
            .await?;
        let held = tx
            .execute(
                "UPDATE registry_internal.registry_proposal_application_jobs
                    SET state='blocked',claim_token=NULL,last_error_code='evidence-not-accepted',
                        updated_at=transaction_timestamp()
                  WHERE action_id=$1 AND proposal_id=$2 AND submission_version=$3
                    AND job_id=$4 AND claim_token=$5 AND state='applying'",
                &[&action_id, &proposal_id, &version, &job_id, &claim_token],
            )
            .await
            .map_err(|_| MutationError::Unavailable)?;
        if held == 1 {
            self.coordinator
                .record_held_application(tx, &self.registry, action_id, proposal_id)
                .await?;
        }
        guarded
            .commit()
            .await
            .map_err(|_| MutationError::Unavailable)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn proposal_attachment_download(
        &self,
        id: Uuid,
        version: u32,
        slot: &str,
        addition: Option<Uuid>,
        authority: &ProposalAuthority,
        review: Option<&crate::api::proposals::ReviewContextDocumentRead<'_>>,
        targets: &BTreeMap<String, crate::api::proposals::ProposalRecordReadAuthority>,
        correlation: &crate::correlation::RequestCorrelation,
    ) -> Result<(String, Vec<u8>), MutationError> {
        let _attempt = self
            .coordinator
            .begin_proposal_read_audit(authority, crate::model::HttpMethod::Get, correlation)
            .await?;
        let deadline = tokio::time::Instant::now() + self.action_timeout;
        let client = self
            .admitted_proposal_read_client(
                authority,
                crate::model::HttpMethod::Get,
                correlation,
                deadline,
            )
            .await?;
        let mut guard = QueryCancellationGuard::new(self.pool.clone(), client);
        let result = tokio::time::timeout_at(deadline, async {
            let mut guarded = self
                .coordinator
                .begin_proposal_transaction(guard.client(), authority)
                .await?;
            guarded
                .set_statement_budget(
                    deadline.saturating_duration_since(tokio::time::Instant::now()),
                )
                .await
                .map_err(|_| MutationError::Unavailable)?;
            let document = proposal_store::load_document(
                guarded.transaction(),
                id,
                proposal_store::DocumentLock::Update,
            )
            .await?;
            if review.is_some() {
                if authority.operation
                    != ProposalAuthorityOperation::Lifecycle(ProposalOperation::GetReviewContext)
                {
                    return Err(MutationError::PreconditionFailed);
                }
                self.coordinator
                    .authorize_proposal_review_read(
                        &mut guarded,
                        &self.registry,
                        &document,
                        authority,
                    )
                    .await?;
            } else {
                if authority.operation
                    != ProposalAuthorityOperation::Lifecycle(ProposalOperation::Get)
                {
                    return Err(MutationError::PreconditionFailed);
                }
                self.coordinator
                    .authorize_proposal_document_guarded(
                        &mut guarded,
                        &self.registry,
                        &document,
                        authority,
                    )
                    .await?;
                // The admitting entry, party included, must still read this
                // slot: the route chose it before the document was locked.
                let readable = self
                    .registry
                    .actions()
                    .actions
                    .iter()
                    .find(|action| action.id == document.action_id)
                    .and_then(|action| match &action.execution {
                        crate::model::CompiledActionExecution::Proposal { proposal } => {
                            authority.permission(proposal)
                        }
                        crate::model::CompiledActionExecution::Immediate => None,
                    })
                    .is_some_and(|grant| grant.readable_attachments.contains(slot));
                if !readable {
                    return Err(MutationError::AuthorizationRefused(
                        registry_platform_authcommon::FailedCheck::Visibility,
                    ));
                }
            }
            if document.header.submission_version != i64::from(version) {
                return Err(MutationError::PreconditionFailed);
            }
            // A file the caller attached stays under the Proposal grant alone.
            // Anyone else's file is a read of each target Record, under the
            // caller's current Record read rule and with its subject entry.
            if review.is_none()
                && !self
                    .coordinator
                    .proposal_file_is_own(
                        guarded.transaction(),
                        &document,
                        slot,
                        addition,
                        authority,
                    )
                    .await?
            {
                self.coordinator
                    .authorize_proposal_target_reads(
                        &mut guarded,
                        &self.registry,
                        &document,
                        authority,
                        targets,
                        correlation,
                    )
                    .await?;
            }
            if let Some(review) = review {
                let action = self
                    .registry
                    .actions()
                    .actions
                    .iter()
                    .find(|action| action.id == document.action_id)
                    .ok_or(MutationError::PreconditionFailed)?;
                let crate::model::CompiledActionExecution::Proposal { proposal } =
                    &action.execution
                else {
                    return Err(MutationError::PreconditionFailed);
                };
                let mapped = match review.source {
                    ReviewDocumentSource::Ask(_) => {
                        addition.is_some() && authority.receives_review_answers
                    }
                    ReviewDocumentSource::Field(field) => match proposal
                        .review_context
                        .as_ref()
                        .and_then(|context| context.fields.get(field))
                    {
                        Some(crate::contract::ProposalContextValueSource::Document {
                            slot: mapped,
                        }) => addition.is_none() && mapped == slot,
                        Some(crate::contract::ProposalContextValueSource::Additions {
                            slot: mapped,
                        }) => addition.is_some() && mapped == slot,
                        _ => false,
                    },
                };
                if !mapped {
                    return Err(MutationError::PreconditionFailed);
                }
                // Run the entire ordinary context disclosure, including consent
                // and membership, under this same transaction before any bytes.
                let context = self
                    .coordinator
                    .proposal_review_value(
                        &mut guarded,
                        &self.registry,
                        &document,
                        authority,
                        review.records,
                        None,
                        None,
                        correlation,
                    )
                    .await?;
                let disclosed = match review.source {
                    ReviewDocumentSource::Field(field) => {
                        if let Some(addition) = addition {
                            let prefix = format!("/v1/proposals/{id}/additions/{addition}?");
                            context["context"]["fields"][field]
                                .as_array()
                                .is_some_and(|items| {
                                    items.iter().any(|item| {
                                        item["download"]["path"]
                                            .as_str()
                                            .is_some_and(|path| path.starts_with(&prefix))
                                    })
                                })
                        } else {
                            !context["context"]["fields"][field].is_null()
                        }
                    }
                    ReviewDocumentSource::Ask(ask) => addition.is_some_and(|addition| {
                        let prefix = format!("/v1/proposals/{id}/additions/{addition}?");
                        context["context"]["asks"].as_array().is_some_and(|asks| {
                            asks.iter()
                                .filter(|item| item["id"] == ask.to_string())
                                .any(|ask| {
                                    ask["answer"]["documents"].as_array().is_some_and(|files| {
                                        files.iter().any(|file| {
                                            file["id"] == addition.to_string()
                                                && file["download"]["path"]
                                                    .as_str()
                                                    .is_some_and(|path| path.starts_with(&prefix))
                                        })
                                    })
                                })
                        })
                    }),
                };
                if context["effectDigest"].as_str() != Some(review.effect_digest)
                    || context["context"]["contract"]["schemaDigest"].as_str()
                        != Some(review.schema_digest)
                    || !disclosed
                {
                    return Err(MutationError::PreconditionFailed);
                }
            }
            self.coordinator
                .verify_proposal_attachment_binding(guarded.transaction())
                .await?;
            let attachment = if let Some(addition) = addition {
                crate::attachment_store::additions::load(
                    guarded.transaction(),
                    &document.action_id,
                    id,
                    i64::from(version),
                    addition,
                    slot,
                )
                .await?
            } else {
                crate::attachment_store::load(
                    guarded.transaction(),
                    &document.action_id,
                    id,
                    i64::from(version),
                    slot,
                )
                .await?
            }
            .ok_or(MutationError::PreconditionFailed)?;
            // Current target, slot, quarantine and deletion-lock admission precede
            // the configured adapter's exact-hash read.
            if authority
                .task_grant
                .as_ref()
                .is_some_and(|binding| !binding.is_current())
            {
                return Err(MutationError::PreconditionFailed);
            }
            let bytes = self
                .coordinator
                .read_proposal_attachment(&attachment)
                .await?;
            if bytes.len() as u64 != attachment.metadata.byte_size
                || crate::attachment_store::content_hash(&bytes) != attachment.metadata.sha256
            {
                return Err(MutationError::Unavailable);
            }
            if authority
                .task_grant
                .as_ref()
                .is_some_and(|binding| !binding.is_current())
            {
                return Err(MutationError::PreconditionFailed);
            }
            guarded
                .commit()
                .await
                .map_err(|_| MutationError::Unavailable)?;
            self.coordinator
                .finish_proposal_read_audit_detail(
                    authority,
                    crate::model::HttpMethod::Get,
                    Some(&document),
                    1,
                    crate::mutation::ProposalReadDisclosure {
                        ask_download: match (review.map(|review| review.source), addition) {
                            (Some(ReviewDocumentSource::Ask(ask)), Some(file)) => Some((ask, file)),
                            _ => None,
                        },
                        ..Default::default()
                    },
                    correlation,
                )
                .await?;
            Ok((attachment.metadata.content_type, bytes))
        })
        .await;
        let result = match result {
            Ok(result) => {
                guard.disarm();
                result
            }
            Err(_) => {
                guard.cancel_and_discard().await;
                Err(MutationError::Unavailable)
            }
        };
        if result.is_err() {
            self.coordinator
                .record_proposal_refusal(authority, crate::model::HttpMethod::Get, correlation)
                .await?;
        }
        result
    }

    /// Probe before any Proposal ID lookup. An empty result gives
    /// `403 acting-for.not-held` without consulting `registry_proposal_state`.
    /// A stated refusal needs every held grant in order for attribution.
    pub(crate) async fn held_proposal_grants<'a>(
        &self,
        authorities: &[&'a ProposalAuthority],
        party: Uuid,
    ) -> Result<Vec<&'a ProposalAuthority>, MutationError> {
        let mut held = Vec::new();
        if authorities.is_empty() {
            return Ok(held);
        }
        let client = self
            .pool
            .get()
            .await
            .map_err(|_| MutationError::Unavailable)?;
        let mut guard = QueryCancellationGuard::new(self.pool.clone(), client);
        for &authority in authorities {
            let mut direct;
            let candidate = match authority.common.acting_for() {
                Some(bound) if bound == party => authority,
                Some(_) => continue,
                None => {
                    direct = authority.clone();
                    direct.common = direct.common.with_acting_for(Some(party));
                    &direct
                }
            };
            let outcome = {
                match self
                    .coordinator
                    .begin_proposal_transaction(guard.client(), candidate)
                    .await
                {
                    Ok(guarded) => {
                        guarded
                            .commit()
                            .await
                            .map_err(|_| MutationError::Unavailable)?;
                        Ok(true)
                    }
                    Err(MutationError::ActingForNotHeld) => Ok(false),
                    Err(error) => Err(error),
                }
            };
            if outcome? {
                held.push(authority);
                if candidate
                    .common
                    .party_binding()
                    .and_then(PartyBinding::stated_actor)
                    .is_none()
                {
                    break;
                }
            }
        }
        guard.disarm();
        Ok(held)
    }

    /// Verify whether the caller holds `authority.common.acting_for()` under
    /// one specific Proposal's grant.
    pub(crate) async fn verify_proposal_acting_for_held(
        &self,
        authority: &ProposalAuthority,
    ) -> Result<bool, MutationError> {
        if authority.common.acting_for().is_none() {
            return Ok(true);
        }
        let client = self
            .pool
            .get()
            .await
            .map_err(|_| MutationError::Unavailable)?;
        let mut guard = QueryCancellationGuard::new(self.pool.clone(), client);
        let outcome = match self
            .coordinator
            .begin_proposal_transaction(guard.client(), authority)
            .await
        {
            Ok(guarded) => {
                guarded
                    .commit()
                    .await
                    .map_err(|_| MutationError::Unavailable)?;
                Ok(true)
            }
            Err(MutationError::ActingForNotHeld) => Ok(false),
            Err(error) => Err(error),
        };
        guard.disarm();
        outcome
    }

    /// Read only the stable route and ownership metadata. The handler must
    /// admit the operation first, and the transaction rechecks authority.
    pub(crate) async fn proposal_route_target(
        &self,
        id: Uuid,
    ) -> Result<Option<(String, String, Option<String>)>, MutationError> {
        let deadline = tokio::time::Instant::now() + self.action_timeout;
        let client = tokio::time::timeout_at(deadline, self.pool.get())
            .await
            .map_err(|_| MutationError::Unavailable)?
            .map_err(|_| MutationError::Unavailable)?;
        let mut guard = QueryCancellationGuard::new(self.pool.clone(), client);
        let sql = "SELECT action_id, owner_reference, subject_reference FROM registry_internal.registry_proposal_state WHERE proposal_id=$1";
        match tokio::time::timeout_at(deadline, guard.client().query_opt(sql, &[&id])).await {
            Ok(row) => {
                guard.disarm();
                Ok(row
                    .map_err(|_| MutationError::Unavailable)?
                    .map(|row| (row.get(0), row.get(1), row.get(2))))
            }
            Err(_) => {
                guard.cancel_and_discard().await;
                Err(MutationError::Unavailable)
            }
        }
    }

    /// The party match of the verified caller on one Proposal, from its
    /// stored owner and subject references.
    pub(crate) fn party_selection(
        &self,
        claims: &crate::api::VerifiedRequestClaims,
        route_authority: Option<&ProposalAuthority>,
        owner_reference: &str,
        subject_reference: Option<&str>,
    ) -> crate::api::proposals::PartySelection {
        let Some(principal) = claims.principal() else {
            return crate::api::proposals::PartySelection::Proposal {
                owner: false,
                subject: false,
            };
        };
        // Another Action may have admitted the route. Without an authority
        // for this Action only the verified caller's direct identity is known.
        let owner = match route_authority {
            Some(authority) => self.coordinator.proposal_owner_of(&authority.common),
            None => self.coordinator.proposal_owner_reference(
                self.coordinator.caller_issuer(claims.caller_issuer()),
                principal,
            ),
        };
        crate::api::proposals::PartySelection::Proposal {
            owner: owner == owner_reference,
            subject: self.coordinator.proposal_subject_matches(
                subject_reference,
                principal,
                crate::api::proposals::acts_for_self(claims),
            ),
        }
    }

    /// The List authority that governs the caller on one candidate: the
    /// profile's entry bound to no party, else its owner entry for a
    /// Proposal the caller filed, else its subject entry. None when the
    /// governing entry does not hold List.
    fn governing_list_authority<'a>(
        &self,
        authorities: &'a [ProposalAuthority],
        action_id: &str,
        owner_reference: &str,
        subject_reference: Option<&str>,
    ) -> Option<&'a ProposalAuthority> {
        let mut candidates = authorities
            .iter()
            .filter(|authority| authority.common.action_id() == action_id);
        let first = candidates.clone().next()?;
        let action = self
            .registry
            .actions()
            .actions
            .iter()
            .find(|action| action.id == action_id)?;
        let crate::model::CompiledActionExecution::Proposal { proposal } = &action.execution else {
            return None;
        };
        let person = authorities
            .iter()
            .filter(|authority| authority.common.action_id() == action_id)
            .any(|authority| authority.person);
        let parties = crate::api::proposals::PartySelection::Proposal {
            owner: self.coordinator.proposal_owner_of(&first.common) == owner_reference,
            subject: self.coordinator.proposal_subject_matches(
                subject_reference,
                first.common.principal(),
                person,
            ),
        };
        let grant = crate::api::proposals::select_proposal_grant(
            proposal,
            first.common.access_profile(),
            ProposalOperation::List,
            parties,
        )?;
        candidates.find(|authority| authority.party == grant.party)
    }

    /// Whether a `target` filter matches a Proposal for this authority. A
    /// subject's filter matches only through the reference inputs its entry
    /// reads, so it cannot learn a reference its projection hides.
    fn target_filter_matches(
        &self,
        document: &proposal_store::ProposalDocument,
        authority: &ProposalAuthority,
        target: Uuid,
    ) -> bool {
        if authority.party != Some(ProposalParty::Subject) {
            return document.input_targets.iter().any(|(_, id)| *id == target);
        }
        let Some(action) = self
            .registry
            .actions()
            .actions
            .iter()
            .find(|action| action.id == document.action_id)
        else {
            return false;
        };
        let crate::model::CompiledActionExecution::Proposal { proposal } = &action.execution else {
            return false;
        };
        let Some(permission) = authority.permission(proposal) else {
            return false;
        };
        let target = target.to_string();
        action.inputs.iter().any(|input| {
            matches!(
                input.field_type,
                crate::contract::FieldTypeSource::Reference { .. }
            ) && permission.readable_inputs.contains(&input.id)
                && document
                    .input
                    .as_ref()
                    .and_then(|values| values.get(&input.id))
                    .and_then(Value::as_str)
                    == Some(target.as_str())
        })
    }

    /// Whether the admitting entry's party matches the caller on the
    /// Proposal. An entry bound to no party always does; the transaction
    /// checks again.
    pub(crate) fn proposal_party_matches(
        &self,
        authority: &ProposalAuthority,
        owner_reference: &str,
        subject_reference: Option<&str>,
    ) -> bool {
        party_admits(
            authority.party,
            || self.coordinator.proposal_owner_of(&authority.common) == owner_reference,
            || {
                self.coordinator.proposal_subject_matches(
                    subject_reference,
                    authority.common.principal(),
                    authority.person,
                )
            },
        )
    }

    pub(crate) async fn proposal_visible(
        &self,
        id: Uuid,
        authority: &ProposalAuthority,
    ) -> Result<(), MutationError> {
        let deadline = tokio::time::Instant::now() + self.action_timeout;
        let client = tokio::time::timeout_at(deadline, self.pool.get())
            .await
            .map_err(|_| MutationError::Unavailable)?
            .map_err(|_| MutationError::Unavailable)?;
        let mut guard = QueryCancellationGuard::new(self.pool.clone(), client);
        let result = tokio::time::timeout_at(deadline, async {
            let mut guarded = self
                .coordinator
                .begin_proposal_transaction(guard.client(), authority)
                .await?;
            guarded
                .set_statement_budget(
                    deadline.saturating_duration_since(tokio::time::Instant::now()),
                )
                .await
                .map_err(|_| MutationError::Unavailable)?;
            let document = proposal_store::load_document(
                guarded.transaction(),
                id,
                proposal_store::DocumentLock::None,
            )
            .await?;
            self.coordinator
                .check_proposal_visibility_guarded(
                    &mut guarded,
                    &self.registry,
                    &document,
                    authority,
                )
                .await?;
            guarded
                .commit()
                .await
                .map_err(|_| MutationError::Unavailable)?;
            Ok(())
        })
        .await;
        match result {
            Ok(result) => {
                guard.disarm();
                result
            }
            Err(_) => {
                guard.cancel_and_discard().await;
                Err(MutationError::Unavailable)
            }
        }
    }

    pub(crate) async fn proposal_mutation(
        &self,
        input: ProposalMutationInput<'_>,
    ) -> Result<MutationOutcome, MutationError> {
        self.proposal_mutation_with_deadline(
            input,
            tokio::time::Instant::now() + self.action_timeout,
        )
        .await
    }
    async fn proposal_mutation_with_deadline(
        &self,
        input: ProposalMutationInput<'_>,
        deadline: tokio::time::Instant,
    ) -> Result<MutationOutcome, MutationError> {
        let _audit = self.coordinator.begin_proposal_audit(&input).await?;
        let authority = input.authority;
        let correlation = input.correlation;
        let method = crate::mutation::proposal_http_method(&input);
        // Boxed here and below, so that no caller holds the whole operation on
        // its own stack.
        let result = Box::pin(self.proposal_mutation_after_attempt(input, deadline)).await;
        if let Err(error) = &result {
            self.coordinator
                .record_proposal_mutation_refusal(authority, method, correlation, Some(error))
                .await?;
        }
        result
    }

    async fn proposal_mutation_after_attempt(
        &self,
        input: ProposalMutationInput<'_>,
        deadline: tokio::time::Instant,
    ) -> Result<MutationOutcome, MutationError> {
        if let Some(binding) = &input.authority.task_grant {
            tokio::time::timeout_at(deadline, self.coordinator.check_task_authority(binding))
                .await
                .map_err(|_| MutationError::Unavailable)??;
        }
        // Reconciliation is a single local exchange. Never stage a file, admit
        // a timer, acquire Evidence, or call the review authority on this path.
        if let Some(receipt) = &input.receipt {
            let client = tokio::time::timeout_at(deadline, self.pool.get())
                .await
                .map_err(|_pool_deadline| MutationError::Unavailable)?
                .map_err(|_pool_unavailable| MutationError::Unavailable)?;
            let mut guard = QueryCancellationGuard::new(self.pool.clone(), client);
            return match tokio::time::timeout_at(
                deadline,
                Box::pin(self.coordinator.proposal_receipt(
                    guard.client(),
                    &self.registry,
                    &input,
                    receipt,
                    deadline,
                )),
            )
            .await
            {
                Ok(result) => {
                    guard.disarm();
                    result
                }
                Err(_) => {
                    guard.cancel_and_discard().await;
                    Err(MutationError::Unavailable)
                }
            };
        }
        let (review_evidence, commit_requests, checked_task_authority) = if input.operation
            == ProposalAuthorityOperation::Lifecycle(ProposalOperation::Apply)
        {
            let preflight = {
                let client = tokio::time::timeout_at(deadline, self.pool.get())
                    .await
                    .map_err(|_| MutationError::Unavailable)?
                    .map_err(|_| MutationError::Unavailable)?;
                let mut guard = QueryCancellationGuard::new(self.pool.clone(), client);
                let preflight = tokio::time::timeout_at(
                    deadline,
                    self.coordinator.preflight_proposal_apply(
                        guard.client(),
                        &self.registry,
                        &input,
                    ),
                )
                .await;
                match preflight {
                    Ok(result) => {
                        guard.disarm();
                        result?
                    }
                    Err(_) => {
                        guard.cancel_and_discard().await;
                        return Err(MutationError::Unavailable);
                    }
                }
            };
            let (task_authority, review, evidence) = match preflight {
                ProposalApplyPreflight::Receipt(receipt) => return Ok(receipt),
                ProposalApplyPreflight::Continue {
                    task_authority,
                    review,
                    evidence,
                } => (task_authority, review, evidence),
            };
            if let Some(binding) = &task_authority {
                tokio::time::timeout_at(deadline, self.coordinator.check_task_authority(binding))
                    .await
                    .map_err(|_| MutationError::Unavailable)??;
            }
            let checked_task_authority = CheckedProposalTaskAuthority::new(task_authority);
            let review_evidence = match review {
                None => None,
                Some((authority, accepted, result_id)) => {
                    let source = self
                        .review_result_source
                        .as_ref()
                        .ok_or(MutationError::Unavailable)?;
                    let fresh = tokio::time::timeout_at(
                        deadline,
                        source.approved_evidence(&authority, &accepted),
                    )
                    .await
                    .map_err(|_| MutationError::Unavailable)??;
                    if result_id.is_some_and(|result_id| fresh.result_id() != result_id) {
                        return Err(MutationError::ProposalReviewResultMismatch);
                    }
                    Some(fresh)
                }
            };
            (review_evidence, evidence, Some(checked_task_authority))
        } else {
            (None, Ok(vec![]), None)
        };
        // Preflight admitted and projected only the frozen guard selectors.
        // Reuse the configured, pinned provider adapter with no checked-out
        // database connection; the coordinator rechecks those same selectors.
        let acquired = match commit_requests {
            Ok(requests) if requests.is_empty() => Ok(Vec::new()),
            Ok(requests) => {
                self.evidence_evaluator
                    .as_ref()
                    .ok_or(MutationError::Unavailable)?
                    .acquire_preconditions(requests, deadline.into_std())
                    .await
            }
            Err(error) => Err(error),
        };
        // The transaction records what a refused answer leaves behind: a hold
        // when BReg did not accept it, and for the leased automatic Apply the
        // refusal no retry can change. An outage ends the Apply here.
        let leased = input.executor_lease.is_some() && input.authority.is_system();
        let (commit_evidence, evidence_failure) = match acquired {
            Ok(acquired) => (acquired, None),
            Err(error @ MutationError::ActionEvidenceFailure { failure, .. })
                if match failure.recovery_class() {
                    EvidenceRecoveryClass::NotAccepted => true,
                    EvidenceRecoveryClass::NotSatisfied => leased,
                    EvidenceRecoveryClass::Outage => false,
                } =>
            {
                (Vec::new(), Some(error))
            }
            Err(error) => return Err(error),
        };
        let client = tokio::time::timeout_at(deadline, self.pool.get())
            .await
            .map_err(|_| MutationError::Unavailable)?
            .map_err(|_| MutationError::Unavailable)?;
        let mut guard = QueryCancellationGuard::new(self.pool.clone(), client);
        let staging = tokio::time::timeout_at(
            deadline,
            self.coordinator.stage_proposal_attachment(
                guard.client(),
                &self.registry,
                &input,
                deadline,
            ),
        )
        .await;
        match staging {
            Ok(Ok(())) => {}
            Ok(Err(error)) => {
                guard.disarm();
                return Err(error);
            }
            Err(_) => {
                guard.cancel_and_discard().await;
                return Err(MutationError::Unavailable);
            }
        }
        let write = tokio::time::timeout_at(
            deadline,
            Box::pin(self.coordinator.execute_proposal(
                guard.client(),
                &self.registry,
                input,
                review_evidence.as_ref(),
                &commit_evidence,
                evidence_failure,
                checked_task_authority.as_ref(),
                deadline,
            )),
        );
        #[cfg(feature = "postgres-test")]
        let write = self.or_write_expiry_for_test(write);
        match write.await {
            Ok(result) => {
                guard.disarm();
                result
            }
            Err(_) => {
                guard.cancel_and_discard().await;
                Err(MutationError::Unavailable)
            }
        }
    }

    /// The bounded write, which also runs out of time when the test says so.
    /// Both ways drop the unfinished write.
    #[cfg(feature = "postgres-test")]
    async fn or_write_expiry_for_test<T>(
        &self,
        write: tokio::time::Timeout<T>,
    ) -> Result<T::Output, ()>
    where
        T: std::future::Future,
    {
        let Some(expiry) = &self.proposal_write_expiry_for_test else {
            return write.await.map_err(|_| ());
        };
        tokio::select! {
            result = write => result.map_err(|_| ()),
            () = expiry.notified() => Err(()),
        }
    }

    /// How long the Proposal link checks of one revision read may take
    /// together. The read computes one deadline from it for all its checks.
    pub(crate) fn proposal_link_budget(&self) -> std::time::Duration {
        self.action_timeout
    }

    /// Whether the caller could read this Proposal. It runs the check a
    /// Proposal read runs, [`Self::proposal_document`], through the same
    /// `authorize_proposal_document`, in its own read transaction, and it
    /// writes no audit entry: the caller is a revision read that audits its own
    /// response. A Proposal the caller may not read, or that no longer exists,
    /// is `Ok(false)`. Every other failure is an error, so a conflict or a
    /// store failure fails the read instead of hiding the link. `deadline` is
    /// the revision read's one deadline for all its link checks.
    pub(crate) async fn proposal_link_readable(
        &self,
        id: Uuid,
        authority: &ProposalAuthority,
        deadline: tokio::time::Instant,
    ) -> Result<bool, MutationError> {
        let client = self.proposal_read_client(authority, deadline).await?;
        let mut guard = QueryCancellationGuard::new(self.pool.clone(), client);
        let result = tokio::time::timeout_at(deadline, async {
            let mut guarded = self
                .coordinator
                .begin_proposal_transaction(guard.client(), authority)
                .await?;
            guarded
                .set_statement_budget(
                    deadline.saturating_duration_since(tokio::time::Instant::now()),
                )
                .await
                .map_err(|_| MutationError::Unavailable)?;
            // No row lock. A link names an applied Proposal, and applied is
            // terminal: no runtime write changes its lifecycle row, inputs,
            // submission or results, and operator erasure and other
            // maintenance take the exclusive registry lock this transaction's
            // shared lock excludes. The Proposal read locks the row to keep a
            // changing document coherent, and `authorize_proposal_document`
            // itself takes no lock for a Get, so a plain read gives the same
            // answer here without waiting behind a lifecycle command's row
            // lock.
            let document = match proposal_store::load_document(
                guarded.transaction(),
                id,
                proposal_store::DocumentLock::None,
            )
            .await
            {
                Ok(document) => document,
                Err(error) => return link_readable(Err(error)),
            };
            let readable = link_readable(
                self.coordinator
                    .authorize_proposal_document_guarded(
                        &mut guarded,
                        &self.registry,
                        &document,
                        authority,
                    )
                    .await,
            )?;
            guarded
                .commit()
                .await
                .map_err(|_| MutationError::Unavailable)?;
            Ok(readable)
        })
        .await;
        match result {
            Ok(result) => {
                guard.disarm();
                result
            }
            Err(_) => {
                guard.cancel_and_discard().await;
                Err(MutationError::Unavailable)
            }
        }
    }

    pub(crate) async fn proposal_document(
        &self,
        id: Uuid,
        authority: &ProposalAuthority,
        claims: &VerifiedRequestClaims,
        correlation: &crate::correlation::RequestCorrelation,
    ) -> Result<(Value, String), MutationError> {
        let _attempt = self
            .coordinator
            .begin_proposal_read_audit(authority, crate::model::HttpMethod::Get, correlation)
            .await?;
        let deadline = tokio::time::Instant::now() + self.action_timeout;
        let client = self
            .admitted_proposal_read_client(
                authority,
                crate::model::HttpMethod::Get,
                correlation,
                deadline,
            )
            .await?;
        let mut guard = QueryCancellationGuard::new(self.pool.clone(), client);
        let result = tokio::time::timeout_at(deadline, async {
            let mut guarded = self
                .coordinator
                .begin_proposal_transaction(guard.client(), authority)
                .await?;
            guarded
                .set_statement_budget(
                    deadline.saturating_duration_since(tokio::time::Instant::now()),
                )
                .await
                .map_err(|_| MutationError::Unavailable)?;
            // Keep the lifecycle, frozen submission, review and application
            // projection coherent while current target authority is checked.
            let document = proposal_store::load_document(
                guarded.transaction(),
                id,
                proposal_store::DocumentLock::Share,
            )
            .await?;
            #[cfg(feature = "postgres-test")]
            self.pause_proposal_read_for_test().await;
            self.coordinator
                .authorize_proposal_document_guarded(
                    &mut guarded,
                    &self.registry,
                    &document,
                    authority,
                )
                .await?;
            let value = self
                .coordinator
                .proposal_public_value(
                    &mut guarded,
                    &self.registry,
                    &document,
                    Some(claims),
                    authority,
                    correlation.request_instant(),
                )
                .await?;
            let etag = self.coordinator.proposal_etag(&document, authority)?;
            if authority
                .task_grant
                .as_ref()
                .is_some_and(|binding| !binding.is_current())
            {
                return Err(MutationError::PreconditionFailed);
            }
            guarded
                .commit()
                .await
                .map_err(|_| MutationError::Unavailable)?;
            self.coordinator
                .finish_proposal_read_audit_detail(
                    authority,
                    crate::model::HttpMethod::Get,
                    Some(&document),
                    1,
                    crate::mutation::ProposalReadDisclosure::for_value(&value),
                    correlation,
                )
                .await?;
            Ok((value, etag))
        })
        .await;
        let result = match result {
            Ok(result) => {
                guard.disarm();
                result
            }
            Err(_) => {
                guard.cancel_and_discard().await;
                Err(MutationError::Unavailable)
            }
        };
        if result.is_err() {
            self.coordinator
                .record_proposal_refusal(authority, crate::model::HttpMethod::Get, correlation)
                .await?;
        }
        result
    }

    /// Read one exact submission under the same Get authority and current
    /// Proposal visibility as [`Self::proposal_document`]. `Ok(None)` is a
    /// submission whose retained outcomes have lapsed.
    pub(crate) async fn proposal_submission_read(
        &self,
        id: Uuid,
        version: u32,
        authority: &ProposalAuthority,
        correlation: &crate::correlation::RequestCorrelation,
        observation: Option<&VerifiedRequestClaims>,
    ) -> Result<Option<Value>, MutationError> {
        let _attempt = self
            .coordinator
            .begin_proposal_read_audit(authority, crate::model::HttpMethod::Get, correlation)
            .await?;
        let deadline = tokio::time::Instant::now() + self.action_timeout;
        let result = async {
            let mut fresh = None;
            loop {
                let client = self
                    .admitted_proposal_read_client(
                        authority,
                        crate::model::HttpMethod::Get,
                        correlation,
                        deadline,
                    )
                    .await?;
                let mut guard = QueryCancellationGuard::new(self.pool.clone(), client);
                let result = tokio::time::timeout_at(deadline, async {
                    let mut guarded = self
                        .coordinator
                        .begin_proposal_transaction(guard.client(), authority)
                        .await?;
                    guarded
                        .set_statement_budget(
                            deadline.saturating_duration_since(tokio::time::Instant::now()),
                        )
                        .await
                        .map_err(|_statement_budget_unavailable| MutationError::Unavailable)?;
                    let document = proposal_store::load_document(
                        guarded.transaction(),
                        id,
                        proposal_store::DocumentLock::Share,
                    )
                    .await?;
                    self.coordinator
                        .authorize_proposal_document_guarded(
                            &mut guarded,
                            &self.registry,
                            &document,
                            authority,
                        )
                        .await?;
                    let value = self
                        .coordinator
                        .proposal_submission_value(
                            guarded.transaction(),
                            &self.registry,
                            &document,
                            version,
                            authority,
                        )
                        .await?;
                    let value = if let (Some(claims), Some(held)) = (observation, value.as_ref()) {
                        let (observed, check) = self
                            .coordinator
                            .proposal_observation(
                                &mut guarded,
                                &self.registry,
                                &document,
                                authority,
                                claims,
                                correlation.request_instant(),
                                held,
                                fresh.as_ref(),
                            )
                            .await?;
                        if let Some(check) = check {
                            guarded
                                .commit()
                                .await
                                .map_err(|_commit_not_confirmed| MutationError::Unavailable)?;
                            return Ok(Err(check));
                        }
                        Some(observed)
                    } else {
                        value
                    };
                    if authority
                        .task_grant
                        .as_ref()
                        .is_some_and(|binding| !binding.is_current())
                    {
                        return Err(MutationError::PreconditionFailed);
                    }
                    guarded
                        .commit()
                        .await
                        .map_err(|_commit_not_confirmed| MutationError::Unavailable)?;
                    // A lapsed submission (410) returns nothing, so it audits an
                    // empty read, not a one-record read.
                    let mut disclosure = value
                        .as_ref()
                        .map(crate::mutation::ProposalReadDisclosure::for_value)
                        .unwrap_or_default();
                    disclosure.asks |= value.as_ref().is_some_and(|v| v.get("askId").is_some());
                    self.coordinator
                        .finish_proposal_read_audit_detail(
                            authority,
                            crate::model::HttpMethod::Get,
                            Some(&document),
                            usize::from(value.is_some()),
                            disclosure,
                            correlation,
                        )
                        .await?;
                    Ok(Ok(value))
                })
                .await;
                let result = match result {
                    Ok(result) => {
                        guard.disarm();
                        result
                    }
                    Err(_proposal_read_deadline) => {
                        guard.cancel_and_discard().await;
                        Err(MutationError::Unavailable)
                    }
                };
                drop(guard);
                let (review, accepted, result_id) = match result? {
                    Ok(observed) => return Ok(observed),
                    Err(check) => check,
                };
                // One independent read from the same review authority as Apply, with
                // no connection held. Re-read all local state before reporting ready.
                if fresh.is_some() {
                    return Err(MutationError::PreconditionFailed);
                }
                let source = self
                    .review_result_source
                    .as_ref()
                    .ok_or(MutationError::Unavailable)?;
                let evidence =
                    tokio::time::timeout_at(deadline, source.approved_evidence(&review, &accepted))
                        .await
                        .map_err(|_review_read_deadline| MutationError::Unavailable)??;
                if evidence.result_id() != result_id {
                    return Err(MutationError::ProposalReviewResultMismatch);
                }
                fresh = Some(evidence);
            }
        }
        .await;
        if result.is_err() {
            self.coordinator
                .record_proposal_refusal(authority, crate::model::HttpMethod::Get, correlation)
                .await?;
        }
        result
    }

    pub(crate) async fn proposal_review_read(
        &self,
        id: Uuid,
        authority: &ProposalAuthority,
        records: &BTreeMap<String, crate::api::proposals::ProposalRecordReadAuthority>,
        include_progress: bool,
        correlation: &crate::correlation::RequestCorrelation,
    ) -> Result<(Value, Option<String>), MutationError> {
        let _attempt = self
            .coordinator
            .begin_proposal_read_audit(authority, crate::model::HttpMethod::Get, correlation)
            .await?;
        let deadline = tokio::time::Instant::now() + self.action_timeout;
        let progress_representation = include_progress && authority.readable_review_progress;
        let result = tokio::time::timeout_at(deadline, async {
            let first = self
                .proposal_review_snapshot(
                    id,
                    authority,
                    records,
                    progress_representation,
                    deadline,
                    correlation,
                )
                .await?;
            let Some(expected) = first.progress_binding else {
                self.coordinator
                    .finish_proposal_read_audit_detail(
                        authority,
                        crate::model::HttpMethod::Get,
                        Some(&first.document),
                        1,
                        crate::mutation::ProposalReadDisclosure::for_value(&first.value),
                        correlation,
                    )
                    .await?;
                return Ok((
                    first.value,
                    (!progress_representation).then_some(first.etag),
                ));
            };

            let now = tokio::time::Instant::now();
            let latest_progress_end = deadline
                .checked_sub(REVIEW_PROGRESS_FINAL_READ_RESERVE)
                .unwrap_or(now);
            let progress_deadline = (now + REVIEW_PROGRESS_LOOKUP_TIMEOUT).min(latest_progress_end);
            let progress = if progress_deadline > now {
                match tokio::time::timeout_at(
                    progress_deadline,
                    self.coordinator.request_review_progress(&expected),
                )
                .await
                {
                    Ok(Ok(progress)) => progress,
                    Ok(Err(_)) | Err(_) => {
                        tracing::warn!("optional review progress lookup did not complete");
                        None
                    }
                }
            } else {
                tracing::warn!("optional review progress lookup had no remaining time budget");
                None
            };

            let mut fresh = self
                .proposal_review_snapshot(id, authority, records, true, deadline, correlation)
                .await?;
            let progress_served =
                fresh.progress_binding.as_ref() == Some(&expected) && progress.is_some();
            if progress_served {
                fresh.value["progressCode"] = json!(progress);
            }
            self.coordinator
                .finish_proposal_read_audit(
                    authority,
                    crate::model::HttpMethod::Get,
                    Some(&fresh.document),
                    1,
                    progress_served.then_some(crate::mutation::REVIEW_PROGRESS_REFERENCE),
                    correlation,
                )
                .await?;
            Ok((fresh.value, None))
        })
        .await
        .unwrap_or(Err(MutationError::Unavailable));
        if result.is_err() {
            self.coordinator
                .record_proposal_refusal(authority, crate::model::HttpMethod::Get, correlation)
                .await?;
        }
        result
    }

    async fn proposal_review_snapshot(
        &self,
        id: Uuid,
        authority: &ProposalAuthority,
        records: &BTreeMap<String, crate::api::proposals::ProposalRecordReadAuthority>,
        include_progress: bool,
        deadline: tokio::time::Instant,
        correlation: &crate::correlation::RequestCorrelation,
    ) -> Result<ProposalReviewSnapshot, MutationError> {
        let client = self.proposal_read_client(authority, deadline).await?;
        let mut guard = QueryCancellationGuard::new(self.pool.clone(), client);
        let result = tokio::time::timeout_at(deadline, async {
            let mut guarded = self
                .coordinator
                .begin_proposal_transaction(guard.client(), authority)
                .await?;
            guarded
                .set_statement_budget(
                    deadline.saturating_duration_since(tokio::time::Instant::now()),
                )
                .await
                .map_err(|_| MutationError::Unavailable)?;
            let document = proposal_store::load_document(
                guarded.transaction(),
                id,
                proposal_store::DocumentLock::Share,
            )
            .await?;
            #[cfg(feature = "postgres-test")]
            self.pause_proposal_read_for_test().await;
            self.coordinator
                .authorize_proposal_review_read(&mut guarded, &self.registry, &document, authority)
                .await?;
            let value = self
                .coordinator
                .proposal_review_value(
                    &mut guarded,
                    &self.registry,
                    &document,
                    authority,
                    records,
                    None,
                    None,
                    correlation,
                )
                .await?;
            let progress_binding = if include_progress
                && document.header.state == "submitted"
                && document.blocked_reason.is_none()
                && value["reviewable"] == true
            {
                let workflow = proposal_store::load(
                    guarded.transaction(),
                    &document.action_id,
                    document.proposal_id,
                    false,
                )
                .await?;
                let frozen = workflow
                    .current_proposal()
                    .ok_or(MutationError::PreconditionFailed)?;
                crate::review_store::load_progress_binding(
                    guarded.transaction(),
                    &self.registry,
                    &document.action_id,
                    document.proposal_id,
                    frozen,
                )
                .await?
            } else {
                None
            };
            let etag = self.coordinator.proposal_etag(&document, authority)?;
            if authority
                .task_grant
                .as_ref()
                .is_some_and(|binding| !binding.is_current())
            {
                return Err(MutationError::PreconditionFailed);
            }
            guarded
                .commit()
                .await
                .map_err(|_| MutationError::Unavailable)?;
            Ok(ProposalReviewSnapshot {
                document,
                value,
                etag,
                progress_binding,
            })
        })
        .await;
        match result {
            Ok(result) => {
                guard.disarm();
                result
            }
            Err(_) => {
                guard.cancel_and_discard().await;
                Err(MutationError::Unavailable)
            }
        }
    }

    pub(crate) async fn proposal_task_context_read(
        &self,
        id: Uuid,
        authority: &ProposalAuthority,
        records: &BTreeMap<String, crate::api::proposals::ProposalRecordReadAuthority>,
        request: &crate::api::proposals::ProposalTaskContextRequest,
        selected_fields: &BTreeSet<String>,
        correlation: &crate::correlation::RequestCorrelation,
    ) -> Result<(Value, String), MutationError> {
        let _attempt = self
            .coordinator
            .begin_proposal_read_audit(authority, crate::model::HttpMethod::Post, correlation)
            .await?;
        let deadline = tokio::time::Instant::now() + self.action_timeout;
        let client = self
            .admitted_proposal_read_client(
                authority,
                crate::model::HttpMethod::Post,
                correlation,
                deadline,
            )
            .await?;
        let mut guard = QueryCancellationGuard::new(self.pool.clone(), client);
        let result = tokio::time::timeout_at(deadline, async {
            let mut guarded = self
                .coordinator
                .begin_proposal_transaction(guard.client(), authority)
                .await?;
            guarded
                .set_statement_budget(
                    deadline.saturating_duration_since(tokio::time::Instant::now()),
                )
                .await
                .map_err(|_| MutationError::Unavailable)?;
            let document = proposal_store::load_document(
                guarded.transaction(),
                id,
                proposal_store::DocumentLock::Share,
            )
            .await?;
            #[cfg(feature = "postgres-test")]
            self.pause_proposal_read_for_test().await;
            self.coordinator
                .authorize_proposal_review_read(&mut guarded, &self.registry, &document, authority)
                .await?;
            let value = self
                .coordinator
                .proposal_review_value(
                    &mut guarded,
                    &self.registry,
                    &document,
                    authority,
                    records,
                    Some(selected_fields),
                    Some(request),
                    correlation,
                )
                .await?;
            #[cfg(feature = "postgres-test")]
            self.pause_task_context_for_test().await;
            let etag = self.coordinator.proposal_etag(&document, authority)?;
            if authority
                .task_grant
                .as_ref()
                .is_some_and(|binding| !binding.is_current())
            {
                return Err(MutationError::PreconditionFailed);
            }
            guarded
                .commit()
                .await
                .map_err(|_| MutationError::Unavailable)?;
            self.coordinator
                .finish_proposal_read_audit(
                    authority,
                    crate::model::HttpMethod::Post,
                    Some(&document),
                    1,
                    None,
                    correlation,
                )
                .await?;
            Ok((value, etag))
        })
        .await;
        let result = match result {
            Ok(result) => {
                guard.disarm();
                result
            }
            Err(_) => {
                guard.cancel_and_discard().await;
                Err(MutationError::Unavailable)
            }
        };
        if result.is_err() {
            self.coordinator
                .record_proposal_refusal(authority, crate::model::HttpMethod::Post, correlation)
                .await?;
        }
        result
    }

    pub(crate) async fn list_proposals(
        &self,
        authorities: &[ProposalAuthority],
        query: &ProposalListQuery,
        claims: &VerifiedRequestClaims,
        correlation: &crate::correlation::RequestCorrelation,
        titles: Option<ProposalTargetRead<'_>>,
    ) -> Result<Value, MutationError> {
        let deadline = tokio::time::Instant::now() + self.action_timeout;
        let mut attempts = Vec::new();
        for authority in authorities {
            attempts.push(
                self.coordinator
                    .begin_proposal_read_audit(
                        authority,
                        crate::model::HttpMethod::Get,
                        correlation,
                    )
                    .await?,
            );
        }
        let client = tokio::time::timeout_at(deadline, async {
            for authority in authorities {
                if let Some(binding) = &authority.task_grant {
                    self.coordinator.check_task_authority(binding).await?;
                }
            }
            self.pool
                .get()
                .await
                .map_err(|_| MutationError::Unavailable)
        })
        .await
        .map_err(|_| MutationError::Unavailable)
        .and_then(|result| result);
        let client = match client {
            Ok(client) => client,
            Err(error) => {
                for authority in authorities {
                    self.coordinator
                        .record_proposal_refusal(
                            authority,
                            crate::model::HttpMethod::Get,
                            correlation,
                        )
                        .await?;
                }
                return Err(error);
            }
        };
        let mut guard = QueryCancellationGuard::new(self.pool.clone(), client);
        let result = match tokio::time::timeout_at(
            deadline,
            self.list_proposals_in(
                guard.client(),
                authorities,
                query,
                claims,
                correlation.request_instant(),
                deadline,
            ),
        )
        .await
        {
            Ok(result) => {
                guard.disarm();
                result
            }
            Err(_) => {
                guard.cancel_and_discard().await;
                Err(MutationError::Unavailable)
            }
        };
        // A title uses the Record read service and may need this same
        // pool, including when it has only one available connection.
        drop(guard);
        let result = match result {
            Ok(mut value) => tokio::time::timeout_at(deadline, async {
                if let Some(titles) = titles {
                    titles
                        .add_to_page(
                            &mut value,
                            authorities,
                            correlation,
                            proposal_page_items_budget(query),
                        )
                        .await?;
                }
                append_proposal_lookup_outcomes(&mut value, query)?;
                self.audit_proposal_list(&value, authorities, query, correlation)
                    .await?;
                if authorities.iter().any(|authority| {
                    authority
                        .task_grant
                        .as_ref()
                        .is_some_and(|binding| !binding.is_current())
                }) {
                    return Err(MutationError::PreconditionFailed);
                }
                Ok(value)
            })
            .await
            .map_err(|_| MutationError::Unavailable)
            .and_then(|result| result),
            Err(error) => Err(error),
        };
        if result.is_err() {
            for authority in authorities {
                self.coordinator
                    .record_proposal_refusal(authority, crate::model::HttpMethod::Get, correlation)
                    .await?;
            }
        }
        result
    }

    async fn list_proposals_in(
        &self,
        client: &mut deadpool_postgres::Client,
        authorities: &[ProposalAuthority],
        query: &ProposalListQuery,
        claims: &VerifiedRequestClaims,
        now: time::OffsetDateTime,
        deadline: tokio::time::Instant,
    ) -> Result<Value, MutationError> {
        // A caller-visible input can approach the Action's 2 MiB snapshot
        // ceiling. Leave room for the rest of the Proposal and keep pages
        // below the maintained client's 8 MiB response ceiling.
        let maximum_page_items_bytes = proposal_page_items_budget(query);
        // A turn match needs the full authorized projection. Bound projections,
        // privately scanning raw batches under the existing request deadline.
        let authorization_budget = 2 * query.limit;
        let ids = (!query.ids.is_empty()).then(|| query.ids.iter().copied().collect::<Vec<_>>());
        let target_candidate = query.target.map(|target| json!([target]));
        let mut page_bytes = 0usize;
        let action_ids = authorities
            .iter()
            .map(|authority| authority.common.action_id().to_owned())
            .collect::<Vec<_>>();
        let owner_references = authorities
            .iter()
            .map(|authority| {
                (authority.party == Some(ProposalParty::Owner))
                    .then(|| self.coordinator.proposal_owner_of(&authority.common))
            })
            .collect::<Vec<_>>();
        // A subject authority lists only for a person acting for themselves;
        // any other caller's subject entry matches no Proposal.
        let subject_references = authorities
            .iter()
            .map(|authority| {
                (authority.party == Some(ProposalParty::Subject)).then(|| {
                    if authority.person {
                        self.coordinator
                            .proposal_subject_reference(authority.common.principal())
                    } else {
                        String::new()
                    }
                })
            })
            .collect::<Vec<_>>();
        // An admitted subject entry can bypass stored-target matching only
        // where it governs this Action and profile. An owner entry can shadow it
        // even when that owner entry lacks List.
        let (subject_exceptions, overriding_owners): (Vec<_>, Vec<_>) = authorities
            .iter()
            .zip(&subject_references)
            .map(|(authority, subject)| {
                let Some(subject) = subject.as_ref().filter(|_| authority.person) else {
                    return (None, None);
                };
                let action = authority.common.action_id();
                let subject_governs = |owner: &str| {
                    self.governing_list_authority(authorities, action, owner, Some(subject))
                        .is_some_and(|grant| grant.party == Some(ProposalParty::Subject))
                };
                if !subject_governs("") {
                    return (None, None);
                }
                let owner = self.coordinator.proposal_owner_of(&authority.common);
                let overriding_owner = (!subject_governs(&owner)).then_some(owner);
                (Some(subject), overriding_owner)
            })
            .unzip();
        let has_subject_exception =
            target_candidate.is_some() && subject_exceptions.iter().any(Option::is_some);
        let sql = proposal_list_candidates_sql(has_subject_exception);
        let mut after = query.after;
        let mut items = Vec::new();
        let mut has_more = false;
        let mut continuation = None;
        let mut authorized_projections = 0;
        if authorities
            .iter()
            .any(|authority| authority.common.acting_for().is_some())
        {
            let mut any_held = false;
            for authority in authorities
                .iter()
                .filter(|authority| authority.common.acting_for().is_some())
            {
                match self
                    .coordinator
                    .begin_proposal_transaction(client, authority)
                    .await
                {
                    Ok(guarded) => {
                        guarded
                            .rollback()
                            .await
                            .map_err(|_| MutationError::Unavailable)?;
                        any_held = true;
                        break;
                    }
                    Err(MutationError::ActingForNotHeld) => {}
                    Err(error) => return Err(error),
                }
            }
            if !any_held {
                return Err(MutationError::ActingForNotHeld);
            }
        }
        'page: loop {
            if tokio::time::Instant::now() >= deadline {
                return Err(MutationError::Unavailable);
            }
            // The collection authority restricts Actions before any caller
            // filter. Row/ownership concealment precedes filtering and counts.
            let mut parameters: Vec<&(dyn tokio_postgres::types::ToSql + Sync)> = vec![
                &action_ids,
                &after,
                &query.pending_manual_application,
                &owner_references,
                &query.action,
                &query.state,
                &subject_references,
                &target_candidate,
                &PROPOSAL_CANDIDATE_BATCH,
                &ids,
            ];
            if has_subject_exception {
                parameters.push(&subject_exceptions);
                parameters.push(&overriding_owners);
            }
            let candidates = client
                .query(&sql, &parameters)
                .await
                .map_err(|_| MutationError::Unavailable)?;
            if candidates.is_empty() {
                break 'page;
            }
            let count = candidates.len();
            for candidate in candidates {
                let id: Uuid = candidate.get(0);
                let action_id: String = candidate.get(1);
                after = Some(id);
                let Some(authority) = self.governing_list_authority(
                    authorities,
                    &action_id,
                    &candidate.get::<_, String>(4),
                    candidate.get::<_, Option<String>>(5).as_deref(),
                ) else {
                    continue;
                };
                let mut guarded = match self
                    .coordinator
                    .begin_proposal_transaction(client, authority)
                    .await
                {
                    Ok(guarded) => guarded,
                    Err(MutationError::ActingForNotHeld) => continue,
                    Err(error) => return Err(error),
                };
                let document = proposal_store::load_document_with_ask(
                    guarded.transaction(),
                    id,
                    proposal_store::DocumentLock::Share,
                    Some((candidate.get(2), candidate.get(3))),
                )
                .await?;
                #[cfg(feature = "postgres-test")]
                self.pause_proposal_read_for_test().await;
                if !link_readable(
                    self.coordinator
                        .authorize_proposal_document_guarded(
                            &mut guarded,
                            &self.registry,
                            &document,
                            authority,
                        )
                        .await,
                )? {
                    guarded
                        .rollback()
                        .await
                        .map_err(|_| MutationError::Unavailable)?;
                    continue;
                }
                authorized_projections += 1;
                let matches = query
                    .action
                    .as_ref()
                    .is_none_or(|action| *action == document.action_id)
                    && query
                        .state
                        .as_ref()
                        .is_none_or(|state| *state == document.header.state)
                    && (query.owner.is_none()
                        || document.header.owner_reference
                            == self.coordinator.proposal_owner_of(&authority.common))
                    && query.target.is_none_or(|target| {
                        self.target_filter_matches(&document, authority, target)
                    });
                if matches {
                    let value = self
                        .coordinator
                        .proposal_public_value(
                            &mut guarded,
                            &self.registry,
                            &document,
                            Some(claims),
                            authority,
                            now,
                        )
                        .await?;
                    // The turn is derived from the projection, so the filter
                    // applies to it before the page limit counts the item.
                    let projection_matches = query
                        .turn
                        .as_ref()
                        .is_none_or(|turn| value["turn"].as_str() == Some(turn.as_str()))
                        && (!query.pending_manual_application
                            || (value["applicationStatus"]["mode"] == "manual"
                                && value["applicationStatus"]["state"] == "pending"));
                    if projection_matches {
                        if items.len() == query.limit {
                            has_more = true;
                            guarded
                                .commit()
                                .await
                                .map_err(|_| MutationError::Unavailable)?;
                            break 'page;
                        }
                        let value_bytes = serde_json::to_vec(&value)
                            .map_err(|_| MutationError::Unavailable)?
                            .len()
                            + 1;
                        if page_bytes
                            .checked_add(value_bytes)
                            .is_none_or(|total| total > maximum_page_items_bytes)
                        {
                            if items.is_empty() {
                                return Err(MutationError::Unavailable);
                            }
                            has_more = true;
                            guarded
                                .commit()
                                .await
                                .map_err(|_| MutationError::Unavailable)?;
                            break 'page;
                        }
                        page_bytes += value_bytes;
                        items.push(value);
                    }
                }
                guarded
                    .commit()
                    .await
                    .map_err(|_| MutationError::Unavailable)?;
                if ids.is_none() && authorized_projections == authorization_budget {
                    // Resume after the last authorized candidate already
                    // considered. Do not inspect a further row to decide
                    // whether to emit this continuation.
                    continuation = Some(id);
                    has_more = true;
                    break 'page;
                }
            }
            if count < PROPOSAL_CANDIDATE_BATCH as usize {
                break 'page;
            }
        }
        let mut value = json!({"items":items});
        if authorities.iter().any(|authority| {
            authority
                .task_grant
                .as_ref()
                .is_some_and(|binding| !binding.is_current())
        }) {
            return Err(MutationError::PreconditionFailed);
        }
        if has_more {
            if let Some(id) = continuation {
                value["nextCursor"] = json!(id);
            } else if let Some(id) = value["items"]
                .as_array()
                .and_then(|items| items.last())
                .and_then(|item| item.get("id"))
            {
                value["nextCursor"] = id.clone();
            }
        }
        Ok(value)
    }
    async fn audit_proposal_list(
        &self,
        value: &Value,
        authorities: &[ProposalAuthority],
        query: &ProposalListQuery,
        correlation: &crate::correlation::RequestCorrelation,
    ) -> Result<(), MutationError> {
        let items = value["items"]
            .as_array()
            .ok_or(MutationError::Unavailable)?;
        for authority in authorities {
            let party = authority.party.map(|party| json!(party));
            let disclosed = items
                .iter()
                .filter(|item| {
                    item["actionId"].as_str() == Some(authority.common.action_id())
                        && item.get("partyRole") == party.as_ref()
                })
                .collect::<Vec<_>>();
            let mut disclosure =
                crate::mutation::ProposalReadDisclosure::for_list(disclosed.iter().copied());
            if !query.ids.is_empty() {
                let key = self.audit.profile().key_hasher();
                disclosure.record_references = Some(
                    disclosed
                        .iter()
                        .map(|item| {
                            let id = item["id"].as_str().ok_or(MutationError::Unavailable)?;
                            key.audit_reference_hash(
                                "breg-record-v1",
                                &self.expected.database_id,
                                id,
                            )
                            .map_err(|_| MutationError::Unavailable)
                        })
                        .collect::<Result<Vec<_>, _>>()?,
                );
            }
            self.coordinator
                .finish_proposal_read_audit_detail(
                    authority,
                    crate::model::HttpMethod::Get,
                    None,
                    disclosed.len(),
                    disclosure,
                    correlation,
                )
                .await?;
        }
        Ok(())
    }
}

/// The variant name of an error, without the values some variants carry, so
/// a log names what failed and nothing it failed on.
fn mutation_error_class(error: &MutationError) -> String {
    let debug = format!("{error:?}");
    debug
        .split(|character: char| !character.is_ascii_alphanumeric())
        .next()
        .unwrap_or_default()
        .to_owned()
}

fn proposal_page_items_budget(query: &ProposalListQuery) -> usize {
    // Reserve room for the envelope, continuation and unresolved IDs. Each
    // item separately counts its possible delimiter.
    4 * 1024 * 1024 - 96 - 40 * query.ids.len()
}

fn append_proposal_lookup_outcomes(
    value: &mut Value,
    query: &ProposalListQuery,
) -> Result<(), MutationError> {
    if query.ids.is_empty() {
        return Ok(());
    }
    let returned = value["items"]
        .as_array()
        .ok_or(MutationError::Unavailable)?
        .iter()
        .filter_map(|item| item["id"].as_str())
        .collect::<BTreeSet<_>>();
    let next = value["nextCursor"]
        .as_str()
        .map(Uuid::parse_str)
        .transpose()
        .map_err(|_| MutationError::Unavailable)?;
    let not_found = query
        .ids
        .iter()
        .filter(|id| {
            query.after.is_none_or(|after| **id > after) && next.is_none_or(|next| **id <= next)
        })
        .map(Uuid::to_string)
        .filter(|id| !returned.contains(id.as_str()))
        .collect::<Vec<_>>();
    value["notFound"] = json!(not_found);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_link_check_omits_only_a_refusal_and_fails_on_anything_else() {
        assert_eq!(link_readable(Ok(())), Ok(true));
        for refusal in [
            MutationError::ActingForNotApplicable,
            MutationError::AuthorizationRefused(
                registry_platform_authcommon::FailedCheck::Ownership,
            ),
            MutationError::PreconditionFailed,
            MutationError::MembershipPreconditionFailed,
        ] {
            assert_eq!(link_readable(Err(refusal)), Ok(false));
        }
        for failure in [
            MutationError::Conflict,
            MutationError::RetryableConflict,
            MutationError::Unavailable,
            MutationError::InvalidRequest,
        ] {
            assert_eq!(
                link_readable(Err(failure.clone())),
                Err(failure),
                "a store failure is a 503, never a silent omission"
            );
        }
    }
}

/// The route-level party decision: an entry bound to no party admits, an
/// owner entry admits only the owner, and a subject entry only the subject.
fn party_admits(
    party: Option<ProposalParty>,
    owner: impl FnOnce() -> bool,
    subject: impl FnOnce() -> bool,
) -> bool {
    match party {
        None => true,
        Some(ProposalParty::Owner) => owner(),
        Some(ProposalParty::Subject) => subject(),
    }
}

#[cfg(test)]
mod party_admission_tests {
    use super::*;

    #[test]
    fn each_party_entry_admits_only_its_own_party() {
        for (party, owner, subject, admitted) in [
            (None, false, false, true),
            (Some(ProposalParty::Owner), true, false, true),
            (Some(ProposalParty::Owner), false, true, false),
            (Some(ProposalParty::Subject), false, true, true),
            (Some(ProposalParty::Subject), true, false, false),
            (Some(ProposalParty::Subject), false, false, false),
        ] {
            assert_eq!(
                party_admits(party, || owner, || subject),
                admitted,
                "{party:?} owner={owner} subject={subject}"
            );
        }
    }
}
