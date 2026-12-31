mod ask_clocks;
mod asks;
mod closure;
mod corrections;
mod expiry;
use expiry::{expire_review, owner_time};
pub(crate) mod files;
mod followups;
pub(crate) mod formal_return;
pub(crate) mod group;
mod inbox;
mod maintenance;
pub(crate) mod operator;
mod recovery;
mod required_answers;
mod work;
pub(crate) use work::supports_review_work;
mod source_answers;
mod staffing;
mod work_list;
use asks::{close_open_asks, PRODUCER_CLOCK_SKEW};
use chrono::{DateTime, TimeDelta, Utc};
use deadpool_postgres::GenericClient;
use deadpool_postgres::Transaction;
pub use files::NewReviewFile;
pub use recovery::{CancelBlockedReviewError, CancelledReview, REVIEW_RECOVERY_AUDIT_SCHEMA};
use registry_casework_core::*;
use registry_platform_authcommon::FailedCheck;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest as _, Sha256};
use std::time::{Duration, Instant};
use thiserror::Error;
use tokio_postgres::Row;
use uuid::Uuid;

use crate::open_work::{
    describe_reasons, BlockReason, CurrentConfiguration, OpenReview, PolicyDocument, StoredPolicy,
};
use crate::{CaseworkService, PostgresStore, StoreError};

// A rejected submission or acceptance describes the producer's input.
// The same protocol check on an already stored result means corruption.
fn invalid_review_input(_invalid_binding: ProtocolError) -> ReviewRuntimeError {
    ReviewRuntimeError::Invalid
}

const MAXIMUM_REVIEW_FEED_PAGE: usize = 100;
const MAXIMUM_REVIEW_DRAFT_BYTES: usize = 16 * 1024;
const REVIEW_RETENTION_BATCH_SIZE: i64 = 100;
/// When a due clock is looked at again after its source did not answer.
const SOURCE_CLOCK_RETRY: Duration = Duration::from_secs(30);
/// When a due clock of a blocked review is looked at again. Only an operator
/// ends a block, and each look is audited.
const BLOCKED_CLOCK_RETRY: Duration = Duration::from_secs(300);

/// Check between maintenance items so an admitted transaction and its audit
/// can settle together. A manual pass has no host stop signal.
#[derive(Clone, Copy, Default)]
pub(crate) struct MaintenanceStop<'a>(pub(crate) Option<&'a tokio::sync::watch::Receiver<bool>>);

impl<'a> MaintenanceStop<'a> {
    pub(crate) fn requested(self) -> bool {
        self.0.is_some_and(|stop| *stop.borrow())
    }

    /// Wait for the stop, for a call that may never answer.
    async fn wait(self) {
        match self.0 {
            // A host that is gone has stopped as well.
            Some(stop) => drop(stop.clone().wait_for(|stopped| *stopped).await),
            None => std::future::pending().await,
        }
    }

    fn pending<T>(self, items: Vec<T>) -> impl Iterator<Item = T> + 'a
    where
        T: 'a,
    {
        items.into_iter().take_while(move |_| !self.requested())
    }
}

#[derive(Clone, Copy)]
enum ReviewTaskListView {
    Reviewer(Option<ReviewTaskOwnership>),
    Supervision {
        request_id: Option<Uuid>,
        state: Option<SupervisoryReviewTaskState>,
    },
    OwnDecisions,
}

impl ReviewTaskListView {
    fn is_supervisory(self) -> bool {
        matches!(self, Self::Supervision { .. })
    }

    fn ownership(self) -> Option<ReviewTaskOwnership> {
        match self {
            Self::Reviewer(ownership) => ownership,
            Self::Supervision { .. } | Self::OwnDecisions => None,
        }
    }

    fn request_id(self) -> Option<Uuid> {
        match self {
            Self::Reviewer(_) | Self::OwnDecisions => None,
            Self::Supervision { request_id, .. } => request_id,
        }
    }

    fn supervisory_state(self) -> Option<SupervisoryReviewTaskState> {
        match self {
            Self::Reviewer(_) | Self::OwnDecisions => None,
            Self::Supervision { state, .. } => state,
        }
    }

    fn matches_supervisory_state(self, state: &ReviewTaskState) -> bool {
        let Some(expected) = self.supervisory_state() else {
            return true;
        };
        let current = match state {
            ReviewTaskState::Open => SupervisoryReviewTaskState::Open,
            ReviewTaskState::Held { .. } => SupervisoryReviewTaskState::Held,
            ReviewTaskState::Decided => SupervisoryReviewTaskState::Decided,
        };
        current == expected
    }

    fn is_own_decisions(self) -> bool {
        matches!(self, Self::OwnDecisions)
    }
    fn needs_current_scan_scope(self) -> bool {
        self.request_id().is_some() || self.supervisory_state().is_some() || self.is_own_decisions()
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ReviewTaskScanContext<'a> {
    feed: &'static str,
    role: CaseworkActsAs,
    supervisory: bool,
    ownership: Option<ReviewTaskOwnership>,
    #[serde(skip_serializing_if = "Option::is_none")]
    own_decisions: Option<bool>,
    queue: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    request_id: Option<Uuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    state: Option<SupervisoryReviewTaskState>,
    source_profile: Option<&'a str>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReviewCreateOutcome<T = ReviewRequestAccepted> {
    pub producer_id: String,
    pub accepted: T,
    pub recovered: bool,
}

/// Keep one audit admission across exact recovery and a fresh submission.
enum ReviewRecovery {
    Fresh(Box<crate::audit::AuditOperation>),
    Recovered(Box<ReviewCreateOutcome>),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ReviewResultRead {
    Available(Box<TimedReviewResult>),
    Pending,
    Expired,
}

pub use registry_casework_core::ReviewTaskDecisionRequest;

#[derive(Clone, Debug)]
pub(crate) struct LeasedReviewCompletion {
    pub event: registry_casework_core::ReviewCompletion,
    pub destination_id: String,
    pub recipient_binding: String,
}

#[derive(Debug, Error)]
pub enum ReviewRuntimeError {
    #[error("the expected review policy binding does not match the active policy")]
    PolicyMismatch,
    #[error(
        "narrow the queue or exact subject query to complete it within the configured read budget"
    )]
    QueryTooBroad,
    #[error("the review resource was not found")]
    NotFound,
    /// The context source refused or concealed the subject. Callers see the
    /// same answer as `NotFound`. The operator's refusal names the source.
    #[error("the review resource was not found")]
    SourceConcealed,
    #[error("the review resource was not found")]
    NotHeldByReader,
    /// An open review that cannot continue under the current configuration,
    /// with why. The caller learns that it is blocked and the operator's plan
    /// says why.
    #[error("the review is blocked: {0}")]
    Blocked(String),
    #[error("the caller is not authorized for this review operation")]
    Forbidden(FailedCheck),
    #[error("the retained submission has different canonical content")]
    SubmissionConflict,
    #[error("the retained review result has expired")]
    ResultExpired,
    #[error("the request already has an open ask")]
    ReviewAskAlreadyOpen,
    #[error("the request has reached its limit of 50 asks")]
    ReviewAskLimitReached,
    #[error("the answer time precedes the ask or lies in the future")]
    ReviewAskAnswerTimeInvalid,
    #[error("the required review ask has not been answered")]
    ReviewAskAnswerRequired,
    #[error("the source does not declare the requested form")]
    ReviewAskFormUnknown,
    #[error("the stage of this task does not offer asks")]
    ReviewAskNotOffered,
    #[error("the ask is not open")]
    ReviewAskNotOpen,
    #[error("the producer of this request does not read asks")]
    ReviewAskProducerUnsupported,
    #[error("the task is not at the active stage of a request under review")]
    ReviewAskTaskInactive,
    #[error("the result names a file that is not the one on this task")]
    FileNotAttached,
    #[error("the document store does not release the file")]
    FileNotReady,
    #[error("the review policy or the document store does not accept the file")]
    FileNotAccepted,
    #[error("the document store is unavailable")]
    FileStoreUnavailable,
    #[error("this deployment connects no document store")]
    FileStoreNotConfigured,
    #[error("the review task must be held by the caller")]
    TaskNotHeld,
    #[error("the caller initiated this review and its stage excludes them")]
    InitiatorExcluded,
    #[error("a different reviewer must supply each approval")]
    DistinctApproverRequired,
    #[error("the review policy excludes its initiator, so the request must name one")]
    InitiatorRequired,
    #[error("the review resource revision changed")]
    RevisionConflict,
    #[error("the idempotency key was reused with different review input")]
    IdempotencyConflict,
    #[error("the retained idempotency response expired")]
    IdempotencyExpired,
    #[error("the review input is invalid")]
    Invalid,
    #[error(transparent)]
    Validation(ReviewValidationError),
    #[error("stored review state is invalid")]
    Corrupt,
    #[error("a separate source bearer token is required for current-source review work")]
    SourceAuthorizationRequired,
    #[error("the source read session has expired")]
    SourceAuthorizationExpired,
    #[error(transparent)]
    SourceAuthentication(crate::auth::AuthenticationError),
    #[error("a separate source bearer is not accepted for this review")]
    SourceHeaderNotAllowed,
    #[error("a source profile is required for source-context review work")]
    SourceProfileRequired,
    #[error("a source profile does not apply to submitted review work")]
    SourceProfileNotApplicable,
    #[error("the source is temporarily unavailable")]
    SourceUnavailable,
    #[error("the source version differs from Casework")]
    SourceVersionMismatch,
    #[error("the source version is unavailable")]
    SourceVersionUnavailable,
    #[error("the source response is invalid")]
    SourceInvalid,
    #[error(transparent)]
    Store(#[from] StoreError),
}

impl From<tokio_postgres::Error> for ReviewRuntimeError {
    fn from(error: tokio_postgres::Error) -> Self {
        Self::Store(StoreError::Postgres(error))
    }
}

impl From<serde_json::Error> for ReviewRuntimeError {
    fn from(error: serde_json::Error) -> Self {
        Self::Store(StoreError::Json(error))
    }
}

fn review_validation_error(error: ReviewDecisionValidationError) -> ReviewRuntimeError {
    match error {
        ReviewDecisionValidationError::Structured(error) => ReviewRuntimeError::Validation(error),
        ReviewDecisionValidationError::Policy(_) => ReviewRuntimeError::Corrupt,
    }
}

fn map_review_decision_error(error: ReviewDecisionError) -> ReviewRuntimeError {
    match error {
        ReviewDecisionError::TaskNotHeld | ReviewDecisionError::HolderMismatch => {
            ReviewRuntimeError::TaskNotHeld
        }
        ReviewDecisionError::InitiatorExcluded => ReviewRuntimeError::InitiatorExcluded,
        ReviewDecisionError::DuplicateReviewer
        | ReviewDecisionError::PreviousStageReviewerExcluded => {
            ReviewRuntimeError::Forbidden(FailedCheck::SeparationOfDuties)
        }
        ReviewDecisionError::ProfileNotEligible => {
            ReviewRuntimeError::Forbidden(FailedCheck::AccessProfile)
        }
        ReviewDecisionError::Validation(error) => review_validation_error(error),
        ReviewDecisionError::Policy(_) => ReviewRuntimeError::Corrupt,
        ReviewDecisionError::OutcomeNotAllowed { declared, .. } => ReviewRuntimeError::Validation(
            ReviewValidationError::new("$.outcome", ReviewValidationReason::OutcomeNotDeclared)
                .allowing(declared),
        ),
        ReviewDecisionError::ApprovalOutcomeDiffers { chosen } => ReviewRuntimeError::Validation(
            ReviewValidationError::new("$.outcome", ReviewValidationReason::ApprovalOutcomeDiffers)
                .allowing(vec![chosen]),
        ),
        _ => ReviewRuntimeError::Invalid,
    }
}

/// A stored clock the shared calendar refuses is corrupt state. The operator
/// log keeps the calendar's reason and the clock field it concerns.
fn clock_evaluation_error(clock: &ClockPolicy, error: ClockPolicyError) -> ReviewRuntimeError {
    tracing::error!(
        clock = clock.id(),
        reason = %error,
        "the active Casework policy has a clock the calendar cannot evaluate; correct the clock or its calendar and activate the policy again"
    );
    ReviewRuntimeError::Corrupt
}

#[derive(Clone)]
struct ProducerAdmission {
    producer: registry_casework_core::ReviewProducerPolicy,
}

/// A requester-role caller entitled to a request's requester-visible history.
enum RequesterReader {
    /// The admitted producer, bound to its exact identity.
    Producer(Box<registry_casework_core::ReviewProducerPolicy>),
    /// A person reading as the recorded initiator of a request admitted by
    /// one of these producers, each of which declares the caller's profile as
    /// its initiator profile.
    Initiator(std::collections::BTreeSet<String>),
}

#[derive(Clone)]
struct ReviewRequestRecord {
    request_id: Uuid,
    producer_id: String,
    producer_issuer: String,
    producer_subject: String,
    source_namespace: String,
    subject: SubjectBinding,
    requester_reference: String,
    title: Option<String>,
    policy: StoredPolicy,
    /// Whether the producer submitted the context, so no source is read.
    submitted: bool,
    submission_digest: ContentDigest,
    lifecycle: ReviewRequestLifecycle,
    active_stage: Option<u16>,
    created_at: DateTime<Utc>,
    expires_at: Option<DateTime<Utc>>,
    first_submitted_at: Option<DateTime<Utc>>,
    updated_at: DateTime<Utc>,
    result_available_until: Option<DateTime<Utc>>,
    result_erased_at: Option<DateTime<Utc>>,
    initiator: Option<IssuerPrincipal>,
    result_constraints: Option<Value>,
    context: Option<registry_casework_core::ReviewContext>,
    answer_references: required_answers::References,
    group: Option<group::Stored>,
    work_id: Uuid,
    work_round: u32,
    return_binding: Option<String>,
    return_inputs: Option<String>,
    return_replaces: Option<i64>,
}

static SUBMITTED_CONTEXT: ReviewContextPolicy = ReviewContextPolicy::Submitted;

impl ReviewRequestRecord {
    /// The context policy to run. A submitted context needs no source, so it
    /// stays readable when the rest of the stored policy is not.
    fn context_policy(&self) -> Result<&ReviewContextPolicy, ReviewRuntimeError> {
        match self.policy.closure() {
            Ok(policy) => Ok(&policy.context),
            Err(_) if self.submitted => Ok(&SUBMITTED_CONTEXT),
            Err(error) => Err(error),
        }
    }

    /// The provider a source-backed review reads.
    fn context_provider(&self) -> Option<&str> {
        if self.submitted {
            None
        } else {
            self.policy.document.context_provider()
        }
    }

    /// Why this open review cannot continue under `configuration`. A settled
    /// review has nothing left to continue.
    fn block_reasons(
        &self,
        configuration: &CurrentConfiguration<'_>,
    ) -> std::collections::BTreeSet<BlockReason> {
        let Some(active_stage) = self
            .active_stage
            .filter(|_| self.lifecycle == ReviewRequestLifecycle::Reviewing)
        else {
            return std::collections::BTreeSet::new();
        };
        configuration.block_reasons(&OpenReview {
            policy: &self.policy,
            producer_id: &self.producer_id,
            source_namespace: &self.source_namespace,
            active_stage: usize::from(active_stage),
            names_initiator: self.initiator.is_some(),
        })
    }

    /// Refuse to move a blocked review. Call it once the caller may know the
    /// review exists, and inside the transaction that moves it.
    fn ensure_continues(
        &self,
        configuration: &CurrentConfiguration<'_>,
    ) -> Result<(), ReviewRuntimeError> {
        let reasons = self.block_reasons(configuration);
        if reasons.is_empty() {
            Ok(())
        } else {
            Err(ReviewRuntimeError::Blocked(describe_reasons(&reasons)))
        }
    }
}

/// What a current source must answer before Casework lists review work.
/// The source stops offering a subject for review once it acts on the
/// outcome, so decided work requires only that the source still shows the
/// subject to this caller. Direct reads of retained terminal Casework state
/// do not release source context and use Casework authority instead.
/// Open work and task mutations still require a reviewable subject; a new
/// note on settled work requires current source visibility.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SourceDisclosure {
    Reviewable,
    Visible,
}

impl SourceDisclosure {
    fn for_request(record: &ReviewRequestRecord) -> Self {
        if record.lifecycle == ReviewRequestLifecycle::Reviewing {
            Self::Reviewable
        } else {
            Self::Visible
        }
    }

    fn for_task(task_decided: bool) -> Self {
        if task_decided {
            Self::Visible
        } else {
            Self::Reviewable
        }
    }
}

impl CaseworkService {
    /// The single current-source provider configured by the project for
    /// collection routes. Refuses projects with zero or multiple providers.
    pub(crate) fn collection_human_source_provider(&self) -> Result<String, ReviewRuntimeError> {
        let providers: std::collections::BTreeSet<_> = self
            .project
            .review_policies
            .iter()
            .filter_map(|policy| match &policy.context {
                ReviewContextPolicy::CurrentSource { provider, .. } => Some(provider.clone()),
                ReviewContextPolicy::Submitted => None,
            })
            .collect();
        if providers.len() != 1 {
            return Err(ReviewRuntimeError::SourceProfileNotApplicable);
        }
        Ok(providers.into_iter().next().expect("one provider"))
    }

    pub(crate) fn has_any_current_source_policy(&self) -> bool {
        self.project
            .review_policies
            .iter()
            .any(|policy| matches!(policy.context, ReviewContextPolicy::CurrentSource { .. }))
    }

    pub(crate) fn has_only_current_source_policies(&self) -> bool {
        !self.project.review_policies.is_empty()
            && self
                .project
                .review_policies
                .iter()
                .all(|policy| matches!(policy.context, ReviewContextPolicy::CurrentSource { .. }))
    }

    pub(crate) fn has_session_source_policy(&self) -> bool {
        self.project
            .review_policies
            .iter()
            .any(|policy| self.session_source_profile_for(&policy.context).is_some())
    }

    fn session_source_profile(&self, provider: &str) -> Option<&str> {
        self.providers.get(provider)?.session_read_profile()
    }

    fn session_source_profile_for(&self, context: &ReviewContextPolicy) -> Option<&str> {
        match context {
            ReviewContextPolicy::CurrentSource { provider, .. } => {
                self.session_source_profile(provider)
            }
            ReviewContextPolicy::Submitted => None,
        }
    }

    fn review_display_profile<'a>(
        &'a self,
        record: &ReviewRequestRecord,
        selected: Option<&'a str>,
        delegated: bool,
    ) -> Option<&'a str> {
        if delegated {
            selected
        } else {
            record
                .context_provider()
                .and_then(|provider| self.session_source_profile(provider))
                .or(selected)
        }
    }

    /// How long one source read may take.
    fn page_deadline(&self) -> Duration {
        Duration::from_millis(self.project.inbox.page_deadline_milliseconds)
    }

    /// The source contract a review's display fields can be read under now.
    /// None when the review is not source-backed, when this release cannot
    /// read its policy, or when its provider is no longer the one it was
    /// accepted with. Lists leave such a review out rather than fail.
    fn readable_source<'r>(
        &self,
        record: &'r ReviewRequestRecord,
    ) -> Option<(&'r str, &'r registry_casework_core::ReviewContextContract)> {
        let policy = record.policy.readable()?;
        let ReviewContextPolicy::CurrentSource { provider, contract } = &policy.context else {
            return None;
        };
        self.store
            .current_configuration()
            .ok()?
            .context_provider_unchanged(policy, provider)
            .then_some((provider.as_str(), contract))
    }

    /// Whether no list can show this review, because its source can no longer
    /// be read under the policy it was accepted with. Finding that out reads
    /// nothing, so it does not count toward what one request may examine.
    fn source_unreadable(&self, record: &ReviewRequestRecord) -> bool {
        !record.submitted && self.readable_source(record).is_none()
    }

    fn refuse_pair_on_session_source(
        &self,
        record: &ReviewRequestRecord,
    ) -> Result<(), ReviewRuntimeError> {
        if self.pending_source.is_some()
            && record
                .context_provider()
                .is_some_and(|provider| self.session_source_profile(provider).is_some())
        {
            return Err(ReviewRuntimeError::SourceHeaderNotAllowed);
        }
        Ok(())
    }

    /// Resolves the invocation-local human source provider after Casework
    /// visibility has already succeeded. When a separate source bearer was
    /// supplied on a single-target route, cryptographic same-human
    /// verification runs here and any refusal is concealed as `NotFound`
    /// (`visibility`) so development `failedCheck` and metrics never disclose
    /// target existence.
    pub(crate) async fn resolve_human_source_provider(
        &self,
        provider_id: &str,
        token: &str,
    ) -> Result<std::sync::Arc<dyn ReviewContextProvider>, ReviewRuntimeError> {
        if let Some(profile) = self.session_source_profile(provider_id) {
            if self.pending_source.is_some() {
                return Err(ReviewRuntimeError::SourceHeaderNotAllowed);
            }
            let pending =
                self.session_source
                    .as_ref()
                    .ok_or(ReviewRuntimeError::SourceAuthentication(
                        crate::auth::AuthenticationError::Refused(FailedCheck::CredentialMissing),
                    ))?;
            return pending
                .verify_and_wrap(self.providers[provider_id].clone(), profile.to_owned())
                .await
                .map_err(ReviewRuntimeError::SourceAuthentication);
        }
        if let Some(pending) = &self.pending_source {
            let original = self
                .providers
                .get(provider_id)
                .ok_or(ReviewRuntimeError::NotFound)?;
            return pending
                .verify_and_wrap(provider_id, std::sync::Arc::clone(original))
                .await;
        }
        if !self.source_admitted && token.trim().is_empty() {
            return Err(ReviewRuntimeError::SourceAuthorizationRequired);
        }
        self.providers
            .get(provider_id)
            .cloned()
            .ok_or(ReviewRuntimeError::SourceUnavailable)
    }
    pub async fn erase_expired_reviews(&self) -> Result<u64, ReviewRuntimeError> {
        self.store.erase_expired_reviews_at(Utc::now()).await
    }

    pub async fn create_review_request(
        &self,
        actor: &ActorContext,
        request: ReviewCreateRequest,
        idempotency_key: &str,
    ) -> Result<ReviewCreateOutcome, ReviewRuntimeError> {
        request.check().map_err(|_| ReviewRuntimeError::Invalid)?;
        let admission = self.producer_for_create(actor, &request)?;
        let digest = submission_digest(&admission.producer.id, &request.subject.source, &request)
            .map_err(|_| ReviewRuntimeError::Invalid)?;
        self.create_bound_review(
            actor,
            &admission.producer,
            request,
            digest,
            None,
            None,
            None,
            idempotency_key,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn create_bound_review(
        &self,
        actor: &ActorContext,
        producer: &ReviewProducerPolicy,
        request: ReviewCreateRequest,
        digest: ContentDigest,
        expires_after_seconds: Option<u32>,
        previous: Option<&ReviewAnswerReference>,
        work_id: Option<Uuid>,
        idempotency_key: &str,
    ) -> Result<ReviewCreateOutcome, ReviewRuntimeError> {
        let audit = self
            .store
            .begin_audit(crate::audit::request_record(
                "review-request-created",
                Some(actor),
                &actor.profile_id,
                json!({}),
            ))
            .await?;
        let audit = match self
            .store
            .recover_review(
                producer,
                actor,
                &request,
                &digest,
                previous,
                work_id,
                idempotency_key,
                audit,
            )
            .await?
        {
            ReviewRecovery::Recovered(recovered) => return Ok(*recovered),
            ReviewRecovery::Fresh(audit) => *audit,
        };
        // A replay never depends on the reader being available. Keep any
        // fresh refusal until after the transaction's second receipt check.
        let group = group::prepare(self, producer, &request, work_id).await;
        let formal = formal_return::prepare(self, producer, &request, work_id).await;
        self.store
            .create_review(
                group,
                formal,
                producer,
                actor,
                request,
                &self.project,
                digest,
                expires_after_seconds,
                previous,
                work_id,
                idempotency_key,
                audit,
            )
            .await
    }

    pub async fn review_request(
        &self,
        actor: &ActorContext,
        request_id: Uuid,
    ) -> Result<ReviewRequestView, ReviewRuntimeError> {
        self.review_request_with_progress(actor, request_id, false)
            .await
    }

    pub async fn review_request_progress(
        &self,
        actor: &ActorContext,
        request_id: Uuid,
    ) -> Result<ReviewRequestView, ReviewRuntimeError> {
        self.review_request_with_progress(actor, request_id, true)
            .await
    }

    async fn review_request_with_progress(
        &self,
        actor: &ActorContext,
        request_id: Uuid,
        include_progress: bool,
    ) -> Result<ReviewRequestView, ReviewRuntimeError> {
        let admission = self.producer_for_actor(actor)?;
        self.store
            .review_request(&admission.producer, request_id, include_progress)
            .await
    }

    pub fn review_policy_descriptions(
        &self,
        actor: &ActorContext,
    ) -> Result<Vec<ReviewPolicyClosure>, ReviewRuntimeError> {
        let allowed = match actor.role {
            CaseworkActsAs::Operator | CaseworkActsAs::Recovery => {
                return Err(ReviewRuntimeError::Forbidden(FailedCheck::Operation))
            }
            CaseworkActsAs::Requester => self.producer_for_actor(actor)?.producer.review_policies,
            CaseworkActsAs::Staff | CaseworkActsAs::Supervisor => self
                .project
                .review_policies
                .iter()
                .filter(|policy| {
                    policy
                        .stages
                        .iter()
                        .any(|stage| stage.deciding_profiles.contains(&actor.profile_id))
                })
                .map(|policy| policy.id.clone())
                .collect(),
            CaseworkActsAs::Administrator => self
                .project
                .review_policies
                .iter()
                .map(|policy| policy.id.clone())
                .collect(),
        };
        self.project
            .review_policies
            .iter()
            .filter(|policy| allowed.contains(&policy.id))
            .map(|policy| {
                self.project
                    .compile_policy(&policy.id)
                    .map_err(|_| ReviewRuntimeError::Corrupt)
            })
            .collect()
    }

    pub fn review_policy_description(
        &self,
        actor: &ActorContext,
        policy_id: &str,
    ) -> Result<ReviewPolicyClosure, ReviewRuntimeError> {
        self.review_policy_descriptions(actor)?
            .into_iter()
            .find(|policy| policy.identity.id == policy_id)
            .ok_or(ReviewRuntimeError::NotFound)
    }

    pub async fn review_tasks(
        &self,
        actor: &ActorContext,
        source_profile_id: Option<&str>,
        token: &str,
        queue: Option<&str>,
        cursor: Option<Uuid>,
        limit: usize,
    ) -> Result<ReviewTaskPage, ReviewRuntimeError> {
        self.review_tasks_with_ownership(
            actor,
            source_profile_id,
            token,
            queue,
            None,
            cursor,
            limit,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn review_tasks_with_ownership(
        &self,
        actor: &ActorContext,
        source_profile_id: Option<&str>,
        token: &str,
        queue: Option<&str>,
        ownership: Option<ReviewTaskOwnership>,
        cursor: Option<Uuid>,
        limit: usize,
    ) -> Result<ReviewTaskPage, ReviewRuntimeError> {
        self.review_task_page(
            actor,
            source_profile_id,
            token,
            queue,
            ReviewTaskListView::Reviewer(ownership),
            cursor,
            limit,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn supervisory_review_tasks(
        &self,
        actor: &ActorContext,
        source_profile_id: Option<&str>,
        token: &str,
        queue: Option<&str>,
        request_id: Option<Uuid>,
        cursor: Option<Uuid>,
        limit: usize,
    ) -> Result<SupervisoryReviewTaskPage, ReviewRuntimeError> {
        self.supervisory_review_tasks_with_state(
            actor,
            source_profile_id,
            token,
            queue,
            request_id,
            None,
            cursor,
            limit,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn supervisory_review_tasks_with_state(
        &self,
        actor: &ActorContext,
        source_profile_id: Option<&str>,
        token: &str,
        queue: Option<&str>,
        request_id: Option<Uuid>,
        state: Option<SupervisoryReviewTaskState>,
        cursor: Option<Uuid>,
        limit: usize,
    ) -> Result<SupervisoryReviewTaskPage, ReviewRuntimeError> {
        require_human_reviewer(actor)?;
        if actor.role != CaseworkActsAs::Supervisor {
            return Err(ReviewRuntimeError::Forbidden(FailedCheck::Operation));
        }
        let page = self
            .review_task_page(
                actor,
                source_profile_id,
                token,
                queue,
                ReviewTaskListView::Supervision { request_id, state },
                cursor,
                limit,
            )
            .await?;
        let task_ids = page
            .items
            .iter()
            .map(|task| task.task_id)
            .collect::<Vec<_>>();
        // Recheck live supervision, state and retention when projecting the minimal
        // references. No reviewer content or policy is released by this route.
        let items = self
            .store
            .supervisory_review_task_rows(actor, queue, state, &task_ids)
            .await?;
        Ok(SupervisoryReviewTaskPage {
            items,
            next_cursor: page.next_cursor,
            status: page.status,
        })
    }

    pub async fn own_review_decisions(
        &self,
        actor: &ActorContext,
        source_profile_id: Option<&str>,
        token: &str,
        queue: Option<&str>,
        cursor: Option<Uuid>,
        limit: usize,
    ) -> Result<OwnReviewDecisionPage, ReviewRuntimeError> {
        let page = self
            .review_task_page(
                actor,
                source_profile_id,
                token,
                queue,
                ReviewTaskListView::OwnDecisions,
                cursor,
                limit,
            )
            .await?;
        let ids = page
            .items
            .iter()
            .map(|task| task.task_id)
            .collect::<Vec<_>>();
        let items = self
            .store
            .own_review_decision_rows(actor, queue, &ids)
            .await?;
        Ok(OwnReviewDecisionPage {
            items,
            next_cursor: page.next_cursor,
            status: page.status,
        })
    }

    #[allow(clippy::too_many_arguments)]
    async fn review_task_page(
        &self,
        actor: &ActorContext,
        source_profile_id: Option<&str>,
        token: &str,
        queue: Option<&str>,
        view: ReviewTaskListView,
        cursor: Option<Uuid>,
        limit: usize,
    ) -> Result<ReviewTaskPage, ReviewRuntimeError> {
        require_human_reviewer(actor)?;
        if limit == 0 || limit > 100 {
            return Err(ReviewRuntimeError::Invalid);
        }
        let policy = &self.project.inbox;
        let started = Instant::now();
        let deadline = Duration::from_millis(policy.page_deadline_milliseconds);
        let deadline_at = tokio::time::Instant::now() + deadline;
        let context = ReviewTaskScanContext {
            feed: "review-task-scan/v1",
            role: actor.role,
            supervisory: view.is_supervisory(),
            ownership: view.ownership(),
            own_decisions: view.is_own_decisions().then_some(true),
            queue,
            request_id: view.request_id(),
            state: view.supervisory_state(),
            source_profile: source_profile_id,
        };
        let scan_context = serde_json::to_string(&context)?;
        // A filtered walk must bind even a disclosed anchor to its query.
        // Distinguish it from a skipped candidate so resume still preflights it.
        let disclosed_context = if context.state.is_some() {
            Some(serde_json::to_string(&ReviewTaskScanContext {
                feed: "review-task-anchor/v1",
                ..context
            })?)
        } else {
            None
        };
        let mut scan_cursor = cursor;
        let mut continuation_disclosed = true;
        if let Some(supplied) = cursor {
            // A budget continuation is an issued position, not disclosure of
            // its skipped task. Resolve it only in the issuing caller/query
            // context; every delivered row still needs fresh source checks.
            let (anchor, disclosed) = self
                .store
                .review_task_scan_cursor(
                    actor,
                    source_profile_id,
                    &scan_context,
                    disclosed_context.as_deref(),
                    supplied,
                )
                .await?;
            self.store
                .review_task_cursor_position(actor, queue, view, anchor)
                .await?;
            if disclosed {
                let preflight = async {
                    let record = self.store.review_request_for_task(anchor).await?;
                    let decided = self.store.review_task_decided(anchor).await?;
                    self.preflight_review_inbox_source(
                        &record,
                        SourceDisclosure::for_task(decided),
                        source_profile_id,
                        token,
                    )
                    .await
                };
                // Preflight only the supplied task anchor, never every store
                // scan cursor. One fixed anchor allowance outside the candidate
                // budget lets even a one-read page advance, under its deadline.
                match tokio::time::timeout_at(deadline_at, preflight).await {
                    Ok(Ok(())) => {}
                    Ok(Err(
                        ReviewRuntimeError::Forbidden(_)
                        | ReviewRuntimeError::NotFound
                        | ReviewRuntimeError::SourceConcealed
                        | ReviewRuntimeError::ResultExpired
                        | ReviewRuntimeError::SourceAuthorizationRequired
                        | ReviewRuntimeError::SourceProfileRequired
                        | ReviewRuntimeError::SourceProfileNotApplicable,
                    )) => return Err(ReviewRuntimeError::ResultExpired),
                    Ok(Err(error)) => return Err(error),
                    Err(_) => return Err(ReviewRuntimeError::SourceUnavailable),
                }
                // Recheck even if the preflight used the remaining page time
                // and no candidate batch can run afterward.
                self.store
                    .review_task_cursor_position(actor, queue, view, anchor)
                    .await?;
            }
            scan_cursor = Some(anchor);
            continuation_disclosed = disclosed;
        }
        let mut items = Vec::with_capacity(limit + 1);
        let mut examined = 0usize;
        let mut source_reads = std::collections::BTreeSet::new();
        let mut observations = inbox::InboxObservations::default();
        let mut continuation = scan_cursor;
        let mut completed_preflights = 0usize;
        let mut budget_exhausted = false;
        let mut source_timed_out = false;
        let mut skipped_without_source_profile = false;
        while items.len() <= limit
            && examined < policy.maximum_candidate_scan
            && started.elapsed() < deadline
        {
            let batch_limit = (policy.maximum_candidate_scan - examined).min(
                if matches!(view, ReviewTaskListView::Reviewer(_)) {
                    limit - items.len()
                } else {
                    100
                },
            );
            let page = self
                .store
                .review_tasks(actor, queue, view, scan_cursor, batch_limit)
                .await?;
            let page_next_cursor = page.next_cursor;
            let page_length = page.items.len();
            let records = self.store.inbox_records(&page.items).await?;
            let mut prepared = Vec::with_capacity(page_length);
            for task in page.items {
                let record = records
                    .get(&task.request_id)
                    .ok_or(ReviewRuntimeError::Corrupt)?
                    .clone();
                let unreadable = self.source_unreadable(&record);
                let source_backed = !record.submitted && !unreadable;
                if source_backed
                    && !source_reads.contains(&task.request_id)
                    && source_reads.len() == policy.maximum_source_reads
                {
                    budget_exhausted = true;
                    break;
                }
                if !unreadable {
                    examined += 1;
                }
                if source_backed {
                    source_reads.insert(task.request_id);
                }
                prepared.push((task, record));
            }
            let prepared_length = prepared.len();
            let prepared_records: std::collections::BTreeMap<_, _> = prepared
                .iter()
                .map(|(_, record)| (record.request_id, record.clone()))
                .collect();
            let preparation = observations
                .prepare(
                    self,
                    &prepared_records,
                    &prepared_records.keys().copied().collect::<Vec<_>>(),
                    source_profile_id,
                    inbox::InboxDisplayCredential::new(token, None),
                    deadline_at,
                    // One request a call keeps each finished observation when
                    // the deadline ends a later one.
                    inbox::ReadGroups {
                        cases: 1,
                        at_once: policy.maximum_concurrent_source_reads,
                        with_status: true,
                    },
                )
                .await;
            match preparation {
                Err(ReviewRuntimeError::SourceUnavailable)
                    if !matches!(view, ReviewTaskListView::Reviewer(_))
                        && started.elapsed() >= deadline =>
                {
                    source_timed_out = true;
                }
                result => result?,
            }
            let ids = prepared
                .iter()
                .map(|(task, _)| task.task_id)
                .collect::<Vec<_>>();
            let mut current_tasks = self
                .store
                .inbox_current_tasks(
                    actor,
                    &ids,
                    matches!(view, ReviewTaskListView::Reviewer(_)),
                    view.is_supervisory(),
                )
                .await?;
            if matches!(view, ReviewTaskListView::Reviewer(_)) && started.elapsed() >= deadline {
                return Err(ReviewRuntimeError::SourceUnavailable);
            }
            for (task, record) in prepared {
                let result = if source_timed_out && !observations.complete(&record) {
                    Err(())
                } else {
                    Ok(observations
                        .display(
                            &record,
                            self.review_display_profile(&record, source_profile_id, false),
                            task.state != ReviewTaskState::Decided,
                            true,
                        )
                        .map(|_| ()))
                };
                let mut disclosed = false;
                match result {
                    Ok(Ok(())) => match current_tasks
                        .remove(&task.task_id)
                        .ok_or(ReviewRuntimeError::NotFound)
                    {
                        // Ownership, state and queue can change during source I/O.
                        // Recheck them before releasing the current row.
                        Ok(mut current)
                            if queue.is_none_or(|queue| current.queue == queue)
                                && view.matches_supervisory_state(&current.state)
                                && (!view.is_own_decisions()
                                    || current.decision_receipt.is_some())
                                && review_task_matches_ownership(
                                    &current,
                                    actor,
                                    view.ownership(),
                                ) =>
                        {
                            current.unread_messages = observations.unread_messages(&record);
                            items.push(current);
                            disclosed = true;
                        }
                        Ok(_) => {}
                        Err(
                            ReviewRuntimeError::Forbidden(_)
                            | ReviewRuntimeError::NotFound
                            | ReviewRuntimeError::SourceConcealed
                            | ReviewRuntimeError::ResultExpired,
                        ) => {
                            // Losing one task does not conceal its siblings.
                            // Complete neutrally only if current scope is empty.
                            if view.needs_current_scan_scope()
                                && self
                                    .store
                                    .review_tasks(actor, queue, view, None, 1)
                                    .await?
                                    .items
                                    .is_empty()
                            {
                                return Ok(ReviewTaskPage {
                                    items: Vec::new(),
                                    next_cursor: None,
                                    status: PageStatus::Complete,
                                });
                            }
                        }
                        Err(error) => return Err(error),
                    },
                    Err(_) => {
                        if completed_preflights == 0 {
                            return Err(ReviewRuntimeError::SourceUnavailable);
                        }
                        budget_exhausted = true;
                        source_timed_out = true;
                        break;
                    }
                    Ok(Err(ReviewRuntimeError::SourceProfileRequired)) => {
                        skipped_without_source_profile = true;
                    }
                    Ok(Err(
                        ReviewRuntimeError::Forbidden(_)
                        | ReviewRuntimeError::NotFound
                        | ReviewRuntimeError::SourceConcealed
                        | ReviewRuntimeError::SourceProfileNotApplicable,
                    )) => {
                        // Every task in an exact lookup has the same pinned
                        // request and source binding. A concealed request must
                        // look absent even when its tasks exceed the page budget.
                        if view.request_id().is_some() {
                            return Ok(ReviewTaskPage {
                                items: Vec::new(),
                                next_cursor: None,
                                status: PageStatus::Complete,
                            });
                        }
                    }
                    Ok(Err(error)) => return Err(error),
                }
                completed_preflights += 1;
                continuation = Some(task.task_id);
                continuation_disclosed = disclosed;
                if items.len() > limit {
                    break;
                }
            }
            if matches!(view, ReviewTaskListView::Reviewer(_)) && items.len() == limit {
                let next_cursor = page_next_cursor.map(|_| items[limit - 1].task_id);
                return Ok(ReviewTaskPage {
                    items,
                    next_cursor,
                    status: PageStatus::Complete,
                });
            }
            if items.len() > limit {
                break;
            }
            if budget_exhausted || prepared_length < page_length {
                break;
            }
            let Some(next_cursor) = page_next_cursor else {
                continuation = None;
                break;
            };
            if scan_cursor == Some(next_cursor) {
                return Err(ReviewRuntimeError::Corrupt);
            }
            scan_cursor = Some(next_cursor);
            continuation = Some(next_cursor);
        }
        if matches!(view, ReviewTaskListView::Reviewer(_))
            && continuation.is_some()
            && (budget_exhausted
                || examined >= policy.maximum_candidate_scan
                || started.elapsed() >= deadline)
        {
            return Err(if source_timed_out {
                ReviewRuntimeError::SourceUnavailable
            } else {
                ReviewRuntimeError::QueryTooBroad
            });
        }
        let full = items.len() > limit;
        let next_cursor = if full {
            Some(items[limit - 1].task_id)
        } else if budget_exhausted
            || examined >= policy.maximum_candidate_scan
            || started.elapsed() >= deadline
        {
            continuation
        } else {
            None
        };
        let (next_cursor, cursor_context) = match next_cursor {
            Some(anchor) if !full && !continuation_disclosed => {
                // A task can leave scope during source I/O without the whole
                // request disappearing. Do not checkpoint an invalid anchor or
                // infer an empty lookup from that task alone.
                let anchor_in_scope = if view.needs_current_scan_scope() {
                    match self
                        .store
                        .review_task_cursor_position(actor, queue, view, anchor)
                        .await
                    {
                        Ok(_) => true,
                        Err(ReviewRuntimeError::ResultExpired) => false,
                        Err(error) => return Err(error),
                    }
                } else {
                    true
                };
                if anchor_in_scope {
                    (Some(anchor), Some(scan_context.as_str()))
                } else {
                    // This bounded store-only check releases no unchecked row
                    // and spends no additional source reads.
                    if self
                        .store
                        .review_tasks(actor, queue, view, None, 1)
                        .await?
                        .items
                        .is_empty()
                    {
                        return Ok(ReviewTaskPage {
                            items: Vec::new(),
                            next_cursor: None,
                            status: PageStatus::Complete,
                        });
                    }
                    // Retain disclosed work and resume after its last current
                    // anchor, so candidates beyond the budget are not skipped.
                    // Without one, require a refetch instead of false absence.
                    let retained = items.last().ok_or(ReviewRuntimeError::ResultExpired)?;
                    self.store
                        .review_task_cursor_position(actor, queue, view, retained.task_id)
                        .await?;
                    (Some(retained.task_id), disclosed_context.as_deref())
                }
            }
            cursor => (cursor, disclosed_context.as_deref()),
        };
        let next_cursor = match (next_cursor, cursor_context) {
            (Some(anchor), Some(context)) => Some(
                self.store
                    .issue_review_task_scan_cursor(actor, source_profile_id, context, anchor)
                    .await?,
            ),
            _ => next_cursor,
        };
        // A final empty page caused only by the absent Registry-Source-Profile
        // header is refused, so a first-time caller learns which header to
        // send. A page that lists anything keeps its submitted-context tasks,
        // and a page emptied by an exhausted budget keeps its continuation.
        if items.is_empty() && skipped_without_source_profile && next_cursor.is_none() {
            return Err(if !self.source_admitted && token.trim().is_empty() {
                ReviewRuntimeError::SourceAuthorizationRequired
            } else {
                ReviewRuntimeError::SourceProfileRequired
            });
        }
        // A page that stopped before it filled says why, so a caller does not
        // read a short page as the end of the inbox.
        let status = if full || next_cursor.is_none() {
            PageStatus::Complete
        } else if source_timed_out {
            PageStatus::SourceUnavailable
        } else {
            PageStatus::BudgetExhausted
        };
        items.truncate(limit);
        Ok(ReviewTaskPage {
            items,
            next_cursor,
            status,
        })
    }

    pub async fn review_task(
        &self,
        actor: &ActorContext,
        task_id: Uuid,
        source_profile_id: Option<&str>,
        token: &str,
    ) -> Result<ReviewTask, ReviewRuntimeError> {
        require_human_reviewer(actor)?;
        match self
            .preflight_review_task_read_source(actor, task_id, source_profile_id, token)
            .await
        {
            Err(
                ReviewRuntimeError::Forbidden(_)
                | ReviewRuntimeError::NotFound
                | ReviewRuntimeError::SourceConcealed
                | ReviewRuntimeError::ResultExpired,
            ) => {
                return Err(ReviewRuntimeError::NotFound);
            }
            Err(error) => return Err(error),
            Ok(()) => {}
        }
        self.store.review_task(actor, task_id).await
    }

    pub async fn review_task_context(
        &self,
        actor: &ActorContext,
        task_id: Uuid,
        source_profile_id: Option<&str>,
        token: &str,
    ) -> Result<ReviewTaskContext, ReviewRuntimeError> {
        self.review_task_context_with_delegation(actor, task_id, source_profile_id, token, None)
            .await
    }

    pub(crate) async fn review_task_context_with_delegation(
        &self,
        actor: &ActorContext,
        task_id: Uuid,
        source_profile_id: Option<&str>,
        token: &str,
        delegated: Option<&DelegatedCredentialContext>,
    ) -> Result<ReviewTaskContext, ReviewRuntimeError> {
        require_human_reviewer(actor)?;
        let initial_task = self.store.review_task(actor, task_id).await?;
        let record = self.store.review_request_for_task(task_id).await?;
        let policy_closure = match record.policy.closure() {
            Ok(policy) => Some(policy.clone()),
            // A settled review is only shown, which needs no policy this
            // release can run.
            Err(_) if record.lifecycle != ReviewRequestLifecycle::Reviewing => None,
            Err(error) => return Err(error),
        };
        // Once the request has left review, a source that no longer calls the
        // subject reviewable still discloses it to the reviewer who recorded
        // this task's retained decision. An earlier stage's decision on a
        // request still in review releases nothing.
        let decision_author = |task: &ReviewTask| {
            record.lifecycle != ReviewRequestLifecycle::Reviewing
                && task.state == ReviewTaskState::Decided
                && task.decided_by_caller == Some(true)
        };
        let mut retained_author_required = false;
        let mut live_answers = std::collections::BTreeMap::new();
        let mut additional_forms = std::collections::BTreeMap::new();
        let mut live_messages = None;
        let context = match record.context.as_ref().ok_or(ReviewRuntimeError::Corrupt)? {
            ReviewContext::Submitted { snapshot } => ReviewTaskContextData::Submitted {
                snapshot: snapshot.clone(),
            },
            ReviewContext::CurrentSource { binding } => {
                // Casework keeps no copy of a source's fields, and without the
                // policy it cannot ask the source whether this reader may
                // still see them.
                let Some(policy) = &policy_closure else {
                    return Err(ReviewRuntimeError::SourceConcealed);
                };
                let ReviewContextPolicy::CurrentSource { provider, contract } = &policy.context
                else {
                    return Err(ReviewRuntimeError::Corrupt);
                };
                let provider = if delegated.is_some() {
                    self.providers
                        .get(provider)
                        .cloned()
                        .ok_or(ReviewRuntimeError::SourceUnavailable)?
                } else {
                    self.resolve_human_source_provider(provider, token).await?
                };
                let profile = self
                    .review_display_profile(&record, source_profile_id, delegated.is_some())
                    .ok_or(ReviewRuntimeError::SourceProfileRequired)?;
                let identity = ReviewContextIdentity {
                    subject: record.subject.clone(),
                    contract: contract.clone(),
                };
                let view = tokio::time::timeout(self.page_deadline(), async {
                    match delegated {
                        Some(context) => {
                            provider
                                .delegated_display(DelegatedDisplayRequest {
                                    identity: &identity,
                                    source_profile_id: profile,
                                    credential: EphemeralCredential::new(token),
                                    credential_context: context,
                                })
                                .await
                        }
                        None => {
                            provider
                                .human_display(HumanDisplayRequest {
                                    include_answers: true,
                                    identity: &identity,
                                    source_profile_id: profile,
                                    credential: EphemeralCredential::new(token),
                                })
                                .await
                        }
                    }
                })
                .await
                .map_err(|_| ReviewRuntimeError::SourceUnavailable)?
                .map_err(map_review_context_source_error)?;
                retained_author_required = !view.reviewable;
                if view.identity != identity
                    || (retained_author_required && !decision_author(&initial_task))
                {
                    return Err(ReviewRuntimeError::NotFound);
                }
                policy
                    .validate_display(&serde_json::to_value(&view.fields)?)
                    .map_err(|error| invalid_provider_display(policy, error))?;
                if delegated.is_none() {
                    live_answers = view.answers;
                    additional_forms = view.additional_forms;
                    live_messages = view.messages;
                }
                ReviewTaskContextData::CurrentSource {
                    reference: binding.reference.clone(),
                    binding_status: ReviewSourceBindingStatus::Current,
                    projection: Some(ReviewSourceProjection {
                        binding: view.identity.subject,
                        display_reference: view.display_reference,
                        display: view.fields,
                    }),
                }
            }
        };
        let final_task = self.store.review_task(actor, task_id).await?;
        if retained_author_required && !decision_author(&final_task) {
            return Err(ReviewRuntimeError::NotFound);
        }
        // Delegated institutional readers get the task context without the
        // reviewers' asks of the applicant.
        let mut asks = if delegated.is_some() {
            Vec::new()
        } else {
            self.store.review_context_asks(record.request_id).await?
        };
        let dropped_answers = source_answers::join(&mut asks, live_answers, delegated.is_some())?;
        if dropped_answers != 0 {
            tracing::warn!(
                dropped_answers,
                "Casework dropped unknown or inconsistent source answers"
            );
        }
        let signed_form = if delegated.is_none()
            && final_task.held_by_caller
            && policy_closure
                .as_ref()
                .is_some_and(|p| p.format.supports_forms() && p.purpose == ReviewPurpose::Approval)
        {
            files::held_form(&self.store, actor, task_id).await?
        } else {
            None
        };
        let findings = if delegated.is_none() && final_task.held_by_caller {
            group::reviewer_findings(self, actor, task_id, &record).await?
        } else {
            Default::default()
        };
        Ok(ReviewTaskContext {
            findings,
            signed_form,
            task_id,
            request_id: record.request_id,
            subject: record.subject,
            requester_reference: record.requester_reference,
            title: record.title,
            policy: record.policy.binding,
            policy_closure,
            result_constraints: record.result_constraints,
            context,
            additional_forms,
            asks,
            messages: live_messages,
        })
    }

    pub async fn review_result(
        &self,
        actor: &ActorContext,
        request_id: Uuid,
    ) -> Result<ReviewResultRead, ReviewRuntimeError> {
        let admission = self.producer_for_actor(actor)?;
        self.store
            .review_result(&admission.producer, request_id)
            .await
    }

    pub async fn review_result_feed(
        &self,
        actor: &ActorContext,
        cursor: Option<Uuid>,
        limit: usize,
    ) -> Result<ReviewResultFeedPage, ReviewRuntimeError> {
        if limit == 0 || limit > MAXIMUM_REVIEW_FEED_PAGE {
            return Err(ReviewRuntimeError::Invalid);
        }
        let admission = self.producer_for_actor(actor)?;
        self.store
            .review_result_feed(&admission.producer, cursor, limit)
            .await
    }

    pub async fn cancel_review_request(
        &self,
        actor: &ActorContext,
        request_id: Uuid,
        request: ReviewCancelRequest,
        idempotency_key: &str,
    ) -> Result<TimedReviewCancelResponse, ReviewRuntimeError> {
        request.check().map_err(|_| ReviewRuntimeError::Invalid)?;
        let admission = self.producer_for_actor(actor)?;
        if !admission
            .producer
            .source_namespaces
            .contains(&request.subject.source)
        {
            return Err(ReviewRuntimeError::Forbidden(FailedCheck::Operation));
        }
        self.store
            .cancel_review(
                &admission.producer,
                actor,
                request_id,
                request,
                idempotency_key,
            )
            .await
    }

    pub async fn claim_review_task(
        &self,
        actor: &ActorContext,
        task_id: Uuid,
        source_profile_id: Option<&str>,
        token: &str,
        expected_revision: i64,
        idempotency_key: &str,
    ) -> Result<ReviewTask, ReviewRuntimeError> {
        require_human_reviewer(actor)?;
        self.preflight_review_source(actor, task_id, false, source_profile_id, token)
            .await?;
        self.store
            .claim_review_task(actor, task_id, expected_revision, idempotency_key)
            .await
    }

    pub async fn release_review_task(
        &self,
        actor: &ActorContext,
        task_id: Uuid,
        expected_revision: i64,
        idempotency_key: &str,
    ) -> Result<ReviewTask, ReviewRuntimeError> {
        require_human_reviewer(actor)?;
        self.store
            .release_review_task(actor, task_id, expected_revision, idempotency_key)
            .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn assign_review_task(
        &self,
        actor: &ActorContext,
        task_id: Uuid,
        source_profile_id: Option<&str>,
        token: &str,
        expected_revision: i64,
        request: AssignmentRequest,
        idempotency_key: &str,
    ) -> Result<ReviewTask, ReviewRuntimeError> {
        if actor.role != CaseworkActsAs::Supervisor {
            return Err(ReviewRuntimeError::Forbidden(FailedCheck::Operation));
        }
        self.preflight_review_source(actor, task_id, true, source_profile_id, token)
            .await?;
        let membership_kinds = self.review_task_membership_kinds(task_id).await?;
        self.store
            .assign_review_task(
                actor,
                task_id,
                expected_revision,
                &request.assignee,
                request.reason.as_deref(),
                false,
                &membership_kinds,
                idempotency_key,
            )
            .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn delegate_review_task(
        &self,
        actor: &ActorContext,
        task_id: Uuid,
        source_profile_id: Option<&str>,
        token: &str,
        expected_revision: i64,
        request: DelegateRequest,
        idempotency_key: &str,
    ) -> Result<ReviewTask, ReviewRuntimeError> {
        require_human_reviewer(actor)?;
        self.preflight_review_source(actor, task_id, false, source_profile_id, token)
            .await?;
        let membership_kinds = self.review_task_membership_kinds(task_id).await?;
        self.store
            .assign_review_task(
                actor,
                task_id,
                expected_revision,
                &request.delegate,
                request.reason.as_deref(),
                true,
                &membership_kinds,
                idempotency_key,
            )
            .await
    }

    pub async fn review_task_draft(
        &self,
        actor: &ActorContext,
        task_id: Uuid,
        source_profile_id: Option<&str>,
        token: &str,
    ) -> Result<Option<ReviewTaskDraft>, ReviewRuntimeError> {
        require_human_reviewer(actor)?;
        self.preflight_review_source(actor, task_id, false, source_profile_id, token)
            .await?;
        self.store.review_task_draft(actor, task_id).await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn save_review_task_draft(
        &self,
        actor: &ActorContext,
        task_id: Uuid,
        source_profile_id: Option<&str>,
        token: &str,
        expected_revision: i64,
        input: ReviewTaskDraftInput,
        idempotency_key: &str,
    ) -> Result<ReviewTaskDraft, ReviewRuntimeError> {
        require_human_reviewer(actor)?;
        input.check().map_err(ReviewRuntimeError::Validation)?;
        self.preflight_review_source(actor, task_id, false, source_profile_id, token)
            .await?;
        self.store
            .save_review_task_draft(
                actor,
                task_id,
                expected_revision,
                input.body,
                idempotency_key,
            )
            .await
    }

    pub async fn delete_review_task_draft(
        &self,
        actor: &ActorContext,
        task_id: Uuid,
        source_profile_id: Option<&str>,
        token: &str,
        expected_revision: i64,
        idempotency_key: &str,
    ) -> Result<(), ReviewRuntimeError> {
        require_human_reviewer(actor)?;
        self.preflight_review_source(actor, task_id, false, source_profile_id, token)
            .await?;
        self.store
            .delete_review_task_draft(actor, task_id, expected_revision, idempotency_key)
            .await
    }

    pub async fn review_history(
        &self,
        actor: &ActorContext,
        request_id: Uuid,
        source_profile_id: Option<&str>,
        token: &str,
        cursor: Option<Uuid>,
        limit: usize,
    ) -> Result<ReviewHistoryPage, ReviewRuntimeError> {
        let requester = if actor.role == CaseworkActsAs::Requester {
            if source_profile_id.is_some() {
                return Err(ReviewRuntimeError::SourceProfileNotApplicable);
            }
            Some(self.requester_reader(actor)?)
        } else {
            require_human_reviewer(actor)?;
            None
        };
        let mut history = self
            .store
            .review_history(actor, request_id, requester.as_ref(), cursor, limit)
            .await?;
        if requester.is_none() {
            self.preflight_review_request_read_source(request_id, source_profile_id, token)
                .await?;
            self.store.recheck_review_access(actor, request_id).await?;
            self.store
                .enrich_advisory_history(actor, &mut history)
                .await?;
        }
        Ok(history)
    }

    pub async fn review_clocks(
        &self,
        actor: &ActorContext,
        request_id: Uuid,
        source_profile_id: Option<&str>,
        token: &str,
    ) -> Result<Vec<ReviewClockOccurrence>, ReviewRuntimeError> {
        let producer = if actor.role == CaseworkActsAs::Requester {
            if source_profile_id.is_some() {
                return Err(ReviewRuntimeError::SourceProfileNotApplicable);
            }
            Some(self.producer_for_actor(actor)?.producer)
        } else {
            require_human_reviewer(actor)?;
            None
        };
        let clocks = self
            .store
            .review_clocks(actor, request_id, producer.as_ref())
            .await?;
        if producer.is_none() {
            self.preflight_review_request_source(request_id, source_profile_id, token)
                .await?;
            self.store.recheck_review_access(actor, request_id).await?;
        }
        Ok(clocks)
    }

    pub async fn review_accountability(
        &self,
        actor: &ActorContext,
        event_id: Uuid,
    ) -> Result<ReviewAccountabilityRecord, ReviewRuntimeError> {
        if actor.role != CaseworkActsAs::Supervisor {
            return Err(ReviewRuntimeError::Forbidden(FailedCheck::Operation));
        }
        self.store.review_accountability(actor, event_id).await
    }

    pub async fn add_review_note(
        &self,
        actor: &ActorContext,
        request_id: Uuid,
        source_profile_id: Option<&str>,
        token: &str,
        request: ReviewNoteRequest,
        idempotency_key: &str,
    ) -> Result<ReviewHistoryEntry, ReviewRuntimeError> {
        let producer = if actor.role == CaseworkActsAs::Requester {
            if source_profile_id.is_some() {
                return Err(ReviewRuntimeError::SourceProfileNotApplicable);
            }
            let producer = self.producer_for_actor(actor)?.producer;
            if request.audience != ReviewHistoryAudience::Requester {
                return Err(ReviewRuntimeError::Forbidden(FailedCheck::Operation));
            }
            Some(producer)
        } else {
            require_human_reviewer(actor)?;
            None
        };
        if producer.is_none() {
            self.preflight_review_request_note_source(actor, request_id, source_profile_id, token)
                .await?;
        }
        self.store
            .add_review_note(
                actor,
                request_id,
                producer.as_ref(),
                request,
                idempotency_key,
            )
            .await
    }

    async fn review_task_membership_kinds(
        &self,
        task_id: Uuid,
    ) -> Result<Vec<String>, ReviewRuntimeError> {
        self.store.review_task_membership_kinds(task_id).await
    }

    pub async fn reconcile_review_absences(
        &self,
        maximum: usize,
    ) -> Result<usize, ReviewRuntimeError> {
        self.reconcile_review_absences_until(maximum, MaintenanceStop::default())
            .await
    }

    pub(crate) async fn reconcile_review_absences_until(
        &self,
        maximum: usize,
        stop: MaintenanceStop<'_>,
    ) -> Result<usize, ReviewRuntimeError> {
        let candidates = self.store.review_absence_candidates(maximum).await?;
        let mut changed = 0;
        for task_id in stop.pending(candidates) {
            let membership_kinds = self.review_task_membership_kinds(task_id).await?;
            changed += self
                .store
                .reconcile_review_task_absence(task_id, &membership_kinds)
                .await?;
        }
        Ok(changed)
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn decide_review_task(
        &self,
        actor: &ActorContext,
        task_id: Uuid,
        request: ReviewTaskDecisionRequest,
        source_profile_id: Option<&str>,
        token: &str,
        expected_revision: i64,
        idempotency_key: &str,
    ) -> Result<ReviewTransition, ReviewRuntimeError> {
        require_human_reviewer(actor)?;
        request
            .decision
            .check_input()
            .map_err(ReviewRuntimeError::Validation)?;
        let record = self
            .preflight_review_source(actor, task_id, false, source_profile_id, token)
            .await?;
        let group = if record.return_binding.is_some() {
            formal_return::recheck(self, actor, &record, task_id).await
        } else {
            group::recheck(self, actor, &record, task_id, &request.decision).await
        };
        let file = self
            .check_named_file(actor, task_id, &request.decision)
            .await?;
        self.store
            .decide_review_task(
                actor,
                task_id,
                request.decision,
                file,
                group,
                expected_revision,
                idempotency_key,
            )
            .await
    }

    async fn preflight_review_source(
        &self,
        actor: &ActorContext,
        task_id: Uuid,
        supervisory_assign: bool,
        source_profile_id: Option<&str>,
        token: &str,
    ) -> Result<ReviewRequestRecord, ReviewRuntimeError> {
        let record = self.store.review_request_for_task(task_id).await?;
        if !record.submitted {
            self.store
                .review_task_by_activity(actor, task_id, supervisory_assign, supervisory_assign)
                .await?;
            // The source of a blocked review may be gone, so the block is
            // told before the source is asked. The action's own transaction
            // asks again.
            record.ensure_continues(&self.store.current_configuration()?)?;
        }
        ensure_review_result_retained(&record)?;
        self.preflight_review_record_source(&record, source_profile_id, token)
            .await?;
        Ok(record)
    }

    /// A terminal task read releases only Casework-owned retained state.
    /// Open work still requires a currently reviewable source subject.
    async fn preflight_review_task_read_source(
        &self,
        actor: &ActorContext,
        task_id: Uuid,
        source_profile_id: Option<&str>,
        token: &str,
    ) -> Result<(), ReviewRuntimeError> {
        let task = self.store.review_task(actor, task_id).await?;
        let record = self.store.review_request_for_task(task_id).await?;
        ensure_review_result_retained(&record)?;
        if record.submitted {
            return if source_profile_id.is_some() && self.pending_source.is_none() {
                Err(ReviewRuntimeError::SourceProfileNotApplicable)
            } else {
                Ok(())
            };
        }
        self.refuse_pair_on_session_source(&record)?;
        if task.state == ReviewTaskState::Decided {
            Ok(())
        } else {
            self.preflight_review_disclosure(
                &record,
                SourceDisclosure::Reviewable,
                source_profile_id,
                token,
            )
            .await
        }
    }

    async fn preflight_review_request_source(
        &self,
        request_id: Uuid,
        source_profile_id: Option<&str>,
        token: &str,
    ) -> Result<(), ReviewRuntimeError> {
        let record = self.store.review_request_record(request_id).await?;
        self.preflight_review_record_source(&record, source_profile_id, token)
            .await
    }

    /// A request read requires a reviewable subject only while the request
    /// is still under review.
    async fn preflight_review_request_read_source(
        &self,
        request_id: Uuid,
        source_profile_id: Option<&str>,
        token: &str,
    ) -> Result<(), ReviewRuntimeError> {
        let record = self.store.review_request_record(request_id).await?;
        ensure_review_result_retained(&record)?;
        if record.submitted {
            return if source_profile_id.is_some() && self.pending_source.is_none() {
                Err(ReviewRuntimeError::SourceProfileNotApplicable)
            } else {
                Ok(())
            };
        }
        self.refuse_pair_on_session_source(&record)?;
        if record.lifecycle != ReviewRequestLifecycle::Reviewing {
            Ok(())
        } else {
            self.preflight_review_disclosure(
                &record,
                SourceDisclosure::Reviewable,
                source_profile_id,
                token,
            )
            .await
        }
    }

    async fn preflight_review_request_note_source(
        &self,
        actor: &ActorContext,
        request_id: Uuid,
        source_profile_id: Option<&str>,
        token: &str,
    ) -> Result<(), ReviewRuntimeError> {
        let record = self
            .store
            .review_request_for_reviewer_if_visible(actor, request_id)
            .await?;
        self.preflight_review_disclosure(
            &record,
            SourceDisclosure::for_request(&record),
            source_profile_id,
            token,
        )
        .await
    }

    async fn preflight_review_record_source(
        &self,
        record: &ReviewRequestRecord,
        source_profile_id: Option<&str>,
        token: &str,
    ) -> Result<(), ReviewRuntimeError> {
        self.preflight_review_disclosure(
            record,
            SourceDisclosure::Reviewable,
            source_profile_id,
            token,
        )
        .await
    }

    /// Every disclosure asks the current source again. A concealed subject,
    /// a moved binding, or any source failure refuses the read; only the
    /// reviewable requirement depends on `disclosure`.
    async fn preflight_review_disclosure(
        &self,
        record: &ReviewRequestRecord,
        disclosure: SourceDisclosure,
        source_profile_id: Option<&str>,
        token: &str,
    ) -> Result<(), ReviewRuntimeError> {
        self.preflight_review_disclosure_with_forms(
            record,
            disclosure,
            source_profile_id,
            token,
            &[],
        )
        .await
    }

    async fn preflight_review_disclosure_with_forms(
        &self,
        record: &ReviewRequestRecord,
        disclosure: SourceDisclosure,
        source_profile_id: Option<&str>,
        token: &str,
        requested_forms: &[&str],
    ) -> Result<(), ReviewRuntimeError> {
        let require_reviewable = disclosure == SourceDisclosure::Reviewable;
        match record.context_policy()? {
            ReviewContextPolicy::Submitted => {
                if source_profile_id.is_some() && self.pending_source.is_none() {
                    Err(ReviewRuntimeError::SourceProfileNotApplicable)
                } else if !requested_forms.is_empty() {
                    Err(ReviewRuntimeError::ReviewAskFormUnknown)
                } else {
                    Ok(())
                }
            }
            ReviewContextPolicy::CurrentSource { provider, contract } => {
                let profile = self.session_source_profile(provider).or(source_profile_id);
                let provider = self.resolve_human_source_provider(provider, token).await?;
                let profile = profile.ok_or(ReviewRuntimeError::SourceProfileRequired)?;
                let identity = ReviewContextIdentity {
                    subject: record.subject.clone(),
                    contract: contract.clone(),
                };
                let deadline = tokio::time::Instant::now() + self.page_deadline();
                let view = tokio::time::timeout_at(
                    deadline,
                    provider.human_display(HumanDisplayRequest {
                        include_answers: false,
                        identity: &identity,
                        source_profile_id: profile,
                        credential: EphemeralCredential::new(token),
                    }),
                )
                .await
                .map_err(|_| ReviewRuntimeError::SourceUnavailable)?
                .map_err(map_review_source_error)?;
                if view.identity != identity || (require_reviewable && !view.reviewable) {
                    return Err(ReviewRuntimeError::NotFound);
                }
                let policy = record.policy.closure()?;
                policy
                    .validate_display(&serde_json::to_value(&view.fields)?)
                    .map_err(|error| invalid_provider_display(policy, error))?;
                let status = tokio::time::timeout_at(deadline, provider.service_status(&identity))
                    .await
                    .map_err(|_| ReviewRuntimeError::SourceUnavailable)?
                    .map_err(map_review_source_error)?;
                if status.identity != identity || (require_reviewable && !status.reviewable) {
                    return Err(ReviewRuntimeError::NotFound);
                }
                if requested_forms
                    .iter()
                    .any(|id| !view.additional_forms.contains_key(*id))
                {
                    return Err(ReviewRuntimeError::ReviewAskFormUnknown);
                }
                Ok(())
            }
        }
    }

    async fn preflight_review_inbox_source(
        &self,
        record: &ReviewRequestRecord,
        disclosure: SourceDisclosure,
        source_profile_id: Option<&str>,
        token: &str,
    ) -> Result<(), ReviewRuntimeError> {
        // The inbox is a unified queue: a supplied source profile declares
        // the caller's source visibility, it does not select a context
        // strategy, so submitted-context candidates are admitted beside
        // source-backed ones. The exact single-task routes keep refusing a
        // source profile sent alone; the HTTP boundary removes a separate
        // source pair before a submitted-context route reads it.
        if record.submitted {
            return Ok(());
        }
        self.preflight_review_disclosure(record, disclosure, source_profile_id, token)
            .await
    }

    fn producer_for_create(
        &self,
        actor: &ActorContext,
        request: &ReviewCreateRequest,
    ) -> Result<ProducerAdmission, ReviewRuntimeError> {
        let admission = self.producer_for_actor(actor)?;
        if !admission
            .producer
            .review_policies
            .contains(&request.policy.id)
            || !admission
                .producer
                .source_namespaces
                .contains(&request.subject.source)
            || request.subject.source != request.subject.source.trim()
        {
            return Err(ReviewRuntimeError::Forbidden(FailedCheck::Operation));
        }
        Ok(admission)
    }

    fn producer_for_actor(
        &self,
        actor: &ActorContext,
    ) -> Result<ProducerAdmission, ReviewRuntimeError> {
        if actor.role != registry_casework_core::CaseworkActsAs::Requester {
            return Err(ReviewRuntimeError::Forbidden(FailedCheck::Operation));
        }
        self.project
            .trusted_producers
            .iter()
            .find(|producer| {
                producer.profile == actor.profile_id
                    && producer.issuer == actor.principal.issuer
                    && producer.subject == actor.principal.subject
            })
            .cloned()
            .map(|producer| ProducerAdmission { producer })
            .ok_or(ReviewRuntimeError::Forbidden(FailedCheck::AccessProfile))
    }

    /// The producer itself, or else a person whose profile some producer
    /// declares as its initiator profile. Which request that person may read
    /// is decided against the stored initiator, not here.
    fn requester_reader(
        &self,
        actor: &ActorContext,
    ) -> Result<RequesterReader, ReviewRuntimeError> {
        match self.producer_for_actor(actor) {
            Ok(admission) => return Ok(RequesterReader::Producer(Box::new(admission.producer))),
            Err(ReviewRuntimeError::Forbidden(_)) => {}
            Err(error) => return Err(error),
        }
        let producers = self
            .project
            .trusted_producers
            .iter()
            .filter(|producer| producer.initiator_profile.as_ref() == Some(&actor.profile_id))
            .map(|producer| producer.id.clone())
            .collect::<std::collections::BTreeSet<_>>();
        if producers.is_empty() {
            return Err(ReviewRuntimeError::Forbidden(FailedCheck::AccessProfile));
        }
        Ok(RequesterReader::Initiator(producers))
    }
}

impl PostgresStore {
    async fn issue_review_task_scan_cursor(
        &self,
        actor: &ActorContext,
        source_profile_id: Option<&str>,
        context: &str,
        task_id: Uuid,
    ) -> Result<Uuid, ReviewRuntimeError> {
        let cursor = Uuid::new_v4();
        let client = self.client().await?;
        // Reuse the existing expiring position store and cleanup. Lock only
        // the request, in retention's order, so erasure cannot miss a checkpoint
        // concurrently issued for a task it removes. No source authority is saved.
        let row = client
            .query_opt(
                "INSERT INTO casework_review_cursors(
                     cursor_id,issuer,subject,casework_profile_id,source_profile_id,
                     context,last_task_id,expires_at)
                 SELECT $1,$2,$3,$4,$5,$6,t.task_id,
                        LEAST(now()+interval '15 minutes',r.result_available_until)
                 FROM casework_review_tasks t
                 JOIN casework_review_requests r ON r.request_id=t.request_id
                 WHERE t.task_id=$7 AND r.result_erased_at IS NULL
                   AND (r.lifecycle='reviewing' OR r.result_available_until>now())
                 FOR SHARE OF r
                 RETURNING cursor_id",
                &[
                    &cursor,
                    &actor.principal.issuer,
                    &actor.principal.subject,
                    &actor.profile_id,
                    &source_profile_id.unwrap_or_default(),
                    &context,
                    &task_id,
                ],
            )
            .await?
            .ok_or(ReviewRuntimeError::ResultExpired)?;
        Ok(row.get(0))
    }

    async fn review_task_scan_cursor(
        &self,
        actor: &ActorContext,
        source_profile_id: Option<&str>,
        scan_context: &str,
        disclosed_context: Option<&str>,
        cursor: Uuid,
    ) -> Result<(Uuid, bool), ReviewRuntimeError> {
        let client = self.client().await?;
        // An existing token never falls back to task-anchor interpretation,
        // including when its caller, query context or expiry no longer matches.
        let row = client
            .query_opt(
                "SELECT last_task_id,
                        issuer=$2 AND subject=$3 AND casework_profile_id=$4
                        AND source_profile_id=$5 AND context IN ($6,$7) AND expires_at>now(),
                        context<>$6 AS disclosed
                 FROM casework_review_cursors WHERE cursor_id=$1",
                &[
                    &cursor,
                    &actor.principal.issuer,
                    &actor.principal.subject,
                    &actor.profile_id,
                    &source_profile_id.unwrap_or_default(),
                    &scan_context,
                    &disclosed_context.unwrap_or(scan_context),
                ],
            )
            .await?;
        match row {
            // Only walks without a state filter accept a raw disclosed task UUID.
            None if disclosed_context.is_none() => Ok((cursor, true)),
            Some(row) if row.get::<_, bool>(1) => row
                .get::<_, Option<Uuid>>(0)
                .map(|anchor| (anchor, row.get("disclosed")))
                .ok_or(ReviewRuntimeError::ResultExpired),
            _ => Err(ReviewRuntimeError::ResultExpired),
        }
    }

    async fn review_task_cursor_position(
        &self,
        actor: &ActorContext,
        queue: Option<&str>,
        view: ReviewTaskListView,
        task_id: Uuid,
    ) -> Result<(DateTime<Utc>, Uuid), ReviewRuntimeError> {
        if queue.is_some_and(str::is_empty) {
            return Err(ReviewRuntimeError::Invalid);
        }
        if view.is_own_decisions() {
            let rows = self
                .own_review_decision_rows(actor, queue, &[task_id])
                .await?;
            let row = rows.first().ok_or(ReviewRuntimeError::ResultExpired)?;
            return Ok((row.decision_receipt.decided_at, task_id));
        }
        let membership = match actor.role {
            CaseworkActsAs::Staff => "staff",
            CaseworkActsAs::Supervisor => "supervisor",
            CaseworkActsAs::Administrator
            | CaseworkActsAs::Requester
            | CaseworkActsAs::Operator
            | CaseworkActsAs::Recovery => {
                return Err(ReviewRuntimeError::Forbidden(FailedCheck::Operation));
            }
        };
        // The UUID names an immutable scan position, not a claim about the
        // anchor's current state or holder. Current authorization still applies.
        let client = self.client().await?;
        let row = client
            .query_opt(
                "SELECT t.waiting_since,t.task_id
                 FROM casework_review_tasks t
                 JOIN casework_review_requests r ON r.request_id=t.request_id
                 JOIN casework_queue_service q ON q.queue_id=t.queue_id
                 JOIN casework_memberships m ON m.team_id=q.team_id
                 WHERE t.task_id=$1
                   AND r.result_erased_at IS NULL
                   AND (r.lifecycle='reviewing' OR r.result_available_until>now())
                   AND m.issuer=$2 AND m.subject=$3 AND m.membership_kind=$4
                   AND ($5::text IS NULL OR t.queue_id=$5)
                   AND ($7 OR ((r.policy_snapshot->'stages'->t.stage_index->'decidingProfiles') ? $6))
                   AND ($8::uuid IS NULL OR t.request_id=$8)",
                &[
                    &task_id,
                    &actor.principal.issuer,
                    &actor.principal.subject,
                    &membership,
                    &queue,
                    &actor.profile_id,
                    &view.is_supervisory(),
                    &view.request_id(),
                ],
            )
            .await?
            .ok_or(ReviewRuntimeError::ResultExpired)?;
        Ok((row.get(0), row.get(1)))
    }

    async fn review_tasks(
        &self,
        actor: &ActorContext,
        queue: Option<&str>,
        view: ReviewTaskListView,
        cursor: Option<Uuid>,
        limit: usize,
    ) -> Result<ReviewTaskPage, ReviewRuntimeError> {
        self.review_tasks_filtered(actor, queue, view, cursor, limit, None, None)
            .await
    }

    const REVIEW_TASK_SCAN_SQL: &'static str =
                "SELECT t.task_id,t.request_id,t.stage_index,t.stage_id,t.queue_id,t.state,
                        t.holder_issuer,t.holder_subject,t.revision,r.policy_snapshot,
                        r.subject_source,r.subject_type,r.subject_id,r.subject_version,r.subject_digest,r.requester_reference,r.title,r.first_submitted_at,r.created_at AS received_at,t.deadline_at,t.created_at,t.staffing_diagnostic,t.ask_marker
                 FROM casework_review_tasks t
                 JOIN casework_review_requests r ON r.request_id=t.request_id
                 JOIN casework_queue_service q ON q.queue_id=t.queue_id
                 JOIN casework_memberships m ON m.team_id=q.team_id
                 WHERE r.result_erased_at IS NULL
                   AND (r.lifecycle='reviewing' OR r.result_available_until>now())
                   AND ($9 OR (r.lifecycle='reviewing' AND t.stage_index=r.active_stage_index
                               AND t.state IN ('open','claimed')))
                   AND m.issuer=$1 AND m.subject=$2 AND m.membership_kind=$3
                   AND ($4::text IS NULL OR t.queue_id=$4)
                   AND ($5::timestamptz IS NULL OR (t.waiting_since,t.task_id)>($5,$6))
                   AND ($9 OR ((r.policy_snapshot->'stages'->t.stage_index->'decidingProfiles') ? $8))
                   AND ($10::text IS NULL
                        OR ($10='unclaimed' AND t.state='open')
                        OR ($10='assigned-to-me' AND t.state='claimed'
                            AND t.holder_issuer=$1 AND t.holder_subject=$2))
                   AND ($11::uuid IS NULL OR t.request_id=$11)
                   AND ($12::text IS NULL OR (r.subject_source=$12 AND r.subject_type=$13
                        AND r.subject_id=$14 AND r.subject_version=$15 AND r.subject_digest=$16))
                   AND ($17::text IS NULL OR t.ask_marker=$17)
                   AND ($18::text[] IS NULL OR t.state=ANY($18))
                 ORDER BY t.waiting_since,t.task_id LIMIT $7";

    #[allow(clippy::too_many_arguments)]
    async fn review_tasks_filtered(
        &self,
        actor: &ActorContext,
        queue: Option<&str>,
        view: ReviewTaskListView,
        cursor: Option<Uuid>,
        limit: usize,
        subject: Option<&SubjectBinding>,
        marker: Option<ReviewTaskMarker>,
    ) -> Result<ReviewTaskPage, ReviewRuntimeError> {
        if limit == 0 || limit > 100 || queue.is_some_and(str::is_empty) {
            return Err(ReviewRuntimeError::Invalid);
        }
        if view.is_own_decisions() {
            return self.own_review_tasks(actor, queue, cursor, limit).await;
        }
        let membership = match actor.role {
            CaseworkActsAs::Staff => "staff",
            CaseworkActsAs::Supervisor => "supervisor",
            CaseworkActsAs::Administrator
            | CaseworkActsAs::Requester
            | CaseworkActsAs::Operator
            | CaseworkActsAs::Recovery => {
                return Err(ReviewRuntimeError::Forbidden(FailedCheck::Operation));
            }
        };
        let supervisory = view.is_supervisory();
        let ownership = match view.ownership() {
            None => None,
            Some(ReviewTaskOwnership::AssignedToMe) => Some("assigned-to-me"),
            Some(ReviewTaskOwnership::Unclaimed) => Some("unclaimed"),
        };
        let (cursor_waiting_since, cursor_task_id) = match cursor {
            Some(task_id) => {
                let (waiting_since, task_id) = self
                    .review_task_cursor_position(actor, queue, view, task_id)
                    .await?;
                (Some(waiting_since), Some(task_id))
            }
            None => (None, None),
        };
        let client = self.client().await?;
        let rows = client
            .query(
                Self::REVIEW_TASK_SCAN_SQL,
                &[
                    &actor.principal.issuer,
                    &actor.principal.subject,
                    &membership,
                    &queue,
                    &cursor_waiting_since,
                    &cursor_task_id,
                    &i64::try_from(limit + 1).map_err(|_| ReviewRuntimeError::Invalid)?,
                    &actor.profile_id,
                    &supervisory,
                    &ownership,
                    &view.request_id(),
                    &subject.map(|s| s.source.as_str()),
                    &subject.map(|s| s.subject_type.as_str()),
                    &subject.map(|s| s.id.as_str()),
                    &subject.map(|s| s.version.as_str()),
                    &subject.map(|s| s.digest.as_str()),
                    &marker.map(ReviewTaskMarker::as_str),
                    &view.supervisory_state().map(supervisory_storage_states),
                ],
            )
            .await?;
        let mut items = rows
            .into_iter()
            .map(|row| {
                let policy = PolicyDocument::new(row.get(9));
                reviewer_task_from_row(&row, &policy, &actor.principal)
            })
            .collect::<Result<Vec<_>, _>>()?;
        let next_cursor = (items.len() > limit).then(|| items[limit - 1].task_id);
        items.truncate(limit);
        Ok(ReviewTaskPage {
            items,
            next_cursor,
            status: PageStatus::Complete,
        })
    }

    async fn own_review_tasks(
        &self,
        actor: &ActorContext,
        queue: Option<&str>,
        cursor: Option<Uuid>,
        limit: usize,
    ) -> Result<ReviewTaskPage, ReviewRuntimeError> {
        let membership = match actor.role {
            CaseworkActsAs::Staff => "staff",
            CaseworkActsAs::Supervisor => "supervisor",
            _ => return Err(ReviewRuntimeError::Forbidden(FailedCheck::Operation)),
        };
        let position = match cursor {
            Some(id) => Some(
                self.review_task_cursor_position(
                    actor,
                    queue,
                    ReviewTaskListView::OwnDecisions,
                    id,
                )
                .await?,
            ),
            None => None,
        };
        let client = self.client().await?;
        let rows = client
            .query(
                "SELECT t.task_id,t.request_id,t.stage_index,t.stage_id,t.queue_id,t.state,
                    t.holder_issuer,t.holder_subject,t.revision,r.policy_snapshot,
                        r.subject_source,r.subject_type,r.subject_id,r.subject_version,r.subject_digest,r.requester_reference,r.title,r.first_submitted_at,r.created_at AS received_at,t.deadline_at,t.created_at,t.staffing_diagnostic,t.ask_marker
             FROM casework_review_decisions d
             JOIN casework_review_tasks t ON t.task_id=d.task_id
             JOIN casework_review_requests r ON r.request_id=t.request_id
             WHERE d.actor_issuer=$1 AND d.actor_subject=$2 AND t.state='decided'
               AND r.result_erased_at IS NULL
               AND (r.lifecycle='reviewing' OR r.result_available_until>now())
               AND EXISTS (SELECT 1 FROM casework_queue_service q
                   JOIN casework_memberships m ON m.team_id=q.team_id
                   WHERE q.queue_id=t.queue_id AND m.issuer=$1 AND m.subject=$2
                     AND m.membership_kind=$3)
               AND ($4::text IS NULL OR t.queue_id=$4)
               AND ($5::timestamptz IS NULL OR (d.decided_at,t.task_id)<($5,$6))
               AND ((r.policy_snapshot->'stages'->t.stage_index->'decidingProfiles') ? $8)
             ORDER BY d.decided_at DESC,t.task_id DESC LIMIT $7",
                &[
                    &actor.principal.issuer,
                    &actor.principal.subject,
                    &membership,
                    &queue,
                    &position.map(|p| p.0),
                    &position.map(|p| p.1),
                    &i64::try_from(limit + 1).map_err(|_| ReviewRuntimeError::Invalid)?,
                    &actor.profile_id,
                ],
            )
            .await?;
        let mut items = rows
            .into_iter()
            .map(|row| {
                let policy = PolicyDocument::new(row.get(9));
                reviewer_task_from_row(&row, &policy, &actor.principal)
            })
            .collect::<Result<Vec<_>, ReviewRuntimeError>>()?;
        let next_cursor = (items.len() > limit).then(|| items[limit - 1].task_id);
        items.truncate(limit);
        Ok(ReviewTaskPage {
            items,
            next_cursor,
            status: PageStatus::Complete,
        })
    }

    async fn own_review_decision_rows(
        &self,
        actor: &ActorContext,
        queue: Option<&str>,
        ids: &[Uuid],
    ) -> Result<Vec<OwnReviewDecision>, ReviewRuntimeError> {
        let membership = match actor.role {
            CaseworkActsAs::Staff => "staff",
            CaseworkActsAs::Supervisor => "supervisor",
            _ => return Err(ReviewRuntimeError::Forbidden(FailedCheck::Operation)),
        };
        let client = self.client().await?;
        client
            .query(
                "SELECT t.task_id,t.request_id,t.queue_id,r.requester_reference,
                    d.decision,d.outcome,d.decided_at,r.policy_snapshot,r.title
             FROM casework_review_decisions d
             JOIN casework_review_tasks t ON t.task_id=d.task_id
             JOIN casework_review_requests r ON r.request_id=t.request_id
             WHERE t.task_id=ANY($1) AND d.actor_issuer=$2 AND d.actor_subject=$3
               AND t.state='decided' AND r.result_erased_at IS NULL
               AND (r.lifecycle='reviewing' OR r.result_available_until>now())
               AND EXISTS (SELECT 1 FROM casework_queue_service q
                   JOIN casework_memberships m ON m.team_id=q.team_id
                   WHERE q.queue_id=t.queue_id AND m.issuer=$2 AND m.subject=$3
                     AND m.membership_kind=$4)
               AND ($5::text IS NULL OR t.queue_id=$5)
               AND ((r.policy_snapshot->'stages'->t.stage_index->'decidingProfiles') ? $6)
             ORDER BY array_position($1::uuid[],t.task_id)",
                &[
                    &ids,
                    &actor.principal.issuer,
                    &actor.principal.subject,
                    &membership,
                    &queue,
                    &actor.profile_id,
                ],
            )
            .await?
            .into_iter()
            .map(|row| {
                let policy = PolicyDocument::new(row.get(7));
                Ok(OwnReviewDecision {
                    task_id: row.get(0),
                    request_id: row.get(1),
                    queue: row.get(2),
                    requester_reference: row.get(3),
                    title: row.get("title"),
                    decision_receipt: review_decision_receipt(
                        &policy,
                        &row.get::<_, String>(4),
                        row.get(5),
                        row.get(6),
                    )?,
                })
            })
            .collect()
    }

    async fn supervisory_review_task_rows(
        &self,
        actor: &ActorContext,
        queue: Option<&str>,
        state: Option<SupervisoryReviewTaskState>,
        task_ids: &[Uuid],
    ) -> Result<Vec<SupervisoryReviewTask>, ReviewRuntimeError> {
        let client = self.client().await?;
        let rows = client
            .query(
                "SELECT t.task_id,t.request_id,t.queue_id,t.revision,t.state,a.event_id,t.staffing_diagnostic
             FROM casework_review_tasks t
             JOIN casework_review_requests r ON r.request_id=t.request_id
             JOIN casework_queue_service q ON q.queue_id=t.queue_id
             JOIN casework_memberships m ON m.team_id=q.team_id
             LEFT JOIN casework_review_accountability a ON a.task_id=t.task_id
                 AND (r.lifecycle='reviewing' OR a.retained_until>now())
             WHERE t.task_id=ANY($1) AND m.issuer=$2 AND m.subject=$3
               AND m.membership_kind='supervisor'
               AND ($4::text IS NULL OR t.queue_id=$4)
               AND ($5::text[] IS NULL OR t.state=ANY($5))
               AND r.result_erased_at IS NULL
               AND (r.lifecycle='reviewing' OR r.result_available_until>now())
             ORDER BY array_position($1::uuid[],t.task_id)",
                &[
                    &task_ids,
                    &actor.principal.issuer,
                    &actor.principal.subject,
                    &queue,
                    &state.map(supervisory_storage_states),
                ],
            )
            .await?;
        let shortfalls =
            review_task_staffing_shortfalls(&client, &self.current_configuration()?, task_ids)
                .await?;
        rows.into_iter()
            .map(|row| {
                Ok(SupervisoryReviewTask {
                    task_id: row.get(0),
                    request_id: row.get(1),
                    queue: row.get(2),
                    revision: row.get(3),
                    state: match row.get::<_, String>(4).as_str() {
                        "open" => SupervisoryReviewTaskState::Open,
                        "claimed" => SupervisoryReviewTaskState::Held,
                        "decided" | "closed" => SupervisoryReviewTaskState::Decided,
                        _ => return Err(ReviewRuntimeError::Corrupt),
                    },
                    staffing_diagnostic: {
                        let retained = staffing_diagnostic_from_row(&row)?;
                        match row.get::<_, String>(4).as_str() {
                            "decided" | "closed" => None,
                            _ if retained == Some(StaffingDiagnostic::NoCoverAvailable) => retained,
                            _ => shortfalls
                                .get(&row.get::<_, Uuid>(0))
                                .copied()
                                .unwrap_or(false)
                                .then_some(StaffingDiagnostic::InsufficientDistinctApprovers),
                        }
                    },
                    accountability_event_id: row.get(5),
                })
            })
            .collect()
    }

    async fn review_task(
        &self,
        actor: &ActorContext,
        task_id: Uuid,
    ) -> Result<ReviewTask, ReviewRuntimeError> {
        self.review_task_by_activity(actor, task_id, false, false)
            .await
    }

    pub(crate) async fn review_task_by_activity(
        &self,
        actor: &ActorContext,
        task_id: Uuid,
        active_only: bool,
        supervisory: bool,
    ) -> Result<ReviewTask, ReviewRuntimeError> {
        let membership = match actor.role {
            CaseworkActsAs::Staff => "staff",
            CaseworkActsAs::Supervisor => "supervisor",
            CaseworkActsAs::Administrator
            | CaseworkActsAs::Requester
            | CaseworkActsAs::Operator
            | CaseworkActsAs::Recovery => {
                return Err(ReviewRuntimeError::Forbidden(FailedCheck::Operation));
            }
        };
        let client = self.client().await?;
        let row = client
            .query_opt(
                "SELECT t.task_id,t.request_id,t.stage_index,t.stage_id,t.queue_id,t.state,
                        t.holder_issuer,t.holder_subject,t.revision,r.policy_snapshot,
                        r.lifecycle,r.result_available_until,r.result_erased_at,
                        d.decision,d.outcome,d.decided_at,
                        r.subject_source,r.subject_type,r.subject_id,r.subject_version,r.subject_digest,r.requester_reference,r.title,r.first_submitted_at,r.created_at AS received_at,t.deadline_at,t.created_at,t.staffing_diagnostic,t.ask_marker
                 FROM casework_review_tasks t
                 JOIN casework_review_requests r ON r.request_id=t.request_id
                 JOIN casework_queue_service q ON q.queue_id=t.queue_id
                 JOIN casework_memberships m ON m.team_id=q.team_id
                 LEFT JOIN casework_review_decisions d ON d.task_id=t.task_id
                     AND d.actor_issuer=$2 AND d.actor_subject=$3
                 WHERE t.task_id=$1 AND m.issuer=$2 AND m.subject=$3 AND m.membership_kind=$4
                   AND (NOT $5 OR (r.lifecycle='reviewing'
                       AND t.stage_index=r.active_stage_index
                       AND t.state IN ('open','claimed')))",
                &[
                    &task_id,
                    &actor.principal.issuer,
                    &actor.principal.subject,
                    &membership,
                    &active_only,
                ],
            )
            .await?
            .ok_or(ReviewRuntimeError::NotFound)?;
        let policy = PolicyDocument::new(row.get(9));
        let stage_index =
            u16::try_from(row.get::<_, i32>(2)).map_err(|_| ReviewRuntimeError::Corrupt)?;
        if !supervisory
            && !policy
                .deciding_profiles(stage_index)
                .contains(&actor.profile_id)
        {
            return Err(ReviewRuntimeError::NotFound);
        }
        if row.get::<_, String>(10) != "reviewing"
            && (row.get::<_, Option<DateTime<Utc>>>(12).is_some()
                || row
                    .get::<_, Option<DateTime<Utc>>>(11)
                    .is_none_or(|available_until| available_until <= Utc::now()))
        {
            return Err(ReviewRuntimeError::ResultExpired);
        }
        let mut task = reviewer_task_from_row(&row, &policy, &actor.principal)?;
        // Only the caller's own decision is compared, so the read confirms a
        // lost decide response without naming any other reviewer.
        if !active_only && !supervisory && task.state == ReviewTaskState::Decided {
            let decision = row.get::<_, Option<String>>(13);
            task.decided_by_caller = Some(decision.is_some());
            if let Some(decision) = decision {
                task.decision_receipt = Some(review_decision_receipt(
                    &policy,
                    &decision,
                    row.get(14),
                    row.get::<_, Option<DateTime<Utc>>>(15)
                        .ok_or(ReviewRuntimeError::Corrupt)?,
                )?);
            }
        }
        let shortfalls =
            review_task_staffing_shortfalls(&client, &self.current_configuration()?, &[task_id])
                .await?;
        current_staffing_diagnostic(
            &mut task,
            shortfalls.get(&task_id).copied().unwrap_or(false),
        );
        Ok(task)
    }

    async fn review_absence_candidates(
        &self,
        maximum: usize,
    ) -> Result<Vec<Uuid>, ReviewRuntimeError> {
        let client = self.client().await?;
        let maximum = i64::try_from(maximum.min(100)).map_err(|_| ReviewRuntimeError::Invalid)?;
        Ok(client
            .query(
                "SELECT task_id FROM casework_review_tasks
                 WHERE state IN ('open','claimed') AND assignment_owner_issuer IS NOT NULL
                 ORDER BY updated_at,task_id LIMIT $1",
                &[&maximum],
            )
            .await?
            .into_iter()
            .map(|row| row.get(0))
            .collect())
    }

    async fn reconcile_review_task_absence(
        &self,
        task_id: Uuid,
        membership_kinds: &[String],
    ) -> Result<usize, ReviewRuntimeError> {
        let now = Utc::now();
        let mut audit = self.begin_background_audit().await?;
        let mut client = self.client().await?;
        let transaction = client.transaction().await?;
        let request_id = transaction
            .query_opt(
                "SELECT request_id FROM casework_review_tasks WHERE task_id=$1",
                &[&task_id],
            )
            .await?
            .ok_or(ReviewRuntimeError::NotFound)?
            .get::<_, Uuid>(0);
        let record = load_request_by_id(&transaction, request_id, true).await?;
        let row = transaction
            .query_one(
                "SELECT stage_index,queue_id,state,holder_issuer,holder_subject,
                        assignment_owner_issuer,assignment_owner_subject,assignment_kind,revision
                 FROM casework_review_tasks WHERE task_id=$1 FOR UPDATE",
                &[&task_id],
            )
            .await?;
        let stage_index =
            u16::try_from(row.get::<_, i32>(0)).map_err(|_| ReviewRuntimeError::Corrupt)?;
        if record.lifecycle != ReviewRequestLifecycle::Reviewing
            || record.active_stage != Some(stage_index)
        {
            audit.commit(transaction).await?.settle(client).await?;
            return Ok(0);
        }
        let owner = match (
            row.get::<_, Option<String>>(5),
            row.get::<_, Option<String>>(6),
        ) {
            (Some(issuer), Some(subject)) => IssuerPrincipal { issuer, subject },
            (None, None) => {
                audit.commit(transaction).await?.settle(client).await?;
                return Ok(0);
            }
            _ => return Err(ReviewRuntimeError::Corrupt),
        };
        let current = match (
            row.get::<_, Option<String>>(3),
            row.get::<_, Option<String>>(4),
        ) {
            (Some(issuer), Some(subject)) => Some(IssuerPrincipal { issuer, subject }),
            (None, None) => None,
            _ => return Err(ReviewRuntimeError::Corrupt),
        };
        let absences = active_review_absences(&transaction, &owner, now).await?;
        let cover = resolve_absence_cover(&owner, now, &absences)
            .map_err(|_| ReviewRuntimeError::Corrupt)?;
        // Nobody can act on a blocked review, so its assignment waits with it.
        if !record
            .block_reasons(&self.current_configuration()?)
            .is_empty()
        {
            transaction
                .execute(
                    "UPDATE casework_review_tasks SET updated_at=$2 WHERE task_id=$1",
                    &[&task_id, &now],
                )
                .await?;
            audit.commit(transaction).await?.settle(client).await?;
            return Ok(0);
        }
        let stage = record
            .policy
            .closure()?
            .stages
            .get(usize::from(stage_index))
            .ok_or(ReviewRuntimeError::Corrupt)?;
        let eligible = ensure_review_identity_eligible(
            &transaction,
            &record,
            stage,
            stage_index,
            &cover.person,
            &row.get::<_, String>(1),
            membership_kinds,
        )
        .await
        .is_ok();
        let desired = eligible.then_some(cover.person);
        let assignment_kind = if cover.absence_ids.is_empty() {
            match row.get::<_, Option<String>>(7).as_deref() {
                Some("claim") => "claim",
                Some("delegation") => "delegation",
                _ => "nomination",
            }
        } else {
            "absence-cover"
        };
        if current == desired
            && row.get::<_, String>(2) == if eligible { "claimed" } else { "open" }
        {
            transaction
                .execute(
                    "UPDATE casework_review_tasks SET updated_at=$2 WHERE task_id=$1",
                    &[&task_id, &now],
                )
                .await?;
            audit.commit(transaction).await?.settle(client).await?;
            return Ok(0);
        }
        let before = self.task_standing(&transaction, task_id).await?;
        transaction
            .execute(
                "UPDATE casework_review_tasks SET state=$2,holder_issuer=$3,holder_subject=$4,
                    assignment_kind=$5,assignment_absence_ids=$6,staffing_diagnostic=$7,
                    revision=revision+1,updated_at=$8 WHERE task_id=$1",
                &[
                    &task_id,
                    &if eligible { "claimed" } else { "open" },
                    &desired.as_ref().map(|person| &person.issuer),
                    &desired.as_ref().map(|person| &person.subject),
                    &eligible.then_some(assignment_kind),
                    &cover.absence_ids,
                    &(!eligible).then_some("no-cover-available"),
                    &now,
                ],
            )
            .await
            .map_err(map_reviewer_conflict)?;
        self.tell_task_change(&transaction, task_id, before, None)
            .await?;
        let event_id = Uuid::new_v4();
        transaction
            .execute(
                "INSERT INTO casework_review_history(
                    event_id,request_id,task_id,kind,actor_ref,detail,occurred_at)
                 VALUES($1,$2,$3,'task-absence-reconciled',NULL,$4,$5)",
                &[
                    &event_id,
                    &request_id,
                    &task_id,
                    &json!({
                        "assignmentKind": assignment_kind,
                        "staffingBlocked": !eligible,
                        "absenceCount": cover.absence_ids.len(),
                    }),
                    &now,
                ],
            )
            .await?;
        audit.record(event_id, crate::audit::request_record(
            "task-absence-reconciled", None, "system:absences",
            json!({"reviewRequestId":request_id,"reviewTaskId":task_id,"taskRevision":row.get::<_,i64>(8)+1}),
        ))?;
        audit.commit(transaction).await?.settle(client).await?;
        Ok(1)
    }

    async fn review_request_for_task(
        &self,
        task_id: Uuid,
    ) -> Result<ReviewRequestRecord, ReviewRuntimeError> {
        let client = self.client().await?;
        let row = client
            .query_opt(
                &request_query(
                    "request_id=(SELECT request_id FROM casework_review_tasks WHERE task_id=$1)",
                ),
                &[&task_id],
            )
            .await?
            .ok_or(ReviewRuntimeError::NotFound)?;
        request_from_row(&row)
    }

    async fn review_request_for_reviewer_task(
        &self,
        actor: &ActorContext,
        task_id: Uuid,
    ) -> Result<ReviewRequestRecord, ReviewRuntimeError> {
        let client = self.client().await?;
        let row = client
            .query_opt(
                &request_query(
                    "request_id=(SELECT request_id FROM casework_review_tasks WHERE task_id=$1)",
                ),
                &[&task_id],
            )
            .await?
            .ok_or(ReviewRuntimeError::NotFound)?;
        let record = request_from_row(&row)?;
        ensure_review_reviewer_access(&client, &record, actor, Some(task_id), false).await?;
        Ok(record)
    }

    async fn active_review_request_for_task(
        &self,
        task_id: Uuid,
    ) -> Result<ReviewRequestRecord, ReviewRuntimeError> {
        let client = self.client().await?;
        let row = client
            .query_opt(
                &request_query(
                    "request_id=(SELECT t.request_id FROM casework_review_tasks t \
                     JOIN casework_review_requests r ON r.request_id=t.request_id \
                     WHERE t.task_id=$1 AND t.state IN('open','claimed') \
                     AND r.lifecycle='reviewing' AND t.stage_index=r.active_stage_index)",
                ),
                &[&task_id],
            )
            .await?
            .ok_or(ReviewRuntimeError::NotFound)?;
        request_from_row(&row)
    }

    /// Whether a task is decided or closed. Both states are final, so a read
    /// that relaxes its source check on this answer cannot race a reopening.
    async fn review_task_decided(&self, task_id: Uuid) -> Result<bool, ReviewRuntimeError> {
        let client = self.client().await?;
        let row = client
            .query_opt(
                "SELECT state IN ('decided','closed') FROM casework_review_tasks WHERE task_id=$1",
                &[&task_id],
            )
            .await?
            .ok_or(ReviewRuntimeError::NotFound)?;
        Ok(row.get(0))
    }

    async fn review_request_record(
        &self,
        request_id: Uuid,
    ) -> Result<ReviewRequestRecord, ReviewRuntimeError> {
        let client = self.client().await?;
        load_request_by_id(&client, request_id, false).await
    }

    /// The frozen policy of an open review that can continue, or none when the
    /// review is blocked.
    pub(crate) async fn continuing_review_policy(
        &self,
        transaction: &Transaction<'_>,
        request_id: Uuid,
    ) -> Result<Option<ReviewPolicyClosure>, StoreError> {
        let record = load_request_by_id(transaction, request_id, false)
            .await
            .map_err(|error| match error {
                ReviewRuntimeError::Store(error) => error,
                _ => StoreError::Corrupt,
            })?;
        if record
            .block_reasons(&self.current_configuration()?)
            .is_empty()
        {
            Ok(record.policy.readable().cloned())
        } else {
            Ok(None)
        }
    }

    async fn review_task_membership_kinds(
        &self,
        task_id: Uuid,
    ) -> Result<Vec<String>, ReviewRuntimeError> {
        let client = self.client().await?;
        let row = client
            .query_opt(
                "SELECT t.stage_index,r.policy_snapshot
                 FROM casework_review_tasks t
                 JOIN casework_review_requests r ON r.request_id=t.request_id
                 WHERE t.task_id=$1",
                &[&task_id],
            )
            .await?
            .ok_or(ReviewRuntimeError::NotFound)?;
        let stage_index =
            usize::try_from(row.get::<_, i32>(0)).map_err(|_| ReviewRuntimeError::Corrupt)?;
        let stage_index = u16::try_from(stage_index).map_err(|_| ReviewRuntimeError::Corrupt)?;
        // Which profiles may decide is frozen. What such a profile acts as is
        // read from the current configuration, as at sign-in.
        Ok(self
            .current_configuration()?
            .membership_kinds(&PolicyDocument::new(row.get(1)).deciding_profiles(stage_index)))
    }

    #[allow(clippy::too_many_arguments)]
    async fn recover_review(
        &self,
        producer: &registry_casework_core::ReviewProducerPolicy,
        actor: &ActorContext,
        request: &ReviewCreateRequest,
        digest: &ContentDigest,
        previous: Option<&ReviewAnswerReference>,
        work_id: Option<Uuid>,
        idempotency_key: &str,
        mut audit: crate::audit::AuditOperation,
    ) -> Result<ReviewRecovery, ReviewRuntimeError> {
        let mut client = self.client().await?;
        let transaction = client.transaction().await?;
        let resource = format!("review-producer:{}", producer.id);
        let key = closure::lock_key(&transaction, &producer.id, idempotency_key).await?;
        if let Some(response) = review_idempotent_response(
            &transaction,
            actor,
            "review.create",
            &resource,
            idempotency_key,
            digest.as_str(),
        )
        .await?
        {
            let accepted: ReviewRequestAccepted = serde_json::from_value(response)?;
            corrections::check_recovery(&transaction, accepted.request_id, previous).await?;
            audit.record_outcome(crate::audit::AuditOutcome::Replayed);
            audit.commit(transaction).await?.settle(client).await?;
            return Ok(ReviewRecovery::Recovered(Box::new(ReviewCreateOutcome {
                producer_id: producer.id.clone(),
                accepted,
                recovered: true,
            })));
        }
        let binding_digest = work::binding_digest(&producer.id, request, work_id);
        closure::refuse_closed_key(&transaction, &key).await?;
        if work_id.is_some() {
            work::check_fresh(&transaction, &resource, idempotency_key, &binding_digest).await?;
        }
        let reservation = transaction
            .query_opt(
                "SELECT submission_digest,request_id,recovery_deadline
                 FROM casework_review_submission_reservations
                 WHERE binding_digest=$1",
                &[&binding_digest],
            )
            .await?;
        let Some(reservation) = reservation else {
            transaction.commit().await?;
            return Ok(ReviewRecovery::Fresh(Box::new(audit)));
        };
        if reservation.get::<_, String>(0) != digest.as_str() {
            return Err(ReviewRuntimeError::SubmissionConflict);
        }
        if reservation.get::<_, DateTime<Utc>>(2) <= Utc::now() {
            return Err(ReviewRuntimeError::ResultExpired);
        }
        let Some(request_id) = reservation.get::<_, Option<Uuid>>(1) else {
            transaction.commit().await?;
            return Ok(ReviewRecovery::Fresh(Box::new(audit)));
        };
        let record = load_request(&transaction, producer, request_id, true).await?;
        if record
            .result_available_until
            .is_some_and(|available_until| available_until <= Utc::now())
        {
            return Err(ReviewRuntimeError::ResultExpired);
        }
        corrections::check_recovery(&transaction, request_id, previous).await?;
        let accepted = accepted(&record);
        insert_review_idempotency(
            &transaction,
            request_id,
            actor,
            "review.create",
            &resource,
            idempotency_key,
            digest.as_str(),
            &serde_json::to_value(&accepted)?,
        )
        .await?;
        audit.record_outcome(crate::audit::AuditOutcome::Replayed);
        audit.commit(transaction).await?.settle(client).await?;
        Ok(ReviewRecovery::Recovered(Box::new(ReviewCreateOutcome {
            producer_id: producer.id.clone(),
            accepted,
            recovered: true,
        })))
    }

    #[allow(clippy::too_many_arguments)]
    async fn create_review(
        &self,
        group: Result<Option<group::Admission>, ReviewRuntimeError>,
        formal: Result<Option<formal_return::Admission>, ReviewRuntimeError>,
        producer: &registry_casework_core::ReviewProducerPolicy,
        actor: &ActorContext,
        request: ReviewCreateRequest,
        project: &CaseworkProject,
        digest: ContentDigest,
        expires_after_seconds: Option<u32>,
        previous: Option<&ReviewAnswerReference>,
        work_id: Option<Uuid>,
        idempotency_key: &str,
        mut audit: crate::audit::AuditOperation,
    ) -> Result<ReviewCreateOutcome, ReviewRuntimeError> {
        let mut client = self.client().await?;
        let transaction = client.transaction().await?;
        let resource = format!("review-producer:{}", producer.id);
        let key = closure::lock_key(&transaction, &producer.id, idempotency_key).await?;
        let binding_digest = work::binding_digest(&producer.id, &request, work_id);
        let (work_procedure, work_step, work_round) = stored_work(&request);
        // A resubmission can resume a retained round that was still available
        // when it arrived. The new review's deadline starts only at admission.
        let submitted_at = owner_time(&transaction).await?;
        let subject_lock = subject_lock_key(&producer.id, &request.subject, &request.policy.id);
        transaction
            .query_one(
                "SELECT pg_advisory_xact_lock(hashtextextended($1,0))",
                &[&subject_lock],
            )
            .await?;
        let now = owner_time(&transaction).await?;
        let recovery_deadline =
            now + TimeDelta::days(i64::from(producer.retention.receipt_retention_days));
        if let Some(response) = review_idempotent_response(
            &transaction,
            actor,
            "review.create",
            &resource,
            idempotency_key,
            digest.as_str(),
        )
        .await?
        {
            let accepted: ReviewRequestAccepted = serde_json::from_value(response)?;
            corrections::check_recovery(&transaction, accepted.request_id, previous).await?;
            audit.record_outcome(crate::audit::AuditOutcome::Replayed);
            audit.commit(transaction).await?.settle(client).await?;
            return Ok(ReviewCreateOutcome {
                producer_id: producer.id.clone(),
                accepted,
                recovered: true,
            });
        }
        closure::refuse_closed_key(&transaction, &key).await?;
        if work_id.is_some() {
            work::check_fresh(&transaction, &resource, idempotency_key, &binding_digest).await?;
        }
        let reservation = transaction
            .query_opt(
                "SELECT submission_digest,request_id,recovery_deadline
                 FROM casework_review_submission_reservations
                 WHERE binding_digest=$1
                 FOR UPDATE",
                &[&binding_digest],
            )
            .await?;
        if let Some(reservation) = reservation {
            let retained_digest: String = reservation.get(0);
            if retained_digest != digest.as_str() {
                return Err(ReviewRuntimeError::SubmissionConflict);
            }
            if reservation.get::<_, DateTime<Utc>>(2) <= now {
                return Err(ReviewRuntimeError::ResultExpired);
            }
            if let Some(request_id) = reservation.get::<_, Option<Uuid>>(1) {
                let record = load_request(&transaction, producer, request_id, true).await?;
                if record
                    .result_available_until
                    .is_some_and(|available_until| available_until <= now)
                {
                    return Err(ReviewRuntimeError::ResultExpired);
                }
                corrections::check_recovery(&transaction, request_id, previous).await?;
                let accepted = accepted(&record);
                insert_review_idempotency(
                    &transaction,
                    request_id,
                    actor,
                    "review.create",
                    &resource,
                    idempotency_key,
                    digest.as_str(),
                    &serde_json::to_value(&accepted)?,
                )
                .await?;
                audit.record_outcome(crate::audit::AuditOutcome::Replayed);
                audit.commit(transaction).await?.settle(client).await?;
                return Ok(ReviewCreateOutcome {
                    producer_id: producer.id.clone(),
                    accepted,
                    recovered: true,
                });
            }

            // A reservation is committed only together with its accepted request.
            return Err(ReviewRuntimeError::Corrupt);
        }
        // Resolve only fresh submissions while holding the subject lock. The
        // concrete policy and response are committed with the original selector digest.
        let policy = project
            .review_policies
            .iter()
            .find(|policy| policy.id == request.policy.id)
            .ok_or(ReviewRuntimeError::Forbidden(FailedCheck::Operation))?;
        let snapshot = project
            .compile_policy(&policy.id)
            .map_err(|_| ReviewRuntimeError::Corrupt)?;
        if !request.policy.matches(&policy_binding(&snapshot)) {
            return Err(ReviewRuntimeError::PolicyMismatch);
        }
        // Only a formal return can carry a work ID beyond its first round.
        let group = group?;
        let formal = formal?;
        if snapshot.formal_return().is_some() != formal.is_some()
            || (work_id.is_some() && work_round > 1 && formal.is_none())
            || (formal.is_some() && (group.is_some() || previous.is_some() != (work_round > 1)))
            || (!snapshot.answer_roles.is_empty() && group.is_none())
            || (work_id.is_some() && !supports_review_work(&snapshot))
        {
            return Err(ReviewRuntimeError::Invalid);
        }
        if let Some(office) = snapshot.office_controls() {
            if request.work.as_ref().is_none_or(|w| {
                w.procedure != office.procedure.as_str()
                    || ((formal.is_none() || w.round == 1) && w.step != office.step.as_str())
            }) || request.first_submitted_at.is_none()
                || request.policy != snapshot.binding().into()
            {
                return Err(ReviewRuntimeError::Invalid);
            }
        }
        // Identical requests above always recover their original receipt.
        // For fresh named work a later arrival is not evidence of succession.
        // Under the same subject lock as supersession, compare every retained
        // sibling, including settled work and out-of-order legacy histories.
        // Independent IDs may share one filing, never change its digest.
        // On the legacy path an unchanged filing permits only a higher round. Distinct versions
        // must be canonical positive u64 revisions from this trusted producer.
        // Use CASE to keep untrusted opaque text away from numeric casts.
        if request.work.is_some()
            && transaction
                .query_opt(
                    "SELECT 1 FROM casework_review_requests
             WHERE producer_id=$1 AND producer_issuer=$2 AND producer_subject=$3
               AND source_namespace=$4 AND subject_source=$4 AND subject_type=$5
               AND subject_id=$6 AND policy_id=$7
               AND work_procedure=$8 AND work_step=$9
               AND CASE
                 WHEN $15 OR work_id<>'00000000-0000-0000-0000-000000000000'
                    THEN subject_version=$10 AND subject_digest<>$11
                 WHEN $13 AND ($14 OR (policy_snapshot->>'format'='registry-casework-review-policy/v5'
                    AND policy_snapshot#>>'{displaySchema,x-registry-office,corrections}'='true')) THEN TRUE
                 WHEN subject_version=$10 THEN subject_digest<>$11 OR work_round >= $12
                 WHEN subject_version ~ '^[1-9][0-9]{0,19}$' AND $10 ~ '^[1-9][0-9]{0,19}$'
                 THEN subject_version::numeric >= $10::text::numeric
                      OR $10::text::numeric > 18446744073709551615
                 ELSE TRUE
               END
             LIMIT 1",
                    &[
                        &producer.id,
                        &producer.issuer,
                        &producer.subject,
                        &request.subject.source,
                        &request.subject.subject_type,
                        &request.subject.id,
                        &request.policy.id,
                        &work_procedure,
                        &work_step,
                        &request.subject.version,
                        &request.subject.digest.as_str(),
                        &work_round,
                        &previous.is_none(),
                        &snapshot.office_controls().is_some_and(|office| office.corrections),
                        &work_id.is_some(),
                    ],
                )
                .await?
                .is_some()
        {
            return Err(ReviewRuntimeError::SubmissionConflict);
        }
        if formal.is_none() {
            corrections::check_fresh(
                &transaction,
                producer,
                &request,
                &snapshot,
                expires_after_seconds,
                previous,
            )
            .await?;
        }
        let requires_initiator = snapshot.stages.iter().any(|stage| stage.exclude_initiator);
        // A producer with no trusted initiator issuer submits only policies that
        // exclude nobody, so an initiator it names is not recorded: storing it
        // would let that unverified person read the request's history.
        let initiator = match (
            request.initiator.as_ref(),
            producer.trusted_initiator_issuer.as_deref(),
            producer.trusted_initiator_principal_claim.as_deref(),
        ) {
            (Some(initiator), Some(issuer), Some(principal_claim))
                if initiator.issuer == issuer && initiator.principal_claim == principal_claim =>
            {
                Some(initiator)
            }
            (Some(_), None, None) if !requires_initiator => None,
            (None, _, _) if requires_initiator => {
                return Err(ReviewRuntimeError::InitiatorRequired)
            }
            (None, _, _) => None,
            _ => return Err(ReviewRuntimeError::Invalid),
        };
        let mut evidence = None;
        match (&snapshot.context, &request.context) {
            (
                ReviewContextPolicy::Submitted,
                ReviewContext::Submitted {
                    snapshot: submitted,
                },
            ) => {
                let display = if let Some(admission) = &formal {
                    &admission.snapshot.display
                } else if let Some(admission) = &group {
                    &admission.sealed.snapshot.display
                } else if snapshot.required_answers.is_empty() {
                    submitted
                } else {
                    &evidence
                        .insert(required_answers::submitted(submitted)?)
                        .display
                };
                snapshot
                    .validate_display(display)
                    .map_err(review_validation_error)?;
            }
            (
                registry_casework_core::ReviewContextPolicy::CurrentSource { .. },
                registry_casework_core::ReviewContext::CurrentSource { .. },
            ) => {
                let provider = snapshot
                    .dependencies
                    .context_provider
                    .as_ref()
                    .ok_or(ReviewRuntimeError::Corrupt)?;
                if request.subject.source != provider.source_namespace {
                    return Err(ReviewRuntimeError::Forbidden(FailedCheck::Operation));
                }
            }
            _ => return Err(ReviewRuntimeError::Invalid),
        }
        if let Some(constraints) = &request.result_constraints {
            snapshot
                .validate_result_constraints(constraints)
                .map_err(review_validation_error)?;
        }
        let initiator = initiator.map(|person| IssuerPrincipal {
            issuer: person.issuer.clone(),
            subject: person.subject.clone(),
        });
        let clocks = snapshot
            .clocks
            .iter()
            .map(|clock_id| {
                let clock = snapshot
                    .dependencies
                    .clocks
                    .iter()
                    .find(|clock| clock.id() == clock_id)
                    .cloned()
                    .ok_or(ReviewRuntimeError::Corrupt)?;
                let calendar = match &clock {
                    ClockPolicy::Subject { .. } => None,
                    ClockPolicy::Stage { calendar, .. } => Some(
                        snapshot
                            .dependencies
                            .calendars
                            .iter()
                            .find(|candidate| candidate.id == *calendar)
                            .cloned()
                            .ok_or(ReviewRuntimeError::Corrupt)?,
                    ),
                };
                Ok::<_, ReviewRuntimeError>((clock, calendar))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let policy = snapshot;
        // A resubmission resumes, carrying the earlier stages' approvals, only
        // when the producer names the inputs it changed and every one is
        // correctable under this policy. A policy with no correctable input, a
        // change to any other input and a producer that names no changed
        // inputs all start at the first stage.
        let correctable_change = !policy.correctable.is_empty()
            && request.changed_inputs.as_ref().is_some_and(|changed| {
                changed
                    .iter()
                    .all(|input| policy.correctable.contains(input))
            });
        // The subject lock already serializes submissions. Only this producer's
        // earlier round can select a stage, and only its approvals are carried.
        // Stages only advance, so the highest-stage changes-requested decision
        // is the one that settled a changes-requested request. The reviewers of
        // the stages up to and including it stay excluded from the stages above
        // the one they decided, where a stage asks for it.
        // A round belongs to one piece of work, the request's procedure and
        // step. A round of any other work, or of none, is never this one's
        // earlier round: resuming it would skip stages this work never passed.
        // Erasure removes a later round's subject, so a later round erased
        // first (a revision with shorter retention) would no longer match. Any
        // later erased request of this producer, policy and work may be that
        // round, so it stops the resumption and the request starts at the first
        // stage. Erasure keeps the procedure and step for this check.
        // The request resumes only under the earlier round's exact policy
        // revision: its approvals met that revision's stages, thresholds and
        // correctable inputs, which another revision may have tightened. It
        // also keeps a later round deleted under a shorter retention from
        // leaving an older round looking like the latest one.
        // The producer's names say only what changed since the submission it
        // compared with. A later round this database lost, or holds under
        // another producer identity, leaves an older round here that the names
        // do not reach back to, so the round's submission digest must equal
        // the one the producer names. A request that names none starts at the
        // first stage.
        // Lock the round before reading what it settled. Erasure takes the
        // same row lock and skips a locked row, so the round keeps its
        // approvals and reviewers until this request has copied them. The
        // second statement then sees what an erasure that locked first has
        // committed. A submission waits here holding only its subject lock,
        // and the latest round is the only live one it could supersede, so it
        // never holds one request row while waiting for another.
        let compared = request.compared_submission_digest.as_ref().filter(|_| {
            policy.resubmission == ReviewResubmissionPolicy::ResumeAtReturningStage
                && correctable_change
        });
        let latest = match compared {
            Some(compared) => transaction
                .query_opt(
                    "SELECT request_id FROM casework_review_requests
                     WHERE producer_id=$1 AND producer_issuer=$2 AND producer_subject=$3
                       AND source_namespace=$4
                       AND subject_source=$4 AND subject_type=$5 AND subject_id=$6
                       AND policy_id=$7 AND work_procedure=$8 AND work_step=$9 AND work_id='00000000-0000-0000-0000-000000000000'
                     ORDER BY created_at DESC,request_id DESC LIMIT 1
                     FOR UPDATE",
                    &[
                        &producer.id,
                        &producer.issuer,
                        &producer.subject,
                        &request.subject.source,
                        &request.subject.subject_type,
                        &request.subject.id,
                        &request.policy.id,
                        &work_procedure,
                        &work_step,
                    ],
                )
                .await?
                .map(|row| (row.get::<_, Uuid>(0), compared)),
            None => None,
        };
        let returning = match latest {
            Some((earlier_request_id, compared)) => transaction
                .query_opt(
                    "SELECT t.stage_id,d.stage_index
                     FROM casework_review_requests r
                     JOIN casework_review_decisions d ON d.request_id=r.request_id
                     JOIN casework_review_tasks t ON t.task_id=d.task_id
                     WHERE r.request_id=$1 AND d.decision='changes-requested'
                       AND r.lifecycle='changes-requested'
                       AND r.result_erased_at IS NULL AND r.result_available_until>$2
                       AND NOT EXISTS(SELECT 1 FROM casework_review_requests later
                         WHERE later.producer_id=r.producer_id AND later.policy_id=r.policy_id
                           AND later.work_procedure=r.work_procedure
                           AND later.work_step=r.work_step AND later.work_id=r.work_id
                           AND later.result_erased_at IS NOT NULL
                           AND (later.created_at,later.request_id)>(r.created_at,r.request_id))
                       AND r.policy_digest=$3 AND r.submission_digest=$4
                     ORDER BY d.stage_index DESC,d.decided_at DESC,d.decision_id DESC LIMIT 1",
                    &[
                        &earlier_request_id,
                        &submitted_at,
                        &policy.identity.digest.as_str(),
                        &compared.as_str(),
                    ],
                )
                .await?
                .map(|row| {
                    let stage_id: String = row.get(0);
                    let settling_index: i32 = row.get(1);
                    let index =
                        usize::try_from(settling_index).map_err(|_| ReviewRuntimeError::Corrupt)?;
                    if policy.stages.get(index).map(|stage| &stage.id) != Some(&stage_id) {
                        return Err(ReviewRuntimeError::Corrupt);
                    }
                    Ok((index, stage_id, (earlier_request_id, settling_index)))
                })
                .transpose()?,
            None => None,
        };
        // A carried approval stands for this request's content. One given by
        // this request's initiator on a stage that excludes the initiator
        // would approve content that person initiates, which a live decision
        // on that stage refuses, so the request starts at the first stage.
        let returning = match (returning, initiator.as_ref()) {
            (Some(resume), Some(person)) => {
                let (index, _, (earlier_request_id, _)) = &resume;
                let excluding = policy.stages[..*index]
                    .iter()
                    .enumerate()
                    .filter(|(_, stage)| stage.exclude_initiator)
                    .map(|(stage_index, _)| i32::try_from(stage_index))
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|_| ReviewRuntimeError::Corrupt)?;
                let carries_own_approval = !excluding.is_empty()
                    && transaction
                        .query_one(
                            "SELECT EXISTS(
                                 SELECT 1 FROM casework_review_decisions
                                 WHERE request_id=$1 AND decision='approve'
                                   AND stage_index=ANY($2)
                                   AND actor_issuer=$3 AND actor_subject=$4
                                 UNION ALL SELECT 1 FROM casework_review_carried_approvals
                                 WHERE request_id=$1 AND stage_index=ANY($2)
                                   AND actor_issuer=$3 AND actor_subject=$4)",
                            &[
                                earlier_request_id,
                                &excluding,
                                &person.issuer,
                                &person.subject,
                            ],
                        )
                        .await?
                        .get::<_, bool>(0);
                (!carries_own_approval).then_some(resume)
            }
            (returning, _) => returning,
        };
        let returning = if let Some(admission) = &formal {
            admission
                .verify(
                    &transaction,
                    &self.current_configuration()?,
                    producer,
                    &request,
                    &policy,
                    expires_after_seconds,
                )
                .await?
        } else {
            returning
        };
        let initial_stage = returning.as_ref().map_or(0, |(index, _, _)| *index);
        let initial_stage =
            u16::try_from(initial_stage).map_err(|_| ReviewRuntimeError::Corrupt)?;
        let retained_until = now
            + TimeDelta::days(i64::from(
                producer
                    .retention
                    .receipt_retention_days
                    .max(policy.retention.accountability_retention_days),
            ));
        transaction
            .execute(
                "INSERT INTO casework_review_submission_reservations(
                    binding_digest,producer_id,source_namespace,subject_source,subject_type,subject_id,
                    subject_version,policy_id,submission_digest,request_id,recovery_deadline,
                    retained_until,created_at,work_procedure,work_step,work_round,work_id,formal_return)
                 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,NULL,$10,$11,$12,$13,$14,$15,$16,$17)",
                &[
                    &binding_digest,
                    &producer.id,
                    &request.subject.source,
                    &request.subject.source,
                    &request.subject.subject_type,
                    &request.subject.id,
                    &request.subject.version,
                    &request.policy.id,
                    &digest.as_str(),
                    &recovery_deadline,
                    &retained_until,
                    &now,
                    &work_procedure,
                    &work_step,
                    &work_round,
                    &work_id.unwrap_or(Uuid::nil()),
                    &formal.is_some(),
                ],
            )
            .await?;
        let superseded = transaction
            .query(
                "SELECT request_id FROM casework_review_requests
                 WHERE producer_id=$1 AND producer_issuer=$2 AND producer_subject=$3
                   AND source_namespace=$4 AND subject_source=$4 AND subject_type=$5
                   AND subject_id=$6 AND policy_id=$7
                   AND work_procedure=$8 AND work_step=$9 AND work_id=$10 AND lifecycle='reviewing'
                 ORDER BY request_id FOR UPDATE",
                &[
                    &producer.id,
                    &producer.issuer,
                    &producer.subject,
                    &request.subject.source,
                    &request.subject.subject_type,
                    &request.subject.id,
                    &request.policy.id,
                    &work_procedure,
                    &work_step,
                    &work_id.unwrap_or(Uuid::nil()),
                ],
            )
            .await?;
        let mut touched_requests = Vec::with_capacity(superseded.len() + 1);
        for row in superseded {
            let prior_id: Uuid = row.get(0);
            touched_requests.push(prior_id);
            let prior = load_request(&transaction, producer, prior_id, true).await?;
            let now = owner_time(&transaction).await?;
            let due = prior.is_due(now);
            settle_review(
                &transaction,
                &prior,
                if due {
                    TimedReviewResultStatus::Expired
                } else {
                    ReviewResultStatus::Superseded.into()
                },
                None,
                None,
                None,
                now,
            )
            .await?;
            transaction
                .execute(
                    "INSERT INTO casework_review_history(
                        event_id,request_id,task_id,kind,actor_ref,detail,occurred_at)
                     VALUES($1,$2,NULL,$4,NULL,'{}'::jsonb,$3)",
                    &[
                        &Uuid::new_v4(),
                        &prior_id,
                        &now,
                        &if due {
                            "review-expired"
                        } else {
                            "review-superseded"
                        },
                    ],
                )
                .await?;
        }

        let answers_until = if let Some(admission) = &group {
            Some(
                admission
                    .reserve(
                        &transaction,
                        producer,
                        &request,
                        initiator
                            .as_ref()
                            .ok_or(ReviewRuntimeError::InitiatorRequired)?,
                        &digest,
                    )
                    .await?,
            )
        } else if let Some(proof) = &evidence {
            let check = required_answers::Evidence {
                policy: &policy,
                producer,
                independent: work_id.is_some(),
                subject: &request.subject,
                initiator: initiator
                    .as_ref()
                    .ok_or(ReviewRuntimeError::InitiatorRequired)?,
                filing_time: FilingTime::submitted(&request)?,
                display: &proof.display,
                answers: &proof.answers,
            };
            Some(check.verify(&transaction).await?)
        } else {
            None
        };
        let answer_current = policy.purpose == ReviewPurpose::Answer
            && required_answers::admit_question(&transaction, producer, &request).await?
            && work_id.is_some()
            && group.is_none()
            && formal.is_none();
        let request_id = Uuid::new_v4();
        touched_requests.push(request_id);
        // Start after any wait on the previous round, never at the producer's
        // first submission or the start of this transaction.
        let now = owner_time(&transaction).await?;
        if answers_until.is_some_and(|until| until <= now) {
            return Err(ReviewRuntimeError::Invalid);
        }
        let expires_at =
            expires_after_seconds.map(|seconds| now + TimeDelta::seconds(i64::from(seconds)));
        let first_submitted_at = first_submission(request.first_submitted_at, now);
        if (group.is_some() || formal.is_some()) && first_submitted_at != request.first_submitted_at
        {
            return Err(ReviewRuntimeError::Invalid);
        }
        let policy_json = serde_json::to_value(&policy)?;
        let (context_strategy, context) = match &request.context {
            registry_casework_core::ReviewContext::Submitted { snapshot } => (
                "submitted",
                formal
                    .as_ref()
                    .map_or(snapshot, |a| &a.snapshot.display)
                    .clone(),
            ),
            registry_casework_core::ReviewContext::CurrentSource { binding } => (
                "current-source",
                serde_json::to_value(binding).map_err(|_| ReviewRuntimeError::Invalid)?,
            ),
        };
        let initiator_issuer = initiator.as_ref().map(|person| person.issuer.as_str());
        let initiator_subject = initiator.as_ref().map(|person| person.subject.as_str());
        let completion_destination = producer
            .completion
            .as_ref()
            .map(|completion| completion.destination_id.as_str());
        let completion_recipient_binding = producer
            .completion
            .as_ref()
            .map(|completion| completion.recipient_binding.as_str());
        transaction
            .execute(
                "INSERT INTO casework_review_requests(
                    request_id,producer_id,producer_issuer,producer_subject,source_namespace,
                    subject_source,subject_type,subject_id,subject_version,subject_digest,
                    requester_reference,initiator_issuer,initiator_subject,context_strategy,
                    context,result_constraints,
                    policy_id,policy_version,policy_digest,policy_snapshot,submission_digest,
                    completion_destination,completion_recipient_binding,lifecycle,
                    active_stage_index,revision,created_at,updated_at,terminal_at,
                    result_available_until,accountability_retained_until,title,first_submitted_at,
                    work_procedure,work_step,work_round,expires_at,work_id,group_binding,return_binding,return_inputs,return_replaces,
                    answer_current)
                 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,
                        $19,$20,$21,$22,$23,'reviewing',$25,1,$24,$24,NULL,NULL,NULL,$26,$27,
                        $28,$29,$30,$31,$32,$33,$34,$35,$36,$37)",
                &[
                    &request_id,
                    &producer.id,
                    &actor.principal.issuer,
                    &actor.principal.subject,
                    &request.subject.source,
                    &request.subject.source,
                    &request.subject.subject_type,
                    &request.subject.id,
                    &request.subject.version,
                    &request.subject.digest.as_str(),
                    &request.requester_reference,
                    &initiator_issuer,
                    &initiator_subject,
                    &context_strategy,
                    &context,
                    &request.result_constraints,
                    &policy.identity.id,
                    &policy.identity.version,
                    &policy.identity.digest.as_str(),
                    &policy_json,
                    &digest.as_str(),
                    &completion_destination,
                    &completion_recipient_binding,
                    &now,
                    &i32::from(initial_stage),
                    &request.title,
                    &first_submitted_at,
                    &work_procedure,
                    &work_step,
                    &work_round,
                    &expires_at,
                    &work_id.unwrap_or(Uuid::nil()),
                    &group.as_ref().map(|g| g.sealed.binding.as_str()),
                    &formal.as_ref().map(|a| a.binding.as_str()),
                    &formal.as_ref().map(|a| a.inputs.as_str()),
                    &formal.as_ref().and_then(|a| a.replaces),
                    &answer_current,
                ],
            )
            .await?;
        if work_id.is_some() {
            let reserved=transaction.execute(
                "INSERT INTO casework_review_work_keys(key_digest,work_digest,return_case,return_round)
                 VALUES ($1,$2,$3,$4) ON CONFLICT DO NOTHING",
                &[&key.as_str(), &binding_digest,
                    &formal.as_ref().map(|a| a.case.as_str()),
                    &formal.as_ref().map(|_|work_round)],
            ).await?;
            if reserved != 1 {
                return Err(ReviewRuntimeError::SubmissionConflict);
            }
        }
        if let Some(predecessor) = previous {
            corrections::link(&transaction, request_id, predecessor).await?;
        }
        transaction
            .execute(
                "UPDATE casework_review_submission_reservations SET request_id=$1
                 WHERE binding_digest=$2",
                &[&request_id, &binding_digest],
            )
            .await?;
        let tasks = insert_stage_tasks(
            &transaction,
            &self.providers,
            self.current_configuration()?.page_deadline(),
            request_id,
            &policy,
            initial_stage,
            now,
        )
        .await?;
        if let Some((_, stage_id, (earlier_request_id, settling_stage_index))) = returning {
            transaction.execute(
                "INSERT INTO casework_review_history(event_id,request_id,kind,actor_ref,detail,occurred_at)
                 VALUES($1,$2,'review-resumed-at-stage',NULL,$3,$4)",
                &[&Uuid::new_v4(),&request_id,&json!({"stageId":stage_id}),&now],
            ).await?;
            transaction
                .execute(
                    "INSERT INTO casework_review_prior_stage_reviewers(
                        request_id,actor_issuer,actor_subject,stage_index)
                     SELECT $1::uuid,actor_issuer,actor_subject,min(stage_index) FROM (
                         SELECT actor_issuer,actor_subject,stage_index FROM casework_review_decisions
                         WHERE request_id=$2 AND stage_index<=$3
                         UNION ALL SELECT actor_issuer,actor_subject,stage_index
                         FROM casework_review_prior_stage_reviewers WHERE request_id=$2
                     ) earlier GROUP BY actor_issuer,actor_subject",
                    &[&request_id, &earlier_request_id, &settling_stage_index],
                )
                .await?;
            // Carry each approval of a stage below the returning stage. One
            // given on the earlier round names that round and its digest; one
            // the earlier round carried keeps the round and digest it was given
            // on. Every carried approval names the digest it is carried to.
            transaction
                .execute(
                    "INSERT INTO casework_review_carried_approvals(
                        request_id,stage_index,actor_issuer,actor_subject,
                        from_request_id,approved_digest,carried_digest)
                     SELECT $1::uuid,d.stage_index,d.actor_issuer,d.actor_subject,
                            d.request_id,r.subject_digest,$4
                     FROM casework_review_decisions d
                     JOIN casework_review_requests r ON r.request_id=d.request_id
                     WHERE d.request_id=$2 AND d.stage_index<$3 AND d.decision='approve'
                     UNION ALL
                     SELECT $1::uuid,c.stage_index,c.actor_issuer,c.actor_subject,
                            c.from_request_id,c.approved_digest,$4
                     FROM casework_review_carried_approvals c
                     WHERE c.request_id=$2 AND c.stage_index<$3",
                    &[
                        &request_id,
                        &earlier_request_id,
                        &settling_stage_index,
                        &request.subject.digest.as_str(),
                    ],
                )
                .await?;
        }
        insert_initial_review_clocks(
            &transaction,
            request_id,
            &request.subject,
            &policy.identity.id,
            &clocks,
            &tasks,
            now,
        )
        .await?;
        for (task_id, _) in &tasks {
            self.tell_task_change(&transaction, *task_id, None, None)
                .await?;
        }
        let completion = producer.completion.as_ref().map(|completion| {
            json!({
                "destinationId": completion.destination_id,
                "recipientBinding": completion.recipient_binding,
            })
        });
        // Keep the original instant with the retained evidence. The queue
        // column is bounded by receipt and has only PostgreSQL precision.
        let mut creation = json!({"completion": completion});
        if let Some(at) = request.first_submitted_at {
            if policy.purpose == ReviewPurpose::Answer
                || !policy.required_answers.is_empty()
                || policy
                    .office_controls()
                    .is_some_and(|office| office.corrections)
            {
                creation["producerFirstSubmittedAt"] = json!(at);
            }
        }
        transaction
            .execute(
                "INSERT INTO casework_review_history(event_id,request_id,task_id,kind,actor_ref,detail,occurred_at)
                 VALUES
                    ($1,$2,NULL,'review-created',NULL,$3,$5),
                    ($4,$2,NULL,'request-created',NULL,'{}'::jsonb,$5)",
                &[
                    &Uuid::new_v4(),
                    &request_id,
                    &creation,
                    &Uuid::new_v4(),
                    &now,
                ],
            )
            .await?;
        let accepted = ReviewRequestAccepted {
            request_id,
            subject: request.subject.clone(),
            policy: policy_binding(&policy),
            submission_digest: digest.clone(),
        };
        insert_review_idempotency(
            &transaction,
            request_id,
            actor,
            "review.create",
            &resource,
            idempotency_key,
            digest.as_str(),
            &serde_json::to_value(&accepted)?,
        )
        .await?;
        // Collect only event identities from this transaction, including any
        // superseded request. Source context and private history stay in storage.
        for event in transaction
            .query(
                "SELECT event_id,request_id,task_id,kind FROM casework_review_history
                 WHERE request_id=ANY($1) AND xmin=pg_current_xact_id()::xid ORDER BY event_id",
                &[&touched_requests],
            )
            .await?
        {
            let event_id: Uuid = event.get(0);
            let mut identifiers = json!({"reviewRequestId":event.get::<_,Uuid>(1)});
            if let Some(task_id) = event.get::<_, Option<Uuid>>(2) {
                identifiers["reviewTaskId"] = json!(task_id);
            }
            audit.record(
                event_id,
                crate::audit::request_record(
                    &event.get::<_, String>(3),
                    Some(actor),
                    &actor.profile_id,
                    identifiers,
                ),
            )?;
        }
        audit.commit(transaction).await?.settle(client).await?;
        Ok(ReviewCreateOutcome {
            producer_id: producer.id.clone(),
            accepted,
            recovered: false,
        })
    }

    async fn review_request(
        &self,
        producer: &registry_casework_core::ReviewProducerPolicy,
        request_id: Uuid,
        include_progress: bool,
    ) -> Result<ReviewRequestView, ReviewRuntimeError> {
        let client = self.client().await?;
        let record = load_request_client(&client, producer, request_id).await?;
        ensure_review_result_retained(&record)?;
        Ok(request_view(&record, include_progress))
    }

    async fn recheck_review_access(
        &self,
        actor: &ActorContext,
        request_id: Uuid,
    ) -> Result<(), ReviewRuntimeError> {
        self.review_request_for_reviewer_if_visible(actor, request_id)
            .await
            .map(|_| ())
    }

    async fn review_request_for_reviewer_if_visible(
        &self,
        actor: &ActorContext,
        request_id: Uuid,
    ) -> Result<ReviewRequestRecord, ReviewRuntimeError> {
        let client = self.client().await?;
        let record = load_request_by_id(&client, request_id, false).await?;
        ensure_review_reviewer_access(&client, &record, actor, None, false).await?;
        ensure_review_result_retained(&record)?;
        Ok(record)
    }

    async fn review_result(
        &self,
        producer: &registry_casework_core::ReviewProducerPolicy,
        request_id: Uuid,
    ) -> Result<ReviewResultRead, ReviewRuntimeError> {
        let mut client = self.client().await?;
        let transaction = client.transaction().await?;
        let record = load_request(&transaction, producer, request_id, true).await?;
        if record.lifecycle == ReviewRequestLifecycle::Reviewing {
            transaction.commit().await?;
            return Ok(ReviewResultRead::Pending);
        }
        if ensure_review_result_retained(&record).is_err() {
            transaction.commit().await?;
            return Ok(ReviewResultRead::Expired);
        }
        let result = load_result(&transaction, &record).await?;
        transaction.commit().await?;
        Ok(ReviewResultRead::Available(Box::new(result)))
    }

    async fn review_result_feed(
        &self,
        producer: &registry_casework_core::ReviewProducerPolicy,
        cursor: Option<Uuid>,
        limit: usize,
    ) -> Result<ReviewResultFeedPage, ReviewRuntimeError> {
        let client = self.client().await?;
        let position = if let Some(cursor) = cursor {
            client
                .query_opt(
                    "SELECT e.feed_position FROM casework_review_terminal_events e
                     JOIN casework_review_requests r USING(request_id)
                     WHERE e.producer_id=$1 AND r.producer_issuer=$2
                       AND r.producer_subject=$3 AND e.event_id=$4
                       AND r.source_namespace=ANY($5) AND r.policy_id=ANY($6)
                       AND e.retained_until>now()",
                    &[
                        &producer.id,
                        &producer.issuer,
                        &producer.subject,
                        &cursor,
                        &producer.source_namespaces,
                        &producer.review_policies,
                    ],
                )
                .await?
                .ok_or(ReviewRuntimeError::ResultExpired)?
                .get::<_, i64>(0)
        } else {
            0
        };
        let rows = client
            .query(
                "SELECT e.event_id,e.request_id,e.result_id,e.completed_at
                 FROM casework_review_terminal_events e
                 JOIN casework_review_requests r USING(request_id)
                 WHERE e.producer_id=$1 AND r.producer_issuer=$2
                   AND r.producer_subject=$3 AND e.retained_until>now()
                   AND e.feed_position>$4
                   AND r.source_namespace=ANY($5) AND r.policy_id=ANY($6)
                 ORDER BY e.feed_position LIMIT $7",
                &[
                    &producer.id,
                    &producer.issuer,
                    &producer.subject,
                    &position,
                    &producer.source_namespaces,
                    &producer.review_policies,
                    &i64::try_from(limit + 1).map_err(|_| ReviewRuntimeError::Invalid)?,
                ],
            )
            .await?;
        let next_cursor = (rows.len() > limit).then(|| rows[limit - 1].get::<_, Uuid>(0));
        let items = rows
            .into_iter()
            .take(limit)
            .map(|row| ReviewResultFeedEntry {
                event_id: row.get(0),
                request_id: row.get(1),
                result_id: row.get(2),
                completed_at: row.get(3),
            })
            .collect();
        Ok(ReviewResultFeedPage { items, next_cursor })
    }

    async fn cancel_review(
        &self,
        producer: &registry_casework_core::ReviewProducerPolicy,
        actor: &ActorContext,
        request_id: Uuid,
        request: ReviewCancelRequest,
        idempotency_key: &str,
    ) -> Result<TimedReviewCancelResponse, ReviewRuntimeError> {
        let mut audit = self
            .begin_audit(crate::audit::request_record(
                "review-cancelled",
                Some(actor),
                &actor.profile_id,
                json!({}),
            ))
            .await?;
        let mut client = self.client().await?;
        let transaction = client.transaction().await?;
        let record = load_request(&transaction, producer, request_id, true).await?;
        let resource = format!("review-request:{request_id}");
        let request_hash = review_request_hash(&request)?;
        if let Some(response) = review_idempotent_response(
            &transaction,
            actor,
            "review.cancel",
            &resource,
            idempotency_key,
            &request_hash,
        )
        .await?
        {
            audit.record_outcome(crate::audit::AuditOutcome::Replayed);
            audit.commit(transaction).await?.settle(client).await?;
            return serde_json::from_value(response).map_err(ReviewRuntimeError::from);
        }
        if record.subject != request.subject {
            return Err(ReviewRuntimeError::NotFound);
        }
        let response =
            settle_withdrawal(&transaction, &record, actor, &request.reason, &mut audit).await?;
        insert_review_idempotency(
            &transaction,
            request_id,
            actor,
            "review.cancel",
            &resource,
            idempotency_key,
            &request_hash,
            &serde_json::to_value(&response)?,
        )
        .await?;
        audit.commit(transaction).await?.settle(client).await?;
        Ok(response)
    }

    async fn claim_review_task(
        &self,
        actor: &ActorContext,
        task_id: Uuid,
        expected_revision: i64,
        idempotency_key: &str,
    ) -> Result<ReviewTask, ReviewRuntimeError> {
        let mut audit = self
            .begin_audit(crate::audit::request_record(
                "task-claimed",
                Some(actor),
                &actor.profile_id,
                json!({}),
            ))
            .await?;
        let mut client = self.client().await?;
        let transaction = client.transaction().await?;
        let request_id = transaction
            .query_opt(
                "SELECT request_id FROM casework_review_tasks WHERE task_id=$1",
                &[&task_id],
            )
            .await?
            .ok_or(ReviewRuntimeError::NotFound)?
            .get::<_, Uuid>(0);
        let record = load_request_by_id(&transaction, request_id, true).await?;
        let resource = format!("review-task:{task_id}");
        let request_hash = review_request_hash(&(expected_revision, "claim"))?;
        ensure_review_mutation_actor_authorized(&transaction, &record, actor, task_id).await?;
        if let Some(response) = review_idempotent_response(
            &transaction,
            actor,
            "review.task.claim",
            &resource,
            idempotency_key,
            &request_hash,
        )
        .await?
        {
            audit.record_outcome(crate::audit::AuditOutcome::Replayed);
            audit.commit(transaction).await?.settle(client).await?;
            let mut task = replayed_task(response, &record)?;
            task.held_by_caller = review_task_held_by(&task.state, &actor.principal);
            return Ok(task);
        }
        if record.lifecycle != ReviewRequestLifecycle::Reviewing {
            return Err(ReviewRuntimeError::NotFound);
        }
        let row = transaction
            .query_opt(
                "SELECT stage_index,stage_id,queue_id,state,holder_issuer,holder_subject,revision
                 FROM casework_review_tasks WHERE task_id=$1 AND request_id=$2 FOR UPDATE",
                &[&task_id, &request_id],
            )
            .await?
            .ok_or(ReviewRuntimeError::NotFound)?;
        let revision = row.get::<_, i64>(6);
        if revision != expected_revision {
            return Err(ReviewRuntimeError::RevisionConflict);
        }
        let stage_index =
            u16::try_from(row.get::<_, i32>(0)).map_err(|_| ReviewRuntimeError::Corrupt)?;
        if record.active_stage != Some(stage_index) {
            return Err(ReviewRuntimeError::NotFound);
        }
        record.ensure_continues(&self.current_configuration()?)?;
        let stage = record
            .policy
            .closure()?
            .stages
            .get(usize::from(stage_index))
            .ok_or(ReviewRuntimeError::Corrupt)?;
        if !stage.deciding_profiles.contains(&actor.profile_id) {
            return Err(ReviewRuntimeError::Forbidden(FailedCheck::AccessProfile));
        }
        ensure_actor_serves_review_queue(&transaction, actor, &row.get::<_, String>(2)).await?;
        if stage.exclude_initiator && record.initiator.as_ref() == Some(&actor.principal) {
            return Err(ReviewRuntimeError::InitiatorExcluded);
        }
        if let Some(previous) = transaction
            .query_opt(
                "SELECT stage_index FROM casework_review_decisions
                 WHERE request_id=$1 AND actor_issuer=$2 AND actor_subject=$3
                   AND (stage_index=$4 OR ($5 AND stage_index<$4))
                 UNION ALL SELECT -1 FROM casework_review_prior_stage_reviewers
                 WHERE $5 AND request_id=$1 AND actor_issuer=$2 AND actor_subject=$3 AND stage_index<$4
                 ORDER BY 1 DESC LIMIT 1",
                &[
                    &request_id,
                    &actor.principal.issuer,
                    &actor.principal.subject,
                    &i32::from(stage_index),
                    &stage.exclude_previous_stage_reviewers,
                ],
            )
            .await?
        {
            return Err(if previous.get::<_, i32>(0) == i32::from(stage_index) {
                ReviewRuntimeError::DistinctApproverRequired
            } else {
                ReviewRuntimeError::Forbidden(FailedCheck::SeparationOfDuties)
            });
        }
        let now = owner_time(&transaction).await?;
        if record.is_due(now) {
            expire_review(&transaction, &record, now, &mut audit).await?;
            audit.commit(transaction).await?.settle(client).await?;
            return Err(ReviewRuntimeError::NotFound);
        }
        if !active_review_absences(&transaction, &actor.principal, now)
            .await?
            .is_empty()
        {
            return Err(ReviewRuntimeError::Forbidden(FailedCheck::Operation));
        }
        let state: String = row.get(3);
        let held_by_caller = state == "claimed"
            && row.get::<_, Option<String>>(4).as_deref() == Some(actor.principal.issuer.as_str())
            && row.get::<_, Option<String>>(5).as_deref() == Some(actor.principal.subject.as_str());
        let staffing_diagnostic = review_task_staffing_shortfalls(
            &transaction,
            &self.current_configuration()?,
            &[task_id],
        )
        .await?
        .get(&task_id)
        .copied()
        .ok_or(ReviewRuntimeError::Corrupt)?
        .then_some("insufficient-distinct-approvers");
        if state == "open" || held_by_caller {
            // A retried claim by the current holder under a fresh idempotency
            // key (a client that lost its first response) is still a real
            // transition: every successful claim advances the revision by
            // exactly one, the invariant the maintained client enforces on
            // the response. The claimant becomes the assignment owner, so any
            // assigner recorded by an earlier nomination is cleared rather
            // than left attributing the self-claim to a supervisor.
            transaction
                .execute(
                    "UPDATE casework_review_tasks
                     SET state='claimed',holder_issuer=$2,holder_subject=$3,
                         assignment_kind='claim',assignment_owner_issuer=$2,
                         assignment_owner_subject=$3,assigned_by_issuer=NULL,
                         assigned_by_subject=NULL,assignment_absence_ids='{}',
                         staffing_diagnostic=$5,revision=revision+1,updated_at=$4
                     WHERE task_id=$1",
                    &[
                        &task_id,
                        &actor.principal.issuer,
                        &actor.principal.subject,
                        &now,
                        &staffing_diagnostic,
                    ],
                )
                .await
                .map_err(map_reviewer_conflict)?;
        } else if state == "claimed" {
            return Err(ReviewRuntimeError::TaskNotHeld);
        } else {
            return Err(ReviewRuntimeError::NotFound);
        }
        let metadata = transaction
            .query_one(
                "SELECT deadline_at,created_at,staffing_diagnostic,state,ask_marker FROM casework_review_tasks WHERE task_id=$1",
                &[&task_id],
            )
            .await?;
        let task = ReviewTask {
            subject: record.subject.clone(),
            requester_reference: record.requester_reference.clone(),
            title: record.title.clone(),
            received_at: record.created_at,
            first_submitted_at: record.first_submitted_at,
            deadline_at: metadata.get(0),
            created_at: metadata.get(1),
            display_reference: None,
            task_id,
            request_id,
            stage_index,
            stage_id: row.get(1),
            queue: row.get(2),
            revision: revision + 1,
            eligible_profiles: stage.deciding_profiles.clone(),
            held_by_caller: true,
            state: ReviewTaskState::Held {
                holder: actor.principal.clone(),
            },
            staffing_diagnostic: staffing_diagnostic_from_row(&metadata)?,
            decided_by_caller: None,
            decision_receipt: None,
            marker: task_marker(metadata.get::<_, Option<String>>(4))?,
            unread_messages: None,
        };
        let claim_event_id = Uuid::new_v4();
        {
            let actor_ref = actor_reference(&actor.principal);
            transaction
                .execute(
                    "INSERT INTO casework_review_history(
                        event_id,request_id,task_id,kind,actor_ref,detail,occurred_at)
                     VALUES($1,$2,$3,'task-claimed',$4,$5,$6)",
                    &[
                        &claim_event_id,
                        &request_id,
                        &task_id,
                        &actor_ref,
                        &json!({
                            "assignmentKind": "claim",
                            "targetRef": &actor_ref,
                            "staffingBlocked": false,
                        }),
                        &now,
                    ],
                )
                .await?;
        }
        // The claim is audited like every other mutation once the transaction
        // commits. The record stays minimal: review history is erased at result
        // expiry, so only who took responsibility survives in the audit
        // journal.
        audit.record(
            claim_event_id,
            json!({
                "event": "casework.task-claimed",
                "eventId": claim_event_id,
                "reviewRequestId": request_id,
                "reviewTaskId": task_id,
                "actor": {
                    "issuer": actor.principal.issuer,
                    "subject": actor.principal.subject,
                },
                "profileId": actor.profile_id,
            }),
        )?;
        insert_review_idempotency(
            &transaction,
            request_id,
            actor,
            "review.task.claim",
            &resource,
            idempotency_key,
            &request_hash,
            &serde_json::to_value(&task)?,
        )
        .await?;
        audit.commit(transaction).await?.settle(client).await?;
        Ok(task)
    }

    #[allow(clippy::too_many_arguments)]
    async fn assign_review_task(
        &self,
        actor: &ActorContext,
        task_id: Uuid,
        expected_revision: i64,
        target: &IssuerPrincipal,
        reason: Option<&str>,
        delegate: bool,
        membership_kinds: &[String],
        idempotency_key: &str,
    ) -> Result<ReviewTask, ReviewRuntimeError> {
        if reason.is_some_and(|value| {
            value.is_empty() || value.len() > 2_000 || value.chars().any(char::is_control)
        }) {
            return Err(ReviewRuntimeError::Invalid);
        }
        let mut audit = self
            .begin_audit(crate::audit::request_record(
                if delegate {
                    "task-delegated"
                } else {
                    "task-assigned"
                },
                Some(actor),
                &actor.profile_id,
                json!({}),
            ))
            .await?;
        let mut client = self.client().await?;
        let transaction = client.transaction().await?;
        let request_id = transaction
            .query_opt(
                "SELECT request_id FROM casework_review_tasks WHERE task_id=$1",
                &[&task_id],
            )
            .await?
            .ok_or(ReviewRuntimeError::NotFound)?
            .get::<_, Uuid>(0);
        let record = load_request_by_id(&transaction, request_id, true).await?;
        let task_queue = transaction
            .query_opt(
                "SELECT queue_id FROM casework_review_tasks
                 WHERE task_id=$1 AND request_id=$2",
                &[&task_id, &request_id],
            )
            .await?
            .ok_or(ReviewRuntimeError::NotFound)?
            .get::<_, String>(0);
        let operation = if delegate {
            "review.task.delegate"
        } else {
            "review.task.assign"
        };
        let resource = format!("review-task:{task_id}");
        let request_hash = review_request_hash(&(
            expected_revision,
            target,
            reason,
            delegate,
            membership_kinds,
        ))?;
        if delegate {
            ensure_review_mutation_actor_authorized(&transaction, &record, actor, task_id).await?;
        } else {
            if actor.role != CaseworkActsAs::Supervisor {
                return Err(ReviewRuntimeError::Forbidden(FailedCheck::Operation));
            }
            ensure_actor_serves_review_queue(&transaction, actor, &task_queue).await?;
        }
        if let Some(response) = review_idempotent_response(
            &transaction,
            actor,
            operation,
            &resource,
            idempotency_key,
            &request_hash,
        )
        .await?
        {
            audit.record_outcome(crate::audit::AuditOutcome::Replayed);
            audit.commit(transaction).await?.settle(client).await?;
            let mut task = replayed_task(response, &record)?;
            task.held_by_caller = review_task_held_by(&task.state, &actor.principal);
            return Ok(task);
        }
        if record.lifecycle != ReviewRequestLifecycle::Reviewing {
            return Err(ReviewRuntimeError::NotFound);
        }
        let row = transaction
            .query_opt(
                "SELECT stage_index,stage_id,queue_id,state,holder_issuer,holder_subject,revision
                 FROM casework_review_tasks WHERE task_id=$1 AND request_id=$2 FOR UPDATE",
                &[&task_id, &request_id],
            )
            .await?
            .ok_or(ReviewRuntimeError::NotFound)?;
        let stage_index =
            u16::try_from(row.get::<_, i32>(0)).map_err(|_| ReviewRuntimeError::Corrupt)?;
        if record.active_stage != Some(stage_index)
            || row.get::<_, i64>(6) != expected_revision
            || !matches!(row.get::<_, String>(3).as_str(), "open" | "claimed")
        {
            return Err(ReviewRuntimeError::RevisionConflict);
        }
        record.ensure_continues(&self.current_configuration()?)?;
        let stage = record
            .policy
            .closure()?
            .stages
            .get(usize::from(stage_index))
            .ok_or(ReviewRuntimeError::Corrupt)?;
        if delegate && !stage.deciding_profiles.contains(&actor.profile_id) {
            return Err(ReviewRuntimeError::Forbidden(FailedCheck::AccessProfile));
        }
        if !delegate && actor.role != CaseworkActsAs::Supervisor {
            return Err(ReviewRuntimeError::Forbidden(FailedCheck::Operation));
        }
        let holder = match (
            row.get::<_, Option<String>>(4),
            row.get::<_, Option<String>>(5),
        ) {
            (Some(issuer), Some(subject)) => Some(IssuerPrincipal { issuer, subject }),
            (None, None) => None,
            _ => return Err(ReviewRuntimeError::Corrupt),
        };
        let queue = row.get::<_, String>(2);
        if delegate {
            if holder.as_ref() != Some(&actor.principal) {
                return Err(ReviewRuntimeError::Forbidden(FailedCheck::Ownership));
            }
            ensure_actor_serves_review_queue(&transaction, actor, &queue).await?;
        } else if transaction
            .query_opt(
                "SELECT 1 FROM casework_queue_service q
                 JOIN casework_memberships m ON m.team_id=q.team_id
                 WHERE q.queue_id=$1 AND m.issuer=$2 AND m.subject=$3
                   AND m.membership_kind='supervisor' FOR KEY SHARE OF q,m",
                &[&queue, &actor.principal.issuer, &actor.principal.subject],
            )
            .await?
            .is_none()
        {
            return Err(ReviewRuntimeError::Forbidden(FailedCheck::Operation));
        }
        ensure_review_identity_eligible(
            &transaction,
            &record,
            stage,
            stage_index,
            target,
            &queue,
            membership_kinds,
        )
        .await?;
        let now = owner_time(&transaction).await?;
        if record.is_due(now) {
            expire_review(&transaction, &record, now, &mut audit).await?;
            audit.commit(transaction).await?.settle(client).await?;
            return Err(ReviewRuntimeError::NotFound);
        }
        let absences = active_review_absences(&transaction, target, now).await?;
        let cover = resolve_absence_cover(target, now, &absences)
            .map_err(|_| ReviewRuntimeError::Corrupt)?;
        let effective = cover.person;
        let eligible = ensure_review_identity_eligible(
            &transaction,
            &record,
            stage,
            stage_index,
            &effective,
            &queue,
            membership_kinds,
        )
        .await
        .is_ok();
        let assignment_kind = if cover.absence_ids.is_empty() {
            if delegate {
                "delegation"
            } else {
                "nomination"
            }
        } else {
            "absence-cover"
        };
        let staffing_diagnostic = if !eligible {
            Some("no-cover-available")
        } else {
            review_task_staffing_shortfalls(
                &transaction,
                &self.current_configuration()?,
                &[task_id],
            )
            .await?
            .get(&task_id)
            .copied()
            .ok_or(ReviewRuntimeError::Corrupt)?
            .then_some("insufficient-distinct-approvers")
        };
        let next_revision = expected_revision + 1;
        let before = self.task_standing(&transaction, task_id).await?;
        transaction
            .execute(
                "UPDATE casework_review_tasks
                 SET state=$2,holder_issuer=$3,holder_subject=$4,assignment_kind=$5,
                     assignment_owner_issuer=$6,assignment_owner_subject=$7,
                     assigned_by_issuer=$8,assigned_by_subject=$9,assignment_absence_ids=$10,
                     staffing_diagnostic=$11,revision=$12,updated_at=$13
                 WHERE task_id=$1",
                &[
                    &task_id,
                    &if eligible { "claimed" } else { "open" },
                    &eligible.then_some(&effective.issuer),
                    &eligible.then_some(&effective.subject),
                    &eligible.then_some(assignment_kind),
                    &target.issuer,
                    &target.subject,
                    &actor.principal.issuer,
                    &actor.principal.subject,
                    &cover.absence_ids,
                    &staffing_diagnostic,
                    &next_revision,
                    &now,
                ],
            )
            .await
            .map_err(map_reviewer_conflict)?;
        self.tell_task_change(&transaction, task_id, before, Some(&actor.principal))
            .await?;
        let actor_ref = actor_reference(&actor.principal);
        let target_ref = actor_reference(target);
        let assignment_event_id = Uuid::new_v4();
        transaction
            .execute(
                "INSERT INTO casework_review_history(
                    event_id,request_id,task_id,kind,actor_ref,detail,occurred_at)
                 VALUES($1,$2,$3,$4,$5,$6,$7)",
                &[
                    &assignment_event_id,
                    &request_id,
                    &task_id,
                    &if delegate {
                        "task-delegated"
                    } else {
                        "task-assigned"
                    },
                    &actor_ref,
                    &json!({
                        "assignmentKind": assignment_kind,
                        "targetRef": target_ref,
                        "reason": reason,
                        "staffingBlocked": !eligible,
                    }),
                    &now,
                ],
            )
            .await?;
        // The ownership transfer is audited like every other mutation once
        // the transaction commits. The record stays minimal:
        // the private reason never leaves the review history row, and only who
        // transferred responsibility to whom survives result expiry.
        audit.record(
            assignment_event_id,
            json!({
                "event": if delegate {
                    "casework.task-delegated"
                } else {
                    "casework.task-assigned"
                },
                "eventId": assignment_event_id,
                "reviewRequestId": request_id,
                "reviewTaskId": task_id,
                "actor": {
                    "issuer": actor.principal.issuer,
                    "subject": actor.principal.subject,
                },
                "profileId": actor.profile_id,
                "target": {
                    "issuer": target.issuer,
                    "subject": target.subject,
                },
            }),
        )?;
        let metadata = transaction
            .query_one(
                "SELECT deadline_at,created_at,staffing_diagnostic,state,ask_marker FROM casework_review_tasks WHERE task_id=$1",
                &[&task_id],
            )
            .await?;
        let task = ReviewTask {
            subject: record.subject.clone(),
            requester_reference: record.requester_reference.clone(),
            title: record.title.clone(),
            received_at: record.created_at,
            first_submitted_at: record.first_submitted_at,
            deadline_at: metadata.get(0),
            created_at: metadata.get(1),
            display_reference: None,
            task_id,
            request_id,
            stage_index,
            stage_id: row.get(1),
            queue,
            revision: next_revision,
            eligible_profiles: stage.deciding_profiles.clone(),
            held_by_caller: eligible && effective == actor.principal,
            state: if eligible {
                ReviewTaskState::Held { holder: effective }
            } else {
                ReviewTaskState::Open
            },
            staffing_diagnostic: staffing_diagnostic_from_row(&metadata)?,
            decided_by_caller: None,
            decision_receipt: None,
            marker: task_marker(metadata.get::<_, Option<String>>(4))?,
            unread_messages: None,
        };
        insert_review_idempotency(
            &transaction,
            request_id,
            actor,
            operation,
            &resource,
            idempotency_key,
            &request_hash,
            &serde_json::to_value(&task)?,
        )
        .await?;
        audit.commit(transaction).await?.settle(client).await?;
        Ok(task)
    }

    async fn review_task_draft(
        &self,
        actor: &ActorContext,
        task_id: Uuid,
    ) -> Result<Option<ReviewTaskDraft>, ReviewRuntimeError> {
        let client = self.client().await?;
        let request_id = client
            .query_opt(
                "SELECT request_id FROM casework_review_tasks WHERE task_id=$1",
                &[&task_id],
            )
            .await?
            .ok_or(ReviewRuntimeError::NotFound)?
            .get::<_, Uuid>(0);
        let record = load_request_by_id(&client, request_id, false).await?;
        ensure_review_result_retained(&record)?;
        ensure_review_reviewer_access(&client, &record, actor, Some(task_id), false).await?;
        let row = client
            .query_opt(
                "SELECT body,revision,updated_at FROM casework_review_task_drafts
                 WHERE task_id=$1 AND actor_issuer=$2 AND actor_subject=$3",
                &[&task_id, &actor.principal.issuer, &actor.principal.subject],
            )
            .await?;
        Ok(row.map(|row| ReviewTaskDraft {
            task_id,
            author: actor.principal.clone(),
            body: row.get(0),
            revision: row.get(1),
            updated_at: row.get(2),
        }))
    }

    async fn save_review_task_draft(
        &self,
        actor: &ActorContext,
        task_id: Uuid,
        expected_revision: i64,
        body: Value,
        idempotency_key: &str,
    ) -> Result<ReviewTaskDraft, ReviewRuntimeError> {
        if !registry_platform_canonical_json::canonicalize_json(&body)
            .is_ok_and(|canonical| canonical.len() <= MAXIMUM_REVIEW_DRAFT_BYTES)
        {
            return Err(ReviewRuntimeError::Invalid);
        }
        let now = Utc::now();
        let mut client = self.client().await?;
        let transaction = client.transaction().await?;
        let request_id = transaction
            .query_opt(
                "SELECT request_id FROM casework_review_tasks WHERE task_id=$1",
                &[&task_id],
            )
            .await?
            .ok_or(ReviewRuntimeError::NotFound)?
            .get::<_, Uuid>(0);
        let record = load_request_by_id(&transaction, request_id, true).await?;
        let row = transaction
            .query_opt(
                "SELECT request_id,state,holder_issuer,holder_subject,revision
                 FROM casework_review_tasks WHERE task_id=$1 FOR UPDATE",
                &[&task_id],
            )
            .await?
            .ok_or(ReviewRuntimeError::NotFound)?;
        ensure_review_reviewer_access(&transaction, &record, actor, Some(task_id), true).await?;
        let resource = format!("review-task:{task_id}");
        let request_hash = review_request_hash(&(expected_revision, &body))?;
        if let Some(response) = review_idempotent_response(
            &transaction,
            actor,
            "review.task.draft.save",
            &resource,
            idempotency_key,
            &request_hash,
        )
        .await?
        {
            transaction.commit().await?;
            return serde_json::from_value(response).map_err(ReviewRuntimeError::from);
        }
        if row.get::<_, String>(1) != "claimed"
            || row.get::<_, Option<String>>(2).as_deref() != Some(actor.principal.issuer.as_str())
            || row.get::<_, Option<String>>(3).as_deref() != Some(actor.principal.subject.as_str())
        {
            return Err(ReviewRuntimeError::TaskNotHeld);
        }
        if row.get::<_, i64>(4) != expected_revision {
            return Err(ReviewRuntimeError::RevisionConflict);
        }
        let draft_revision = transaction
            .query_opt(
                "SELECT revision FROM casework_review_task_drafts
                 WHERE task_id=$1 AND actor_issuer=$2 AND actor_subject=$3 FOR UPDATE",
                &[&task_id, &actor.principal.issuer, &actor.principal.subject],
            )
            .await?
            .map_or(1_i64, |row| row.get::<_, i64>(0) + 1);
        transaction
            .execute(
                "INSERT INTO casework_review_task_drafts(
                    task_id,actor_issuer,actor_subject,body,revision,updated_at)
                 VALUES($1,$2,$3,$4,$5,$6)
                 ON CONFLICT(task_id,actor_issuer,actor_subject) DO UPDATE SET body=EXCLUDED.body,
                    revision=EXCLUDED.revision,updated_at=EXCLUDED.updated_at",
                &[
                    &task_id,
                    &actor.principal.issuer,
                    &actor.principal.subject,
                    &body,
                    &draft_revision,
                    &now,
                ],
            )
            .await?;
        transaction
            .execute(
                "UPDATE casework_review_tasks SET revision=revision+1,updated_at=$2
                 WHERE task_id=$1",
                &[&task_id, &now],
            )
            .await?;
        let draft = ReviewTaskDraft {
            task_id,
            author: actor.principal.clone(),
            body,
            revision: draft_revision,
            updated_at: now,
        };
        transaction
            .execute(
                "INSERT INTO casework_review_history(
                    event_id,request_id,task_id,kind,actor_ref,detail,occurred_at)
                 VALUES($1,$2,$3,'task-draft-saved',$4,$5,$6)",
                &[
                    &Uuid::new_v4(),
                    &request_id,
                    &task_id,
                    &actor_reference(&actor.principal),
                    &json!({"draftRevision": draft_revision}),
                    &now,
                ],
            )
            .await?;
        insert_review_idempotency(
            &transaction,
            request_id,
            actor,
            "review.task.draft.save",
            &resource,
            idempotency_key,
            &request_hash,
            &serde_json::to_value(&draft)?,
        )
        .await?;
        transaction.commit().await?;
        Ok(draft)
    }

    async fn delete_review_task_draft(
        &self,
        actor: &ActorContext,
        task_id: Uuid,
        expected_revision: i64,
        idempotency_key: &str,
    ) -> Result<(), ReviewRuntimeError> {
        let now = Utc::now();
        let mut client = self.client().await?;
        let transaction = client.transaction().await?;
        let request_id = transaction
            .query_opt(
                "SELECT request_id FROM casework_review_tasks WHERE task_id=$1",
                &[&task_id],
            )
            .await?
            .ok_or(ReviewRuntimeError::NotFound)?
            .get::<_, Uuid>(0);
        let record = load_request_by_id(&transaction, request_id, true).await?;
        let row = transaction
            .query_opt(
                "SELECT request_id,state,holder_issuer,holder_subject,revision
                 FROM casework_review_tasks WHERE task_id=$1 FOR UPDATE",
                &[&task_id],
            )
            .await?
            .ok_or(ReviewRuntimeError::NotFound)?;
        ensure_review_reviewer_access(&transaction, &record, actor, Some(task_id), true).await?;
        let resource = format!("review-task:{task_id}");
        let request_hash = review_request_hash(&(expected_revision, "delete-draft"))?;
        if review_idempotent_response(
            &transaction,
            actor,
            "review.task.draft.delete",
            &resource,
            idempotency_key,
            &request_hash,
        )
        .await?
        .is_some()
        {
            transaction.commit().await?;
            return Ok(());
        }
        if row.get::<_, String>(1) != "claimed"
            || row.get::<_, Option<String>>(2).as_deref() != Some(actor.principal.issuer.as_str())
            || row.get::<_, Option<String>>(3).as_deref() != Some(actor.principal.subject.as_str())
        {
            return Err(ReviewRuntimeError::TaskNotHeld);
        }
        if row.get::<_, i64>(4) != expected_revision {
            return Err(ReviewRuntimeError::RevisionConflict);
        }
        if transaction
            .execute(
                "DELETE FROM casework_review_task_drafts
                 WHERE task_id=$1 AND actor_issuer=$2 AND actor_subject=$3",
                &[&task_id, &actor.principal.issuer, &actor.principal.subject],
            )
            .await?
            != 1
        {
            return Err(ReviewRuntimeError::NotFound);
        }
        transaction
            .execute(
                "UPDATE casework_review_tasks SET revision=revision+1,updated_at=$2
                 WHERE task_id=$1",
                &[&task_id, &now],
            )
            .await?;
        insert_review_idempotency(
            &transaction,
            request_id,
            actor,
            "review.task.draft.delete",
            &resource,
            idempotency_key,
            &request_hash,
            &Value::Null,
        )
        .await?;
        transaction.commit().await?;
        Ok(())
    }

    async fn review_history(
        &self,
        actor: &ActorContext,
        request_id: Uuid,
        requester: Option<&RequesterReader>,
        cursor: Option<Uuid>,
        limit: usize,
    ) -> Result<ReviewHistoryPage, ReviewRuntimeError> {
        let client = self.client().await?;
        let record = load_request_by_id(&client, request_id, false).await?;
        // Access is decided before the retention boundary: whether a settled
        // review's result window has closed is only for callers entitled to
        // the review to learn.
        match requester {
            Some(RequesterReader::Producer(producer)) => {
                ensure_review_producer_access(&record, producer)?;
            }
            Some(RequesterReader::Initiator(producers)) => {
                ensure_review_initiator_access(&record, producers, actor)?;
                if !self
                    .current_configuration()?
                    .initiator_claim_unchanged(&record.policy, &record.producer_id)
                {
                    return Err(ReviewRuntimeError::NotFound);
                }
            }
            None => ensure_review_reviewer_access(&client, &record, actor, None, false).await?,
        }
        ensure_review_result_retained(&record)?;
        if limit == 0 || limit > 100 {
            return Err(ReviewRuntimeError::Invalid);
        }
        let cursor_anchor = if let Some(cursor) = cursor {
            Some(
                client
                    .query_opt(
                        "SELECT occurred_at,event_id FROM casework_review_history
                         WHERE request_id=$1 AND event_id=$2 AND (
                            NOT $3 OR kind IN ('request-created','stage-advanced','review-settled','review-cancelled')
                            OR (kind='note' AND detail->>'audience'='requester')
                         )",
                        &[&request_id, &cursor, &requester.is_some()],
                    )
                    .await?
                    .map(|row| (row.get::<_, DateTime<Utc>>(0), row.get::<_, Uuid>(1)))
                    .ok_or(ReviewRuntimeError::ResultExpired)?,
            )
        } else {
            None
        };
        let cursor_occurred_at = cursor_anchor.as_ref().map(|anchor| anchor.0);
        let cursor_event_id = cursor_anchor.as_ref().map(|anchor| anchor.1);
        let query_limit = i64::try_from(limit + 1).map_err(|_| ReviewRuntimeError::Invalid)?;
        let rows = client
            .query(
                "SELECT event_id,request_id,task_id,kind,actor_ref,
                        CASE WHEN kind='review-created' THEN detail - 'producerFirstSubmittedAt'
                             ELSE detail END AS detail,occurred_at
                 FROM casework_review_history
                 WHERE request_id=$1 AND (
                    NOT $2 OR kind IN ('request-created','stage-advanced','review-settled','review-cancelled')
                    OR (kind='note' AND detail->>'audience'='requester')
                 )
                 AND ($3::timestamptz IS NULL OR (occurred_at,event_id)>($3,$4))
                 ORDER BY occurred_at,event_id LIMIT $5",
                &[
                    &request_id,
                    &requester.is_some(),
                    &cursor_occurred_at,
                    &cursor_event_id,
                    &query_limit,
                ],
            )
            .await?;
        let mut items = rows
            .into_iter()
            .map(|row| ReviewHistoryEntry {
                event_id: row.get(0),
                request_id: row.get(1),
                task_id: row.get(2),
                kind: row.get(3),
                actor_ref: row.get(4),
                detail: row.get(5),
                occurred_at: row.get(6),
            })
            .collect::<Vec<_>>();
        let next_cursor = (items.len() > limit).then(|| items[limit - 1].event_id);
        items.truncate(limit);
        Ok(ReviewHistoryPage { items, next_cursor })
    }

    async fn enrich_advisory_history(
        &self,
        actor: &ActorContext,
        history: &mut ReviewHistoryPage,
    ) -> Result<(), ReviewRuntimeError> {
        let accountability_events = history
            .items
            .iter()
            .filter(|entry| {
                entry.kind == "review-decided" && entry.detail["advisory"] == Value::Bool(true)
            })
            .map(|entry| {
                entry.detail["accountabilityEventId"]
                    .as_str()
                    .ok_or(ReviewRuntimeError::Corrupt)
                    .and_then(|value| {
                        Uuid::parse_str(value).map_err(|_| ReviewRuntimeError::Corrupt)
                    })
            })
            .collect::<Result<Vec<_>, _>>()?;
        if accountability_events.is_empty() {
            return Ok(());
        }

        let request_id = history
            .items
            .first()
            .map(|entry| entry.request_id)
            .ok_or(ReviewRuntimeError::Corrupt)?;
        if history
            .items
            .iter()
            .any(|entry| entry.request_id != request_id)
        {
            return Err(ReviewRuntimeError::Corrupt);
        }
        let mut client = self.client().await?;
        let transaction = client.transaction().await?;
        let record = load_request_by_id(&transaction, request_id, false).await?;
        let Some(active_stage_index) = record.active_stage else {
            return Ok(());
        };
        if record.lifecycle != ReviewRequestLifecycle::Reviewing || active_stage_index == 0 {
            return Ok(());
        }
        // The earlier reasons help someone decide, which nobody can do under a
        // policy this release cannot run.
        let Some(policy) = record.policy.readable() else {
            return Ok(());
        };
        let active_stage = policy
            .stages
            .get(usize::from(active_stage_index))
            .ok_or(ReviewRuntimeError::Corrupt)?;
        if !active_stage.deciding_profiles.contains(&actor.profile_id) {
            return Ok(());
        }
        if active_stage.exclude_initiator && record.initiator.as_ref() == Some(&actor.principal) {
            return Ok(());
        }
        if active_stage.exclude_previous_stage_reviewers
            && transaction
                .query_opt(
                    "SELECT 1 FROM casework_review_decisions
                     WHERE request_id=$1 AND actor_issuer=$2 AND actor_subject=$3
                       AND stage_index<$4
                     UNION ALL SELECT 1 FROM casework_review_prior_stage_reviewers
                     WHERE request_id=$1 AND actor_issuer=$2 AND actor_subject=$3 AND stage_index<$4
                     LIMIT 1",
                    &[
                        &request_id,
                        &actor.principal.issuer,
                        &actor.principal.subject,
                        &i32::from(active_stage_index),
                    ],
                )
                .await?
                .is_some()
        {
            return Ok(());
        }
        match ensure_review_stage_queue_access(
            &transaction,
            record.request_id,
            actor,
            &[i32::from(active_stage_index)],
            None,
            true,
        )
        .await
        {
            Ok(()) => {}
            Err(
                ReviewRuntimeError::Forbidden(_)
                | ReviewRuntimeError::NotFound
                | ReviewRuntimeError::SourceConcealed,
            ) => return Ok(()),
            Err(error) => return Err(error),
        }

        let mut audit = self
            .begin_audit(crate::audit::request_record(
                "review-accountability-read",
                Some(actor),
                &actor.profile_id,
                json!({"reviewRequestId": request_id}),
            ))
            .await?;
        let rows = transaction
            .query(
                "SELECT a.event_id,a.outcome,a.private_reason
                   FROM casework_review_accountability a
                   JOIN casework_review_tasks t ON t.task_id=a.task_id
                   JOIN casework_review_requests r ON r.request_id=a.request_id
                  WHERE a.event_id=ANY($1) AND a.request_id=$2
                    AND (r.lifecycle='reviewing' OR a.retained_until>now())
                    AND t.stage_index<$3
                    AND COALESCE(
                        r.policy_snapshot->'stages'->t.stage_index->>'negativeDecisions',
                        'settle')='advise'",
                &[
                    &accountability_events,
                    &request_id,
                    &i32::from(active_stage_index),
                ],
            )
            .await?;
        if rows.is_empty() {
            audit.record_outcome(crate::audit::AuditOutcome::Unchanged);
        }
        for row in rows {
            let accountability_event_id = row.get::<_, Uuid>(0);
            let accountability_event_id_text = accountability_event_id.to_string();
            let entry = history
                .items
                .iter_mut()
                .find(|entry| {
                    entry.detail["accountabilityEventId"].as_str()
                        == Some(accountability_event_id_text.as_str())
                })
                .ok_or(ReviewRuntimeError::Corrupt)?;
            entry.detail["outcome"] = Value::String(
                row.get::<_, Option<String>>(1)
                    .ok_or(ReviewRuntimeError::Corrupt)?,
            );
            if let Some(private_reason) = row.get::<_, Option<String>>(2) {
                entry.detail["privateReason"] = Value::String(private_reason);
            }
            let read_event_id = Uuid::new_v4();
            audit.record(
                read_event_id,
                json!({
                    "event": "casework.review-accountability-read",
                    "eventId": read_event_id,
                    "accountabilityEventId": accountability_event_id,
                    "actor": {
                        "issuer": actor.principal.issuer,
                        "subject": actor.principal.subject,
                    },
                    "profileId": actor.profile_id,
                }),
            )?;
        }
        audit.commit(transaction).await?.settle(client).await?;
        Ok(())
    }

    async fn review_clocks(
        &self,
        actor: &ActorContext,
        request_id: Uuid,
        producer: Option<&registry_casework_core::ReviewProducerPolicy>,
    ) -> Result<Vec<ReviewClockOccurrence>, ReviewRuntimeError> {
        let client = self.client().await?;
        let record = load_request_by_id(&client, request_id, false).await?;
        // Access before retention, as in review_history: the expiry of a
        // result window must not be disclosed to callers outside the review.
        if let Some(producer) = producer {
            ensure_review_producer_access(&record, producer)?;
        } else {
            ensure_review_reviewer_access(&client, &record, actor, None, false).await?;
        }
        ensure_review_result_retained(&record)?;
        client
            .query(
                "SELECT o.clock_occurrence_id,o.clock_id,o.request_id,o.scope,o.subject_source,
                        o.subject_type,o.subject_id,o.task_id,t.stage_id,o.state,
                        o.policy_digest,o.anchor_at,o.due_at,o.at_risk_at,o.completed_at
                 FROM casework_review_clock_occurrences o
                 LEFT JOIN casework_review_tasks t ON t.task_id=o.task_id
                 WHERE o.request_id=$1 ORDER BY o.clock_id,o.scope,o.clock_occurrence_id",
                &[&request_id],
            )
            .await?
            .into_iter()
            .map(|row| review_clock_from_row(&row))
            .collect()
    }

    async fn review_accountability(
        &self,
        actor: &ActorContext,
        event_id: Uuid,
    ) -> Result<ReviewAccountabilityRecord, ReviewRuntimeError> {
        let mut audit = self
            .begin_audit(crate::audit::request_record(
                "review-accountability-read",
                Some(actor),
                &actor.profile_id,
                json!({"accountabilityEventId": event_id}),
            ))
            .await?;
        let mut client = self.client().await?;
        let transaction = client.transaction().await?;
        let row = transaction
            .query_opt(
                "SELECT a.event_id,a.request_id,a.task_id,a.actor_ref,a.actor_issuer,
                        a.actor_subject,a.profile_id,a.decision,a.private_reason,a.result_digest,
                        a.occurred_at,a.retained_until,a.outcome,r.policy_snapshot
                 FROM casework_review_accountability a
                 JOIN casework_queue_service q ON q.queue_id=a.queue_id
                 JOIN casework_memberships m ON m.team_id=q.team_id
                 JOIN casework_review_requests r ON r.request_id=a.request_id
                 WHERE a.event_id=$1 AND m.issuer=$2 AND m.subject=$3
                   AND m.membership_kind='supervisor'
                   AND (r.lifecycle='reviewing' OR a.retained_until>now())
                 FOR KEY SHARE OF q,m",
                &[&event_id, &actor.principal.issuer, &actor.principal.subject],
            )
            .await?
            .ok_or(ReviewRuntimeError::NotFound)?;
        let decision: String = row.get(7);
        let outcome: Option<String> = row.get(12);
        let policy = PolicyDocument::new(row.get(13));
        let decision_receipt = if decision == "approve" || outcome.is_some() {
            Some(review_decision_receipt(
                &policy,
                &decision,
                outcome,
                row.get(10),
            )?)
        } else {
            None
        };
        let record = ReviewAccountabilityRecord {
            event_id: row.get(0),
            request_id: row.get(1),
            task_id: row.get(2),
            actor_ref: row.get(3),
            actor: IssuerPrincipal {
                issuer: row.get(4),
                subject: row.get(5),
            },
            profile_id: row.get(6),
            decision,
            decision_receipt,
            private_reason: row.get(8),
            result_digest: row.get(9),
            occurred_at: row.get(10),
            retained_until: row.get(11),
        };
        let read_event_id = Uuid::new_v4();
        audit.record(
            read_event_id,
            json!({
                "event": "casework.review-accountability-read",
                "eventId": read_event_id,
                "accountabilityEventId": record.event_id,
                "actor": {
                    "issuer": actor.principal.issuer,
                    "subject": actor.principal.subject,
                },
                "profileId": actor.profile_id,
            }),
        )?;
        audit.commit(transaction).await?.settle(client).await?;
        Ok(record)
    }

    async fn add_review_note(
        &self,
        actor: &ActorContext,
        request_id: Uuid,
        producer: Option<&registry_casework_core::ReviewProducerPolicy>,
        request: ReviewNoteRequest,
        idempotency_key: &str,
    ) -> Result<ReviewHistoryEntry, ReviewRuntimeError> {
        let mut audit = self
            .begin_audit(crate::audit::request_record(
                "review-note-added",
                Some(actor),
                &actor.profile_id,
                json!({"reviewRequestId": request_id}),
            ))
            .await?;
        if request.note.trim().is_empty()
            || request.note.len() > 2_000
            || request.note.chars().any(char::is_control)
        {
            return Err(ReviewRuntimeError::Invalid);
        }
        let mut client = self.client().await?;
        let transaction = client.transaction().await?;
        let record = load_request_by_id(&transaction, request_id, true).await?;
        if let Some(producer) = producer {
            ensure_review_producer_access(&record, producer)?;
        } else {
            ensure_review_reviewer_access(&transaction, &record, actor, None, true).await?;
        }
        let now = Utc::now();
        if record
            .result_available_until
            .is_some_and(|available_until| available_until <= now)
        {
            return Err(ReviewRuntimeError::ResultExpired);
        }
        let resource = format!("review-request:{request_id}");
        let request_hash = review_request_hash(&request)?;
        if let Some(response) = review_idempotent_response(
            &transaction,
            actor,
            "review.note.add",
            &resource,
            idempotency_key,
            &request_hash,
        )
        .await?
        {
            audit.record_outcome(crate::audit::AuditOutcome::Replayed);
            audit.commit(transaction).await?.settle(client).await?;
            return serde_json::from_value(response).map_err(ReviewRuntimeError::from);
        }
        let entry = ReviewHistoryEntry {
            event_id: Uuid::new_v4(),
            request_id,
            task_id: None,
            kind: "note".to_owned(),
            actor_ref: Some(actor_reference(&actor.principal)),
            detail: json!({
                "audience": match request.audience {
                    ReviewHistoryAudience::Reviewers => "reviewers",
                    ReviewHistoryAudience::Requester => "requester",
                },
                "note": request.note,
            }),
            occurred_at: now,
        };
        transaction
            .execute(
                "INSERT INTO casework_review_history(
                    event_id,request_id,task_id,kind,actor_ref,detail,occurred_at)
                 VALUES($1,$2,NULL,$3,$4,$5,$6)",
                &[
                    &entry.event_id,
                    &request_id,
                    &entry.kind,
                    &entry.actor_ref,
                    &entry.detail,
                    &now,
                ],
            )
            .await?;
        insert_review_idempotency(
            &transaction,
            request_id,
            actor,
            "review.note.add",
            &resource,
            idempotency_key,
            &request_hash,
            &serde_json::to_value(&entry)?,
        )
        .await?;
        // The note's text and audience stay in the review history; the audit
        // record names only who added a note and which history event it is.
        audit.record(
            entry.event_id,
            json!({
                "event": "casework.review-note-added",
                "eventId": entry.event_id,
                "actor": {
                    "issuer": actor.principal.issuer,
                    "subject": actor.principal.subject,
                },
                "profileId": actor.profile_id,
            }),
        )?;
        audit.commit(transaction).await?.settle(client).await?;
        Ok(entry)
    }

    async fn release_review_task(
        &self,
        actor: &ActorContext,
        task_id: Uuid,
        expected_revision: i64,
        idempotency_key: &str,
    ) -> Result<ReviewTask, ReviewRuntimeError> {
        let now = Utc::now();
        let mut audit = self
            .begin_audit(crate::audit::request_record(
                "task-released",
                Some(actor),
                &actor.profile_id,
                json!({}),
            ))
            .await?;
        let mut client = self.client().await?;
        let transaction = client.transaction().await?;
        let row = transaction
            .query_opt(
                "SELECT t.request_id,t.stage_index,t.stage_id,t.queue_id,t.state,
                        t.holder_issuer,t.holder_subject,t.revision,r.lifecycle
                 FROM casework_review_tasks t
                 JOIN casework_review_requests r ON r.request_id=t.request_id
                 WHERE t.task_id=$1 FOR UPDATE OF r,t",
                &[&task_id],
            )
            .await?
            .ok_or(ReviewRuntimeError::NotFound)?;
        let request_id = row.get::<_, Uuid>(0);
        let record = load_request_by_id(&transaction, request_id, true).await?;
        ensure_review_mutation_actor_authorized(&transaction, &record, actor, task_id).await?;
        let resource = format!("review-task:{task_id}");
        let request_hash = review_request_hash(&(expected_revision, "release"))?;
        if let Some(response) = review_idempotent_response(
            &transaction,
            actor,
            "review.task.release",
            &resource,
            idempotency_key,
            &request_hash,
        )
        .await?
        {
            audit.record_outcome(crate::audit::AuditOutcome::Replayed);
            audit.commit(transaction).await?.settle(client).await?;
            return replayed_task(response, &record);
        }
        if row.get::<_, String>(8) != "reviewing" || row.get::<_, i64>(7) != expected_revision {
            return Err(ReviewRuntimeError::RevisionConflict);
        }
        if row.get::<_, String>(4) != "claimed"
            || row.get::<_, Option<String>>(5).as_deref() != Some(actor.principal.issuer.as_str())
            || row.get::<_, Option<String>>(6).as_deref() != Some(actor.principal.subject.as_str())
        {
            return Err(ReviewRuntimeError::TaskNotHeld);
        }
        let stage_index =
            u16::try_from(row.get::<_, i32>(1)).map_err(|_| ReviewRuntimeError::Corrupt)?;
        let before = self.task_standing(&transaction, task_id).await?;
        transaction
            .execute(
                "UPDATE casework_review_tasks
                 SET state='open',holder_issuer=NULL,holder_subject=NULL,assignment_kind=NULL,
                     assignment_owner_issuer=NULL,assignment_owner_subject=NULL,
                     assigned_by_issuer=NULL,assigned_by_subject=NULL,
                     assignment_absence_ids='{}',staffing_diagnostic=NULL,
                     revision=revision+1,updated_at=$2 WHERE task_id=$1",
                &[&task_id, &now],
            )
            .await?;
        self.tell_task_change(&transaction, task_id, before, Some(&actor.principal))
            .await?;
        let metadata = transaction
            .query_one(
                "SELECT deadline_at,created_at,staffing_diagnostic,state,ask_marker FROM casework_review_tasks WHERE task_id=$1",
                &[&task_id],
            )
            .await?;
        let task = ReviewTask {
            subject: record.subject.clone(),
            requester_reference: record.requester_reference.clone(),
            title: record.title.clone(),
            received_at: record.created_at,
            first_submitted_at: record.first_submitted_at,
            deadline_at: metadata.get(0),
            created_at: metadata.get(1),
            display_reference: None,
            task_id,
            request_id,
            stage_index,
            stage_id: row.get(2),
            queue: row.get(3),
            revision: expected_revision + 1,
            eligible_profiles: record.policy.document.deciding_profiles(stage_index),
            held_by_caller: false,
            state: ReviewTaskState::Open,
            staffing_diagnostic: staffing_diagnostic_from_row(&metadata)?,
            decided_by_caller: None,
            decision_receipt: None,
            marker: task_marker(metadata.get::<_, Option<String>>(4))?,
            unread_messages: None,
        };
        let actor_ref = actor_reference(&actor.principal);
        let release_event_id = Uuid::new_v4();
        transaction
            .execute(
                "INSERT INTO casework_review_history(
                    event_id,request_id,task_id,kind,actor_ref,detail,occurred_at)
                 VALUES($1,$2,$3,'task-released',$4,$5,$6)",
                &[
                    &release_event_id,
                    &request_id,
                    &task_id,
                    &actor_ref,
                    &json!({
                        "assignmentKind": "release",
                        "previousHolderRef": &actor_ref,
                    }),
                    &now,
                ],
            )
            .await?;
        // The release is audited like every other mutation once the
        // transaction commits. The record stays minimal: only
        // who gave up responsibility survives result expiry.
        audit.record(
            release_event_id,
            json!({
                "event": "casework.task-released",
                "eventId": release_event_id,
                "reviewRequestId": request_id,
                "reviewTaskId": task_id,
                "actor": {
                    "issuer": actor.principal.issuer,
                    "subject": actor.principal.subject,
                },
                "profileId": actor.profile_id,
            }),
        )?;
        insert_review_idempotency(
            &transaction,
            request_id,
            actor,
            "review.task.release",
            &resource,
            idempotency_key,
            &request_hash,
            &serde_json::to_value(&task)?,
        )
        .await?;
        audit.commit(transaction).await?.settle(client).await?;
        Ok(task)
    }

    #[allow(clippy::too_many_arguments)]
    async fn decide_review_task(
        &self,
        actor: &ActorContext,
        task_id: Uuid,
        decision_kind: DecisionKind,
        file: files::NamedFile,
        group: Result<Option<ContentDigest>, ReviewRuntimeError>,
        expected_revision: i64,
        idempotency_key: &str,
    ) -> Result<ReviewTransition, ReviewRuntimeError> {
        let mut audit = self
            .begin_audit(crate::audit::request_record(
                "review-decided",
                Some(actor),
                &actor.profile_id,
                json!({}),
            ))
            .await?;
        let mut client = self.client().await?;
        let transaction = client.transaction().await?;
        let request_id = transaction
            .query_opt(
                "SELECT request_id FROM casework_review_tasks WHERE task_id=$1",
                &[&task_id],
            )
            .await?
            .ok_or(ReviewRuntimeError::NotFound)?
            .get::<_, Uuid>(0);
        let record = load_request_by_id(&transaction, request_id, true).await?;
        let resource = format!("review-task:{task_id}");
        let request_hash = review_request_hash(&(expected_revision, &decision_kind))?;
        ensure_review_mutation_actor_authorized(&transaction, &record, actor, task_id).await?;
        if let Some(response) = review_idempotent_response(
            &transaction,
            actor,
            "review.task.decide",
            &resource,
            idempotency_key,
            &request_hash,
        )
        .await?
        {
            audit.record_outcome(crate::audit::AuditOutcome::Replayed);
            audit.commit(transaction).await?.settle(client).await?;
            return serde_json::from_value(response).map_err(ReviewRuntimeError::from);
        }
        if record.lifecycle != ReviewRequestLifecycle::Reviewing {
            return Err(ReviewRuntimeError::NotFound);
        }
        let task_row = transaction
            .query_opt(
                "SELECT stage_index,stage_id,queue_id,state,holder_issuer,holder_subject,revision
                 FROM casework_review_tasks WHERE task_id=$1 AND request_id=$2 FOR UPDATE",
                &[&task_id, &request_id],
            )
            .await?
            .ok_or(ReviewRuntimeError::NotFound)?;
        if task_row.get::<_, i64>(6) != expected_revision {
            return Err(ReviewRuntimeError::RevisionConflict);
        }
        let stage_index =
            u16::try_from(task_row.get::<_, i32>(0)).map_err(|_| ReviewRuntimeError::Corrupt)?;
        let configuration = self.current_configuration()?;
        record.ensure_continues(&configuration)?;
        let policy = record.policy.closure()?;
        let stage = policy
            .stages
            .get(usize::from(stage_index))
            .ok_or(ReviewRuntimeError::Corrupt)?;
        ensure_actor_serves_review_queue(&transaction, actor, &task_row.get::<_, String>(2))
            .await?;
        let metadata = transaction
            .query_one(
                "SELECT deadline_at,created_at,staffing_diagnostic,state,ask_marker FROM casework_review_tasks WHERE task_id=$1",
                &[&task_id],
            )
            .await?;
        let state = review_task_state(
            &task_row.get::<_, String>(3),
            task_row.get(4),
            task_row.get(5),
        )?;
        let task = ReviewTask {
            subject: record.subject.clone(),
            requester_reference: record.requester_reference.clone(),
            title: record.title.clone(),
            received_at: record.created_at,
            first_submitted_at: record.first_submitted_at,
            deadline_at: metadata.get(0),
            created_at: metadata.get(1),
            display_reference: None,
            task_id,
            request_id,
            stage_index,
            stage_id: task_row.get(1),
            queue: task_row.get(2),
            revision: expected_revision,
            eligible_profiles: stage.deciding_profiles.clone(),
            held_by_caller: review_task_held_by(&state, &actor.principal),
            state,
            staffing_diagnostic: staffing_diagnostic_from_row(&metadata)?,
            decided_by_caller: None,
            decision_receipt: None,
            marker: task_marker(metadata.get::<_, Option<String>>(4))?,
            unread_messages: None,
        };
        check_task_holder(&task.state, &actor.principal).map_err(map_review_decision_error)?;
        if matches!(
            &decision_kind,
            DecisionKind::Approve { .. } | DecisionKind::ApproveForm { .. }
        ) && stage
            .asks
            .is_some_and(|asks| asks.require_answer_before_approval)
            && matches!(
                task.marker,
                Some(ReviewTaskMarker::Waiting | ReviewTaskMarker::Expired)
            )
        {
            return Err(ReviewRuntimeError::ReviewAskAnswerRequired);
        }
        if matches!(
            decision_kind,
            DecisionKind::Approve { .. }
                | DecisionKind::ApproveForm { .. }
                | DecisionKind::Answer { .. }
        ) {
            followups::ensure_answered(&transaction, policy, request_id, None).await?;
        }
        let mut progress = ReviewProgress::new(
            request_id,
            record.initiator.clone(),
            record.result_constraints.clone(),
            policy,
        )
        .map_err(|_| ReviewRuntimeError::Corrupt)?;
        progress.active_stage = record.active_stage.ok_or(ReviewRuntimeError::Corrupt)?;
        progress.decisions = load_decisions(&transaction, request_id).await?;
        progress.prior_stage_reviewers =
            load_prior_stage_reviewers(&transaction, request_id).await?;
        let decision = Decision {
            task_id,
            request_id,
            stage_id: task.stage_id.clone(),
            reviewer: actor.principal.clone(),
            profile_id: actor.profile_id.clone(),
            decision: decision_kind,
        };
        let transition = record_review_decision(policy, &mut progress, &task, decision.clone())
            .map_err(map_review_decision_error)?;
        if matches!(
            decision.decision,
            DecisionKind::Reject { .. } | DecisionKind::ChangesRequested { .. }
        ) && !matches!(transition, ReviewTransition::Settled { .. })
        {
            // Advice closes this task, or the whole stage at its threshold.
            // A required reply can only be given on its original open task.
            let only_task =
                matches!(transition, ReviewTransition::Recorded { .. }).then_some(task_id);
            followups::ensure_answered(&transaction, policy, request_id, only_task).await?;
        }
        let (decision_name, outcome, result, reason, public_reason) =
            decision_columns(&decision.decision);
        files::ensure_named_file(
            &transaction,
            &record,
            task_id,
            result.as_ref(),
            matches!(decision.decision, DecisionKind::ApproveForm { .. }),
            file,
        )
        .await?;
        let validity = if record.return_binding.is_some() {
            formal_return::before_signature(
                &transaction,
                &configuration,
                &record,
                &decision.decision,
                group,
            )
            .await
        } else if record.group.is_some()
            && matches!(
                decision.decision,
                DecisionKind::Answer { .. }
                    | DecisionKind::Approve { .. }
                    | DecisionKind::ApproveForm { .. }
            )
        {
            group::before_signature(&transaction, configuration.project, &record, group).await
        } else if matches!(
            decision.decision,
            DecisionKind::Approve { .. } | DecisionKind::ApproveForm { .. }
        ) && !policy.required_answers.is_empty()
        {
            required_answers::before_approval(&transaction, configuration.project, &record, policy)
                .await
        } else {
            Ok(DateTime::<Utc>::MAX_UTC)
        };
        let now = owner_time(&transaction).await?;
        if record.is_due(now) {
            expire_review(&transaction, &record, now, &mut audit).await?;
            audit.commit(transaction).await?.settle(client).await?;
            return Err(ReviewRuntimeError::NotFound);
        }
        // A deadline wins even when the prerequisite evidence was lost.
        match validity {
            Ok(until) if until > now => {}
            Err(ReviewRuntimeError::Invalid) if record.return_binding.is_some() => {
                return Err(ReviewRuntimeError::Blocked(
                    "the submitted filing can no longer be verified".into(),
                ));
            }
            Ok(_) | Err(ReviewRuntimeError::Invalid) => {
                return Err(ReviewRuntimeError::Blocked(
                    "a required answer is no longer available for approval".into(),
                ));
            }
            Err(error) => return Err(error),
        }
        let decision_id = Uuid::new_v4();
        transaction
            .execute(
                "INSERT INTO casework_review_decisions(
                    decision_id,request_id,task_id,stage_index,actor_issuer,actor_subject,
                    profile_id,decision,outcome,result,approval_form,private_reason,public_reason,decided_at)
                 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,
                    CASE WHEN $8='approve' THEN NULL ELSE $10::jsonb END,
                    CASE WHEN $8='approve' THEN $10::jsonb END,$11,$12,$13)",
                &[
                    &decision_id,
                    &request_id,
                    &task_id,
                    &i32::from(stage_index),
                    &actor.principal.issuer,
                    &actor.principal.subject,
                    &actor.profile_id,
                    &decision_name,
                    &outcome,
                    &result,
                    &reason,
                    &public_reason,
                    &now,
                ],
            )
            .await
            .map_err(map_reviewer_conflict)?;
        transaction
            .execute(
                "UPDATE casework_review_tasks
                 SET state='decided',ask_marker=NULL,staffing_diagnostic=NULL,settled_at=$2,revision=revision+1,updated_at=$2
                 WHERE task_id=$1",
                &[&task_id, &now],
            )
            .await?;
        close_open_asks(&transaction, &record, Some(task_id), now).await?;
        let actor_ref = actor_reference(&actor.principal);
        let result_digest = result
            .as_ref()
            .map(registry_platform_canonical_json::canonicalize_json)
            .transpose()
            .map_err(|_| ReviewRuntimeError::Invalid)?
            .map(|bytes| ContentDigest::for_bytes(&bytes).to_string());
        let accountability_until =
            now + TimeDelta::days(i64::from(policy.retention.accountability_retention_days));
        let accountability_event_id = Uuid::new_v4();
        transaction
            .execute(
                "INSERT INTO casework_review_accountability(
                    event_id,request_id,task_id,queue_id,actor_ref,actor_issuer,actor_subject,
                    profile_id,decision,private_reason,result_digest,occurred_at,retained_until,outcome)
                 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)",
                &[
                    &accountability_event_id,
                    &request_id,
                    &task_id,
                    &task.queue,
                    &actor_ref,
                    &actor.principal.issuer,
                    &actor.principal.subject,
                    &actor.profile_id,
                    &decision_name,
                    &reason,
                    &result_digest,
                    &now,
                    &accountability_until,
                    &outcome,
                ],
            )
            .await?;
        match &transition {
            ReviewTransition::Recorded { .. } => {
                transaction
                    .execute(
                        "UPDATE casework_review_requests SET revision=revision+1,updated_at=$2
                         WHERE request_id=$1",
                        &[&request_id, &now],
                    )
                    .await?;
            }
            ReviewTransition::StageAdvanced { .. } => {
                transaction
                    .execute(
                        "UPDATE casework_review_tasks
                         SET state='closed',ask_marker=NULL,staffing_diagnostic=NULL,settled_at=COALESCE(settled_at,$3),updated_at=$3,
                             revision=revision+1
                         WHERE request_id=$1 AND stage_index=$2 AND state IN ('open','claimed')",
                        &[&request_id, &i32::from(stage_index), &now],
                    )
                    .await?;
                transaction
                    .execute(
                        "UPDATE casework_review_clock_occurrences
                         SET state='completed',completed_at=$3,next_action_at=NULL,updated_at=$3
                         WHERE request_id=$1 AND task_id IN (
                             SELECT task_id FROM casework_review_tasks
                             WHERE request_id=$1 AND stage_index=$2
                         ) AND scope='activity' AND state NOT IN ('completed','cancelled')",
                        &[&request_id, &i32::from(stage_index), &now],
                    )
                    .await?;
                let next_stage = progress.active_stage;
                let tasks = insert_stage_tasks(
                    &transaction,
                    &self.providers,
                    configuration.page_deadline(),
                    request_id,
                    policy,
                    next_stage,
                    now,
                )
                .await?;
                insert_advanced_review_activity_clocks(
                    &transaction,
                    request_id,
                    &record.subject,
                    &policy.clocks,
                    &tasks,
                    now,
                )
                .await?;
                transaction
                    .execute(
                        "UPDATE casework_review_requests
                         SET active_stage_index=$2,revision=revision+1,updated_at=$3
                         WHERE request_id=$1",
                        &[&request_id, &i32::from(next_stage), &now],
                    )
                    .await?;
                transaction
                    .execute(
                        "INSERT INTO casework_review_history(
                            event_id,request_id,task_id,kind,actor_ref,detail,occurred_at)
                         VALUES($1,$2,NULL,'stage-advanced',NULL,$3,$4)",
                        &[
                            &Uuid::new_v4(),
                            &request_id,
                            &json!({"stageIndex": next_stage}),
                            &now,
                        ],
                    )
                    .await?;
                for (task_id, _) in &tasks {
                    self.tell_task_change(&transaction, *task_id, None, None)
                        .await?;
                }
            }
            ReviewTransition::Settled { settlement } => {
                let (status, outcome, public_reason, result) = settlement_columns(settlement);
                settle_review(
                    &transaction,
                    &record,
                    status,
                    outcome,
                    public_reason,
                    result,
                    now,
                )
                .await?;
            }
        }
        let decision_event_id = Uuid::new_v4();
        let mut decision_history_detail = json!({
            "decision": decision_name,
            "transition": transition_kind(&transition),
            "accountabilityEventId": accountability_event_id,
        });
        if stage.negative_decisions == registry_casework_core::ReviewNegativeDecisionMode::Advise {
            decision_history_detail["advisory"] = json!(true);
        }
        transaction
            .execute(
                "INSERT INTO casework_review_history(event_id,request_id,task_id,kind,actor_ref,detail,occurred_at)
                 VALUES($1,$2,$3,'review-decided',$4,$5,$6)",
                &[
                    &decision_event_id,
                    &request_id,
                    &task_id,
                    &actor_ref,
                    &decision_history_detail,
                    &now,
                ],
            )
            .await?;
        // The decision is the strongest accountability event this service
        // emits, so it is audited like every other mutation once the
        // transaction commits. The record stays minimal: the
        // private reason and the structured result never leave the
        // protected accountability row. The public reason is released only
        // with the producer's ReviewResult, so the journal records that one
        // was given and never its text.
        audit.record(
            decision_event_id,
            json!({
                "event": "casework.review-decided",
                "eventId": decision_event_id,
                "reviewRequestId": request_id,
                "reviewTaskId": task_id,
                "actor": {
                    "issuer": actor.principal.issuer,
                    "subject": actor.principal.subject,
                },
                "profileId": actor.profile_id,
                "decision": decision_name,
                "transition": transition_kind(&transition),
                "accountabilityEventId": accountability_event_id,
                "publicReasonGiven": public_reason.is_some(),
            }),
        )?;
        insert_review_idempotency(
            &transaction,
            request_id,
            actor,
            "review.task.decide",
            &resource,
            idempotency_key,
            &request_hash,
            &serde_json::to_value(&transition)?,
        )
        .await?;
        ask_clocks::audit_events(&transaction, request_id, &mut audit).await?;
        audit.commit(transaction).await?.settle(client).await?;
        Ok(transition)
    }
}

async fn insert_stage_tasks(
    tx: &Transaction<'_>,
    providers: &std::collections::BTreeMap<String, std::sync::Arc<dyn ReviewContextProvider>>,
    page_deadline: Duration,
    request_id: Uuid,
    policy: &ReviewPolicyClosure,
    stage_index: u16,
    now: DateTime<Utc>,
) -> Result<Vec<(Uuid, String)>, ReviewRuntimeError> {
    let stage = policy
        .stages
        .get(usize::from(stage_index))
        .ok_or(ReviewRuntimeError::Corrupt)?;
    let record = load_request_by_id(tx, request_id, false).await?;
    let rules = policy
        .routing
        .iter()
        .filter(|rule| rule.when.stage.as_ref().is_none_or(|id| id == &stage.id))
        .cloned()
        .collect::<Vec<_>>();
    let fields = rules
        .iter()
        .flat_map(|rule| rule.when.fields.keys().cloned())
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>();
    let mut tasks = Vec::new();
    for slot in 0..stage.required_approvals {
        let task_id = Uuid::new_v4();
        let values = if fields.is_empty() {
            std::collections::BTreeMap::new()
        } else {
            match (&policy.context, record.context.as_ref()) {
                (ReviewContextPolicy::Submitted, Some(ReviewContext::Submitted { snapshot })) => {
                    fields
                        .iter()
                        .filter_map(|field| {
                            snapshot
                                .get(field)
                                .cloned()
                                .map(|value| (field.clone(), value))
                        })
                        .collect()
                }
                (
                    ReviewContextPolicy::CurrentSource { provider, contract },
                    Some(ReviewContext::CurrentSource { .. }),
                ) => {
                    let provider = providers
                        .get(provider)
                        .ok_or(ReviewRuntimeError::SourceUnavailable)?;
                    let expected = ServiceContextRequest {
                        identity: ReviewContextIdentity {
                            subject: record.subject.clone(),
                            contract: contract.clone(),
                        },
                        request_id,
                        task_id,
                        task_revision: 1,
                        policy: policy_binding(policy),
                        purpose: "review-task-routing".to_owned(),
                        fields: fields.clone(),
                    };
                    let observed =
                        tokio::time::timeout(page_deadline, provider.routing_context(&expected))
                            .await
                            .map_err(|_| ReviewRuntimeError::SourceUnavailable)?
                            .map_err(map_review_source_error)?;
                    observed.check(&expected).map_err(map_review_source_error)?;
                    if !observed.reviewable {
                        return Err(ReviewRuntimeError::Forbidden(FailedCheck::SourceAuthority));
                    }
                    observed.fields
                }
                _ => return Err(ReviewRuntimeError::Corrupt),
            }
        };
        let metadata = RoutingSourceMetadata {
            stages: policy.stages.iter().map(|s| s.id.clone()).collect(),
            fields: fields
                .iter()
                .map(|field| {
                    Ok(RoutingFieldDescriptor {
                        field: field.clone(),
                        api_name: field.clone(),
                        schema: policy
                            .display_schema
                            .get("properties")
                            .and_then(|props| props.get(field))
                            .cloned()
                            .ok_or(ReviewRuntimeError::Corrupt)?,
                    })
                })
                .collect::<Result<Vec<_>, ReviewRuntimeError>>()?,
        };
        let routing = evaluate_routing(
            &stage.queue,
            &fields,
            &rules,
            &metadata,
            &RoutingContext {
                stage: Some(stage.id.clone()),
                fields: values,
            },
        )
        .map_err(|_| ReviewRuntimeError::SourceInvalid)?;
        let controls = policy.formal_return();
        let queue = controls
            .as_ref()
            .and_then(|f| f.escalation_queue(record.work_round))
            .unwrap_or(&routing.queue);
        tx.execute("INSERT INTO casework_review_tasks(task_id,request_id,stage_index,stage_id,slot,queue_id,state,revision,created_at,updated_at,waiting_since) VALUES($1,$2,$3,$4,$5,$6,'open',1,$7,$7,$8)",&[&task_id,&request_id,&i32::from(stage_index),&stage.id,&i32::from(slot),&queue,&now,&record.first_submitted_at.unwrap_or(record.created_at)]).await?;
        tasks.push((task_id, stage.id.clone()));
    }
    Ok(tasks)
}

/// The clock a review clock occurrence stored when it started.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ReviewClockDefinition {
    clock: ClockPolicy,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    calendar: Option<CalendarPolicy>,
}

fn next_review_clock_action(
    reminders: &[ReminderOccurrence],
    steps: &[StepOccurrence],
    completed: &std::collections::BTreeSet<(String, String)>,
) -> Option<DateTime<Utc>> {
    reminders
        .iter()
        .filter(|effect| !completed.contains(&("reminder".to_owned(), effect.id.clone())))
        .map(|effect| effect.at)
        .chain(
            steps
                .iter()
                .filter(|effect| !completed.contains(&("step".to_owned(), effect.id.clone())))
                .map(|effect| effect.at),
        )
        .min()
}

// Inserts a fresh subject-scope clock occurrence, anchored at `now` with a
// full deadline computed from the current policy. Shared by the
// no-prior-occurrence path and the path that erases an occurrence bound to a
// round already past its result_available_until, so both start the new
// subject clock the same way.
#[allow(clippy::too_many_arguments)]
async fn insert_fresh_subject_clock_occurrence(
    transaction: &Transaction<'_>,
    request_id: Uuid,
    subject: &SubjectBinding,
    correlation_key: &str,
    clock_id: &str,
    digest: &str,
    document: &serde_json::Value,
    now: DateTime<Utc>,
    due_at: DateTime<Utc>,
) -> Result<(), ReviewRuntimeError> {
    transaction
        .execute(
            "INSERT INTO casework_review_clock_occurrences(
                clock_occurrence_id,clock_id,scope,correlation_key,
                subject_source,subject_type,subject_id,request_id,policy_digest,
                policy,state,anchor_at,due_at,created_at,updated_at)
             VALUES($1,$2,'subject',$3,$4,$5,$6,$7,$8,$9,'running',$10,$11,$10,$10)",
            &[
                &Uuid::new_v4(),
                &clock_id,
                &correlation_key,
                &subject.source,
                &subject.subject_type,
                &subject.id,
                &request_id,
                &digest,
                document,
                &now,
                &due_at,
            ],
        )
        .await?;
    Ok(())
}

async fn insert_initial_review_clocks(
    tx: &Transaction<'_>,
    request_id: Uuid,
    subject: &SubjectBinding,
    review_policy_id: &str,
    clocks: &[(ClockPolicy, Option<CalendarPolicy>)],
    tasks: &[(Uuid, String)],
    now: DateTime<Utc>,
) -> Result<(), ReviewRuntimeError> {
    for (clock, calendar) in clocks {
        let definition = ReviewClockDefinition {
            clock: clock.clone(),
            calendar: calendar.clone(),
        };
        match clock {
            ClockPolicy::Subject { after, .. } => {
                let seconds = after.seconds();
                let document = serde_json::to_value(&definition)?;
                let digest = review_request_hash(&document)?;
                let correlation = format!("review-policy:{review_policy_id}:{request_id}");
                insert_fresh_subject_clock_occurrence(
                    tx,
                    request_id,
                    subject,
                    &correlation,
                    clock.id(),
                    &digest,
                    &document,
                    now,
                    now + TimeDelta::seconds(seconds),
                )
                .await?;
            }
            ClockPolicy::Stage { .. } => {
                for (task_id, stage_id) in tasks {
                    insert_review_activity_clock(
                        tx,
                        request_id,
                        subject,
                        task_id,
                        stage_id,
                        &definition,
                        now,
                    )
                    .await?;
                }
            }
        }
    }
    refresh_review_deadlines(tx, request_id).await?;
    Ok(())
}

async fn insert_advanced_review_activity_clocks(
    transaction: &Transaction<'_>,
    request_id: Uuid,
    subject: &SubjectBinding,
    clock_ids: &[String],
    tasks: &[(Uuid, String)],
    now: DateTime<Utc>,
) -> Result<(), ReviewRuntimeError> {
    for clock_id in clock_ids {
        let Some(row) = transaction
            .query_opt(
                "SELECT policy FROM casework_review_clock_occurrences
                 WHERE subject_source=$1 AND subject_type=$2 AND subject_id=$3 AND clock_id=$4
                   AND request_id=$5
                 ORDER BY created_at LIMIT 1",
                &[
                    &subject.source,
                    &subject.subject_type,
                    &subject.id,
                    &clock_id,
                    &request_id,
                ],
            )
            .await?
        else {
            continue;
        };
        let definition: ReviewClockDefinition = serde_json::from_value(row.get(0))?;
        if !matches!(definition.clock, ClockPolicy::Stage { .. }) {
            continue;
        }
        for (task_id, stage_id) in tasks {
            insert_review_activity_clock(
                transaction,
                request_id,
                subject,
                task_id,
                stage_id,
                &definition,
                now,
            )
            .await?;
        }
    }
    refresh_review_deadlines(transaction, request_id).await?;
    Ok(())
}

async fn insert_review_activity_clock(
    transaction: &Transaction<'_>,
    request_id: Uuid,
    subject: &SubjectBinding,
    task_id: &Uuid,
    stage_id: &str,
    definition: &ReviewClockDefinition,
    now: DateTime<Utc>,
) -> Result<(), ReviewRuntimeError> {
    let document = serde_json::to_value(definition)?;
    let digest = review_request_hash(&document)?;
    let correlation = format!("{task_id}:{stage_id}");
    let (state, holiday_document, due_at, at_risk_at, reminders, steps, next_action_at) =
        if let Some(calendar) = definition.calendar.as_ref() {
            let holiday = transaction
                .query_opt(
                    "SELECT document FROM casework_holiday_sets WHERE holiday_set=$1
                 ORDER BY revision DESC LIMIT 1",
                    &[&calendar.holiday_set],
                )
                .await?;
            if let Some(holiday) = holiday {
                let holiday: HolidaySetDocument = serde_json::from_value(holiday.get(0))?;
                let evaluated = registry_casework_core::evaluate_stage_clock(
                    &definition.clock,
                    calendar,
                    &holiday,
                    now,
                )
                .map_err(|error| clock_evaluation_error(&definition.clock, error))?;
                let next_action_at = next_review_clock_action(
                    &evaluated.reminders,
                    &evaluated.steps,
                    &std::collections::BTreeSet::new(),
                );
                (
                    "running",
                    Some(holiday),
                    Some(evaluated.due_at),
                    evaluated.at_risk_at,
                    evaluated.reminders,
                    evaluated.steps,
                    next_action_at,
                )
            } else {
                (
                    "source-facts-missing",
                    None,
                    None,
                    None,
                    Vec::new(),
                    Vec::new(),
                    None,
                )
            }
        } else {
            return Err(ReviewRuntimeError::Corrupt);
        };
    transaction
        .execute(
            "INSERT INTO casework_review_clock_occurrences(
                clock_occurrence_id,clock_id,scope,correlation_key,subject_source,
                subject_type,subject_id,request_id,task_id,policy_digest,policy,state,
                anchor_at,due_at,at_risk_at,holiday_document,reminders,steps,next_action_at,
                created_at,updated_at)
             VALUES($1,$2,'activity',$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,
                    $18,$12,$12)
             ON CONFLICT DO NOTHING",
            &[
                &Uuid::new_v4(),
                &definition.clock.id(),
                &correlation,
                &subject.source,
                &subject.subject_type,
                &subject.id,
                &request_id,
                &task_id,
                &digest,
                &document,
                &state,
                &now,
                &due_at,
                &at_risk_at,
                &holiday_document
                    .as_ref()
                    .map(serde_json::to_value)
                    .transpose()?,
                &serde_json::to_value(&reminders)?,
                &serde_json::to_value(&steps)?,
                &next_action_at,
            ],
        )
        .await?;
    Ok(())
}

#[cfg(feature = "postgres-test")]
#[doc(hidden)]
impl PostgresStore {
    pub const REVIEW_TASK_SCAN_SQL_FOR_TEST: &'static str = Self::REVIEW_TASK_SCAN_SQL;

    /// Settle with a supplied application instant for clock-skew regressions.
    pub async fn settle_review_at_for_test(
        &self,
        request_id: Uuid,
        now: DateTime<Utc>,
    ) -> Result<TimedReviewResult, ReviewRuntimeError> {
        let mut client = self.client().await?;
        let transaction = client.transaction().await?;
        let record = load_request_by_id(&transaction, request_id, true).await?;
        let result = settle_review(
            &transaction,
            &record,
            ReviewResultStatus::Approved,
            Some("approved".into()),
            None,
            None,
            now,
        )
        .await?;
        transaction.commit().await?;
        Ok(result)
    }
}

/// The producer can withdraw open work only. The request lock determines
/// whether withdrawal, a decision or the owner's deadline wins.
async fn settle_withdrawal(
    transaction: &Transaction<'_>,
    record: &ReviewRequestRecord,
    actor: &ActorContext,
    reason: &str,
    audit: &mut crate::audit::AuditOperation,
) -> Result<TimedReviewCancelResponse, ReviewRuntimeError> {
    let request_id = record.request_id;
    let now = owner_time(transaction).await?;
    if record.lifecycle != ReviewRequestLifecycle::Reviewing || record.is_due(now) {
        let result = if record.lifecycle == ReviewRequestLifecycle::Reviewing {
            expire_review(transaction, record, now, audit).await?
        } else {
            ensure_review_result_retained(record)?;
            audit.record_outcome(crate::audit::AuditOutcome::Unchanged);
            load_result(transaction, record).await?
        };
        return Ok(ReviewCancelResponse::AlreadyTerminal { result });
    }
    let result = settle_review(
        transaction,
        record,
        ReviewResultStatus::Cancelled,
        None,
        None,
        None,
        now,
    )
    .await?;
    let cancel_event_id = Uuid::new_v4();
    transaction
        .execute(
            "INSERT INTO casework_review_history(event_id,request_id,task_id,kind,actor_ref,detail,occurred_at)
             VALUES($1,$2,NULL,'review-cancelled',NULL,$3,$4)",
            &[
                &cancel_event_id,
                &request_id,
                &json!({"reason": reason}),
                &now,
            ],
        )
        .await?;
    // The cancellation is audited like every other mutation once the
    // transaction commits. The record stays minimal: the private reason
    // never leaves the review history row.
    audit.record(
        cancel_event_id,
        json!({
            "event": "casework.review-cancelled",
            "eventId": cancel_event_id,
            "reviewRequestId": request_id,
            "actor": {
                "issuer": actor.principal.issuer,
                "subject": actor.principal.subject,
            },
            "profileId": actor.profile_id,
            "resultId": result.result_id,
        }),
    )?;
    ask_clocks::audit_events(transaction, request_id, audit).await?;
    Ok(ReviewCancelResponse::Cancelled { result })
}

async fn settle_review(
    transaction: &Transaction<'_>,
    record: &ReviewRequestRecord,
    status: impl Into<TimedReviewResultStatus>,
    outcome: Option<String>,
    public_reason: Option<String>,
    result: Option<Value>,
    now: DateTime<Utc>,
) -> Result<TimedReviewResult, ReviewRuntimeError> {
    transaction
        .query_one(
            "SELECT pg_advisory_xact_lock(hashtextextended($1,0))",
            &[&record.producer_id],
        )
        .await?;
    let result_id = Uuid::new_v4();
    let event_id = Uuid::new_v4();
    // Read from the stored document, so a review whose policy this release
    // cannot run still settles when it is cancelled.
    let (terminal_days, accountability_days) = record
        .policy
        .document
        .retention_days()
        .ok_or(ReviewRuntimeError::Corrupt)?;
    let available_until = now + TimeDelta::days(i64::from(terminal_days));
    let accountability_until = now + TimeDelta::days(i64::from(accountability_days));
    let retained_until = available_until;
    let status = status.into();
    let status_name = result_status_name(status);
    files::release_unnamed_files(transaction, record, result.as_ref()).await?;
    transaction
        .execute(
            "UPDATE casework_review_accountability
             SET retained_until=$2 WHERE request_id=$1",
            &[&record.request_id, &accountability_until],
        )
        .await?;
    transaction
        .execute(
            "UPDATE casework_review_submission_reservations
             SET retained_until=$2 WHERE request_id=$1",
            &[&record.request_id, &accountability_until],
        )
        .await?;
    transaction
        .execute(
            "INSERT INTO casework_review_results(
                result_id,request_id,status,outcome,public_reason,result,approval_form,completed_at,available_until)
             VALUES($1,$2,$3,$4,$5,
                CASE WHEN $3='approved' THEN NULL ELSE $6::jsonb END,
                CASE WHEN $3='approved' THEN $6::jsonb END,$7,$8)",
            &[
                &result_id,
                &record.request_id,
                &status_name,
                &outcome,
                &public_reason,
                &result,
                &now,
                &available_until,
            ],
        )
        .await?;
    transaction
        .execute(
            "INSERT INTO casework_review_terminal_events(
                event_id,request_id,result_id,producer_id,completed_at,retained_until)
             VALUES($1,$2,$3,$4,$5,$6)",
            &[
                &event_id,
                &record.request_id,
                &result_id,
                &record.producer_id,
                &now,
                &retained_until,
            ],
        )
        .await?;
    transaction
        .execute(
            "INSERT INTO casework_review_history(
                event_id,request_id,task_id,kind,actor_ref,detail,occurred_at)
             VALUES($1,$2,NULL,'review-settled',NULL,$3,$4)",
            &[
                &Uuid::new_v4(),
                &record.request_id,
                &json!({"status": status_name}),
                &now,
            ],
        )
        .await?;
    let completion = transaction
        .query_one(
            "SELECT completion_destination,completion_recipient_binding
             FROM casework_review_requests WHERE request_id=$1",
            &[&record.request_id],
        )
        .await?;
    let destination = completion.get::<_, Option<String>>(0);
    let recipient = completion.get::<_, Option<String>>(1);
    match (destination, recipient) {
        (Some(destination), Some(recipient)) => {
            transaction
                .execute(
                    "INSERT INTO casework_review_completion_outbox(
                    event_id,request_id,destination_id,recipient_binding,generation,state,
                    attempt,next_attempt_at,retained_until)
                 VALUES($1,$2,$3,$4,1,'pending',0,transaction_timestamp(),$5)",
                    &[
                        &event_id,
                        &record.request_id,
                        &destination,
                        &recipient,
                        &retained_until,
                    ],
                )
                .await?;
        }
        (None, None) => {}
        _ => return Err(ReviewRuntimeError::Corrupt),
    }
    transaction
        .execute(
            "UPDATE casework_review_tasks
             SET state='closed',ask_marker=NULL,staffing_diagnostic=NULL,settled_at=COALESCE(settled_at,$2),updated_at=$2,
                 revision=revision+1
             WHERE request_id=$1 AND state IN ('open','claimed')",
            &[&record.request_id, &now],
        )
        .await?;
    close_open_asks(transaction, record, None, now).await?;
    let lifecycle = result_status_name(status);
    transaction
        .execute(
            "UPDATE casework_review_requests
             SET lifecycle=$2,active_stage_index=NULL,revision=revision+1,updated_at=$3,
                 terminal_at=$3,result_available_until=$4,accountability_retained_until=$5
             WHERE request_id=$1 AND lifecycle='reviewing'",
            &[
                &record.request_id,
                &lifecycle,
                &now,
                &available_until,
                &accountability_until,
            ],
        )
        .await?;
    let clock_state = if matches!(
        status,
        TimedReviewResultStatus::Expired
            | TimedReviewResultStatus::Review(
                ReviewResultStatus::Cancelled | ReviewResultStatus::Superseded
            )
    ) {
        "cancelled"
    } else {
        "completed"
    };
    transaction.execute("UPDATE casework_review_clock_occurrences SET state=$2,completed_at=CASE WHEN $2='completed' THEN $3::timestamptz ELSE NULL END,next_action_at=NULL,updated_at=$3 WHERE request_id=$1 AND state NOT IN('completed','cancelled')",&[&record.request_id,&clock_state,&now]).await?;

    let response = TimedReviewResult {
        result_id,
        request_id: record.request_id,
        subject: record.subject.clone(),
        policy: record.policy.binding.clone(),
        submission_digest: record.submission_digest.clone(),
        status,
        outcome,
        public_reason,
        result,
        completed_at: now,
        available_until,
    };
    record.check_result(&response)?;
    Ok(response)
}

async fn load_request(
    transaction: &Transaction<'_>,
    producer: &registry_casework_core::ReviewProducerPolicy,
    request_id: Uuid,
    for_update: bool,
) -> Result<ReviewRequestRecord, ReviewRuntimeError> {
    let suffix = if for_update { " FOR UPDATE" } else { "" };
    let query = format!(
        "{}{}",
        request_query("producer_id=$1 AND request_id=$2"),
        suffix
    );
    let row = transaction
        .query_opt(&query, &[&producer.id, &request_id])
        .await?
        .ok_or(ReviewRuntimeError::NotFound)?;
    let record = request_from_row(&row)?;
    ensure_review_producer_access(&record, producer)?;
    Ok(record)
}

async fn load_request_by_id(
    transaction: &impl GenericClient,
    request_id: Uuid,
    for_update: bool,
) -> Result<ReviewRequestRecord, ReviewRuntimeError> {
    let suffix = if for_update { " FOR UPDATE" } else { "" };
    let query = format!("{}{}", request_query("request_id=$1"), suffix);
    let row = transaction
        .query_opt(&query, &[&request_id])
        .await?
        .ok_or(ReviewRuntimeError::NotFound)?;
    request_from_row(&row)
}

async fn load_request_client(
    client: &deadpool_postgres::Client,
    producer: &registry_casework_core::ReviewProducerPolicy,
    request_id: Uuid,
) -> Result<ReviewRequestRecord, ReviewRuntimeError> {
    let row = client
        .query_opt(
            &request_query("producer_id=$1 AND request_id=$2"),
            &[&producer.id, &request_id],
        )
        .await?
        .ok_or(ReviewRuntimeError::NotFound)?;
    let record = request_from_row(&row)?;
    ensure_review_producer_access(&record, producer)?;
    Ok(record)
}

#[derive(Clone, Copy)]
enum FilingTime {
    Producer(DateTime<Utc>),
    Legacy(DateTime<Utc>),
}

impl FilingTime {
    fn submitted(request: &ReviewCreateRequest) -> Result<Self, ReviewRuntimeError> {
        request
            .first_submitted_at
            .map(Self::Producer)
            .ok_or(ReviewRuntimeError::Invalid)
    }

    fn matches(self, other: Self) -> bool {
        match (self, other) {
            (Self::Producer(a), Self::Producer(b)) => a == b,
            (Self::Legacy(a), Self::Producer(b))
            | (Self::Producer(a), Self::Legacy(b))
            | (Self::Legacy(a), Self::Legacy(b)) => a.timestamp_micros() == b.timestamp_micros(),
        }
    }
}

impl ReviewRequestRecord {
    /// Read only under the request lock. Older creation events lack the
    /// producer time, so preserve their original microsecond comparison.
    async fn filing_time(&self, tx: &Transaction<'_>) -> Result<FilingTime, ReviewRuntimeError> {
        let stored = self.first_submitted_at.ok_or(ReviewRuntimeError::Invalid)?;
        let row = tx
            .query_one(
                "SELECT detail->'producerFirstSubmittedAt' FROM casework_review_history
                 WHERE request_id=$1 AND kind='review-created'",
                &[&self.request_id],
            )
            .await?;
        match row.get::<_, Option<Value>>(0) {
            Some(value) => serde_json::from_value(value)
                .map(FilingTime::Producer)
                .map_err(|_invalid_stored_timestamp| ReviewRuntimeError::Corrupt),
            None => Ok(FilingTime::Legacy(stored)),
        }
    }
}

/// When the producer says the application was first submitted, or
/// `received_at` when the producer's clock runs ahead, because nothing is
/// submitted after it is received. The time only orders lists, so a clock that
/// is wrong is logged and never ends a review.
fn first_submission(
    submitted_at: Option<DateTime<Utc>>,
    received_at: DateTime<Utc>,
) -> Option<DateTime<Utc>> {
    submitted_at.map(|submitted_at| {
        if submitted_at > received_at + PRODUCER_CLOCK_SKEW {
            tracing::warn!(
                ahead_seconds = (submitted_at - received_at).num_seconds(),
                "a review producer's clock runs ahead; its queue position uses the receipt time"
            );
        }
        submitted_at.min(received_at)
    })
}

fn request_query(predicate: &str) -> String {
    format!(
        "SELECT request_id,producer_id,subject_source,subject_type,subject_id,subject_version,
                subject_digest,requester_reference,policy_snapshot,submission_digest,lifecycle,
                active_stage_index,created_at,updated_at,result_available_until,
                initiator_issuer,initiator_subject,result_constraints,context_strategy,context,
                result_erased_at,producer_issuer,producer_subject,title,source_namespace,
                policy_id,policy_version,policy_digest,first_submitted_at,expires_at,work_procedure,work_step,work_round,group_binding,work_id,return_binding,return_inputs,return_replaces
         FROM casework_review_requests WHERE {predicate}"
    )
}

fn request_from_row(row: &Row) -> Result<ReviewRequestRecord, ReviewRuntimeError> {
    let lifecycle = parse_lifecycle(&row.get::<_, String>(10))?;
    let policy = StoredPolicy::read(
        PolicyBinding {
            id: row.get("policy_id"),
            version: row.get("policy_version"),
            digest: ContentDigest::parse(&row.get::<_, String>("policy_digest"))
                .map_err(|_| ReviewRuntimeError::Corrupt)?,
        },
        row.get(8),
    );
    let result_available_until = row.get::<_, Option<DateTime<Utc>>>(14);
    let result_erased_at = row.get::<_, Option<DateTime<Utc>>>(20);
    let context_strategy = row.get::<_, String>(18);
    let context_value = row.get::<_, Value>(19);
    let context_erased = context_value
        .as_object()
        .is_some_and(serde_json::Map::is_empty)
        && lifecycle != ReviewRequestLifecycle::Reviewing
        && (result_erased_at.is_some()
            || result_available_until.is_some_and(|until| until <= Utc::now()));
    // Split protected correlation once at the storage boundary, even when a
    // future policy format can only be listed, inspected and cancelled.
    let mut answer_references = required_answers::References::new();
    let mut group = None;
    let group_binding: Option<String> = row.get("group_binding");
    let context = if context_erased {
        None
    } else {
        match context_strategy.as_str() {
            "submitted" if group_binding.is_some() => {
                let proof = group::Stored::read(
                    &context_value,
                    group_binding
                        .as_deref()
                        .ok_or(ReviewRuntimeError::Corrupt)?,
                )?;
                let snapshot = proof.snapshot.display.clone();
                group = Some(proof);
                Some(ReviewContext::Submitted { snapshot })
            }
            "submitted" if policy.document.requires_answers() => {
                let proof = required_answers::submitted(&context_value)
                    .map_err(|_invalid_stored_answers| ReviewRuntimeError::Corrupt)?;
                answer_references = proof.answers;
                Some(ReviewContext::Submitted {
                    snapshot: proof.display,
                })
            }
            "submitted" => Some(registry_casework_core::ReviewContext::Submitted {
                snapshot: context_value,
            }),
            "current-source" => Some(registry_casework_core::ReviewContext::CurrentSource {
                binding: serde_json::from_value::<SourceContextBinding>(context_value)?,
            }),
            _ => return Err(ReviewRuntimeError::Corrupt),
        }
    };
    Ok(ReviewRequestRecord {
        request_id: row.get(0),
        producer_id: row.get(1),
        producer_issuer: row.get(21),
        producer_subject: row.get(22),
        source_namespace: row.get("source_namespace"),
        submitted: context_strategy == "submitted",
        subject: SubjectBinding {
            source: row.get(2),
            subject_type: row.get(3),
            id: row.get(4),
            version: row.get(5),
            digest: ContentDigest::parse(&row.get::<_, String>(6))
                .map_err(|_| ReviewRuntimeError::Corrupt)?,
        },
        requester_reference: row.get(7),
        work_id: row.get("work_id"),
        work_round: u32::try_from(row.get::<_, i64>("work_round"))
            .map_err(|_| ReviewRuntimeError::Corrupt)?,
        return_binding: row.get("return_binding"),
        return_inputs: row.get("return_inputs"),
        return_replaces: row.get("return_replaces"),
        title: row.get("title"),
        policy,
        submission_digest: ContentDigest::parse(&row.get::<_, String>(9))
            .map_err(|_| ReviewRuntimeError::Corrupt)?,
        lifecycle,
        active_stage: row
            .get::<_, Option<i32>>(11)
            .map(u16::try_from)
            .transpose()
            .map_err(|_| ReviewRuntimeError::Corrupt)?,
        created_at: row.get(12),
        first_submitted_at: row.get("first_submitted_at"),
        expires_at: row.get("expires_at"),
        updated_at: row.get(13),
        result_available_until,
        result_erased_at,
        initiator: match (
            row.get::<_, Option<String>>(15),
            row.get::<_, Option<String>>(16),
        ) {
            (Some(issuer), Some(subject)) => Some(IssuerPrincipal { issuer, subject }),
            (None, None) => None,
            _ => return Err(ReviewRuntimeError::Corrupt),
        },
        result_constraints: row.get(17),
        answer_references,
        group,
        context,
    })
}

/// A person reads a request only as its exact recorded initiator, and only
/// when the producer that admitted it declares the caller's profile. After
/// erasure the stored initiator is a tombstone of that same identity, so the
/// person still learns that the result expired and nobody else does.
fn ensure_review_initiator_access(
    record: &ReviewRequestRecord,
    producers: &std::collections::BTreeSet<String>,
    actor: &ActorContext,
) -> Result<(), ReviewRuntimeError> {
    let expected = if record.result_erased_at.is_some() {
        let tombstone = review_initiator_tombstone(
            record.request_id,
            &actor.principal.issuer,
            &actor.principal.subject,
        );
        IssuerPrincipal {
            issuer: tombstone.clone(),
            subject: tombstone,
        }
    } else {
        actor.principal.clone()
    };
    if producers.contains(&record.producer_id) && record.initiator.as_ref() == Some(&expected) {
        Ok(())
    } else {
        Err(ReviewRuntimeError::NotFound)
    }
}

fn ensure_review_producer_access(
    record: &ReviewRequestRecord,
    producer: &registry_casework_core::ReviewProducerPolicy,
) -> Result<(), ReviewRuntimeError> {
    let identity_matches = if record.result_erased_at.is_some() {
        let tombstone = review_producer_tombstone(
            record.request_id,
            &producer.id,
            &producer.issuer,
            &producer.subject,
        );
        record.producer_issuer == tombstone && record.producer_subject == tombstone
    } else {
        record.producer_issuer == producer.issuer && record.producer_subject == producer.subject
    };
    // Retained work still requires a current grant for both dimensions.
    // After erasure the source has been replaced by a digest. Only the
    // matching producer tombstone can disclose the loss of evidence.
    let allowed = record.result_erased_at.is_some()
        || (producer
            .source_namespaces
            .contains(&record.source_namespace)
            && producer.review_policies.contains(&record.policy.binding.id));
    if record.producer_id == producer.id && identity_matches && allowed {
        Ok(())
    } else {
        Err(ReviewRuntimeError::NotFound)
    }
}

fn supervisory_storage_states(state: SupervisoryReviewTaskState) -> &'static [&'static str] {
    match state {
        SupervisoryReviewTaskState::Open => &["open"],
        SupervisoryReviewTaskState::Held => &["claimed"],
        SupervisoryReviewTaskState::Decided => &["decided", "closed"],
    }
}

fn review_task_matches_ownership(
    task: &ReviewTask,
    actor: &ActorContext,
    ownership: Option<ReviewTaskOwnership>,
) -> bool {
    match ownership {
        None => true,
        Some(ReviewTaskOwnership::Unclaimed) => task.state == ReviewTaskState::Open,
        Some(ReviewTaskOwnership::AssignedToMe) => {
            review_task_held_by(&task.state, &actor.principal)
        }
    }
}

fn review_task_held_by(state: &ReviewTaskState, caller: &IssuerPrincipal) -> bool {
    matches!(state, ReviewTaskState::Held { holder } if holder == caller)
}

fn review_task_state(
    state: &str,
    holder_issuer: Option<String>,
    holder_subject: Option<String>,
) -> Result<ReviewTaskState, ReviewRuntimeError> {
    match state {
        "open" => Ok(ReviewTaskState::Open),
        "claimed" => Ok(ReviewTaskState::Held {
            holder: IssuerPrincipal {
                issuer: holder_issuer.ok_or(ReviewRuntimeError::Corrupt)?,
                subject: holder_subject.ok_or(ReviewRuntimeError::Corrupt)?,
            },
        }),
        "decided" | "closed" => Ok(ReviewTaskState::Decided),
        _ => Err(ReviewRuntimeError::Corrupt),
    }
}

fn staffing_diagnostic_from_row(
    row: &Row,
) -> Result<Option<StaffingDiagnostic>, ReviewRuntimeError> {
    let state = row.get::<_, String>("state");
    if state != "open" && state != "claimed" {
        return Ok(None);
    }
    match row
        .get::<_, Option<String>>("staffing_diagnostic")
        .as_deref()
    {
        None => Ok(None),
        Some("no-cover-available") if state == "open" => {
            Ok(Some(StaffingDiagnostic::NoCoverAvailable))
        }
        Some("no-cover-available") => Ok(None),
        Some("insufficient-distinct-approvers") => {
            Ok(Some(StaffingDiagnostic::InsufficientDistinctApprovers))
        }
        Some(_) => Err(ReviewRuntimeError::Corrupt),
    }
}

fn task_marker(
    stored: Option<String>,
) -> Result<Option<registry_casework_core::ReviewTaskMarker>, ReviewRuntimeError> {
    match stored.as_deref() {
        None => Ok(None),
        Some("waiting") => Ok(Some(registry_casework_core::ReviewTaskMarker::Waiting)),
        Some("answered") => Ok(Some(registry_casework_core::ReviewTaskMarker::Answered)),
        Some("expired") => Ok(Some(registry_casework_core::ReviewTaskMarker::Expired)),
        Some(_) => Err(ReviewRuntimeError::Corrupt),
    }
}

fn reviewer_task_from_row(
    row: &Row,
    policy: &PolicyDocument,
    caller: &IssuerPrincipal,
) -> Result<ReviewTask, ReviewRuntimeError> {
    let stage_index =
        u16::try_from(row.get::<_, i32>(2)).map_err(|_| ReviewRuntimeError::Corrupt)?;
    let state = review_task_state(&row.get::<_, String>(5), row.get(6), row.get(7))?;
    Ok(ReviewTask {
        subject: SubjectBinding {
            source: row.get("subject_source"),
            subject_type: row.get("subject_type"),
            id: row.get("subject_id"),
            version: row.get("subject_version"),
            digest: ContentDigest::parse(&row.get::<_, String>("subject_digest"))
                .map_err(|_| ReviewRuntimeError::Corrupt)?,
        },
        requester_reference: row.get("requester_reference"),
        title: row.get("title"),
        received_at: row.get("received_at"),
        first_submitted_at: row.get("first_submitted_at"),
        deadline_at: row.get("deadline_at"),
        created_at: row.get("created_at"),
        display_reference: None,
        task_id: row.get(0),
        request_id: row.get(1),
        stage_index,
        stage_id: row.get(3),
        queue: row.get(4),
        revision: row.get(8),
        eligible_profiles: policy.deciding_profiles(stage_index),
        held_by_caller: review_task_held_by(&state, caller),
        state,
        staffing_diagnostic: staffing_diagnostic_from_row(row)?,
        decided_by_caller: None,
        decision_receipt: None,
        marker: task_marker(row.get::<_, Option<String>>("ask_marker"))?,
        unread_messages: None,
    })
}

async fn load_result(
    transaction: &Transaction<'_>,
    record: &ReviewRequestRecord,
) -> Result<TimedReviewResult, ReviewRuntimeError> {
    let row = transaction
        .query_opt(
            "SELECT result_id,status,outcome,COALESCE(result,approval_form),completed_at,available_until,public_reason
             FROM casework_review_results WHERE request_id=$1",
            &[&record.request_id],
        )
        .await?
        .ok_or(ReviewRuntimeError::Corrupt)?;
    result_from_row(&row, record)
}

fn result_from_row(
    row: &Row,
    record: &ReviewRequestRecord,
) -> Result<TimedReviewResult, ReviewRuntimeError> {
    let result = TimedReviewResult {
        result_id: row.get(0),
        request_id: record.request_id,
        subject: record.subject.clone(),
        policy: record.policy.binding.clone(),
        submission_digest: record.submission_digest.clone(),
        status: parse_result_status(&row.get::<_, String>(1))?,
        outcome: row.get(2),
        public_reason: row.get(6),
        result: row.get(3),
        completed_at: row.get(4),
        available_until: row.get(5),
    };
    record.check_result(&result)?;
    Ok(result)
}

async fn load_decisions(
    transaction: &Transaction<'_>,
    request_id: Uuid,
) -> Result<Vec<Decision>, ReviewRuntimeError> {
    transaction
        .query(
            "SELECT d.task_id,t.stage_id,d.actor_issuer,d.actor_subject,d.profile_id,d.decision,
                    d.outcome,COALESCE(d.result,d.approval_form),d.private_reason,d.public_reason
             FROM casework_review_decisions d
             JOIN casework_review_tasks t ON t.task_id=d.task_id
             WHERE d.request_id=$1 ORDER BY d.decided_at,d.decision_id",
            &[&request_id],
        )
        .await?
        .into_iter()
        .map(|row| {
            let decision = match row.get::<_, String>(5).as_str() {
                "approve" if row.get::<_, Option<Value>>(7).is_some() => {
                    DecisionKind::ApproveForm {
                        outcome: row
                            .get::<_, Option<String>>(6)
                            .ok_or(ReviewRuntimeError::Corrupt)?,
                        public_reason: row.get(9),
                        result: row.get(7),
                    }
                }
                "approve" => DecisionKind::Approve {
                    outcome: row
                        .get::<_, Option<String>>(6)
                        .ok_or(ReviewRuntimeError::Corrupt)?,
                    public_reason: row.get(9),
                },
                "reject" => DecisionKind::Reject {
                    outcome: row
                        .get::<_, Option<String>>(6)
                        .ok_or(ReviewRuntimeError::Corrupt)?,
                    reason: row.get::<_, Option<String>>(8),
                    public_reason: row.get(9),
                    result: row.get(7),
                },
                "changes-requested" => DecisionKind::ChangesRequested {
                    outcome: row
                        .get::<_, Option<String>>(6)
                        .ok_or(ReviewRuntimeError::Corrupt)?,
                    reason: row.get::<_, Option<String>>(8),
                    public_reason: row.get(9),
                    result: row.get(7),
                },
                "answer" => DecisionKind::Answer {
                    outcome: row
                        .get::<_, Option<String>>(6)
                        .ok_or(ReviewRuntimeError::Corrupt)?,
                    reason: row.get(8),
                    public_reason: row.get(9),
                    result: row.get(7),
                },
                _ => return Err(ReviewRuntimeError::Corrupt),
            };
            Ok(Decision {
                task_id: row.get(0),
                request_id,
                stage_id: row.get(1),
                reviewer: IssuerPrincipal {
                    issuer: row.get(2),
                    subject: row.get(3),
                },
                profile_id: row.get(4),
                decision,
            })
        })
        .collect()
}

async fn load_prior_stage_reviewers(
    transaction: &Transaction<'_>,
    request_id: Uuid,
) -> Result<Vec<PriorStageReviewer>, ReviewRuntimeError> {
    transaction
        .query(
            "SELECT actor_issuer,actor_subject,stage_index FROM casework_review_prior_stage_reviewers
             WHERE request_id=$1 ORDER BY actor_issuer,actor_subject",
            &[&request_id],
        )
        .await?
        .into_iter()
        .map(|row| {
            Ok(PriorStageReviewer {
                reviewer: IssuerPrincipal {
                    issuer: row.get(0),
                    subject: row.get(1),
                },
                stage_index: u16::try_from(row.get::<_, i32>(2))
                    .map_err(|_| ReviewRuntimeError::Corrupt)?,
            })
        })
        .collect()
}

async fn ensure_review_identity_eligible(
    transaction: &Transaction<'_>,
    record: &ReviewRequestRecord,
    stage: &ReviewStagePolicy,
    stage_index: u16,
    person: &IssuerPrincipal,
    queue: &str,
    membership_kinds: &[String],
) -> Result<(), ReviewRuntimeError> {
    if stage.exclude_initiator && record.initiator.as_ref() == Some(person) {
        return Err(ReviewRuntimeError::Forbidden(
            FailedCheck::SeparationOfDuties,
        ));
    }
    if transaction
        .query_opt(
            "SELECT 1 FROM casework_review_decisions
             WHERE request_id=$1 AND actor_issuer=$2 AND actor_subject=$3
               AND (stage_index=$4 OR ($5 AND stage_index<$4))
             UNION ALL SELECT 1 FROM casework_review_prior_stage_reviewers
             WHERE $5 AND request_id=$1 AND actor_issuer=$2 AND actor_subject=$3 AND stage_index<$4
             LIMIT 1",
            &[
                &record.request_id,
                &person.issuer,
                &person.subject,
                &i32::from(stage_index),
                &stage.exclude_previous_stage_reviewers,
            ],
        )
        .await?
        .is_some()
    {
        return Err(ReviewRuntimeError::Forbidden(
            FailedCheck::SeparationOfDuties,
        ));
    }
    if transaction
        .query_opt(
            "SELECT 1 FROM casework_queue_service q
             JOIN casework_memberships m ON m.team_id=q.team_id
             WHERE q.queue_id=$1 AND m.issuer=$2 AND m.subject=$3
               AND m.membership_kind=ANY($4) FOR KEY SHARE OF q,m",
            &[&queue, &person.issuer, &person.subject, &membership_kinds],
        )
        .await?
        .is_none()
    {
        return Err(ReviewRuntimeError::Forbidden(FailedCheck::Operation));
    }
    Ok(())
}

async fn ensure_actor_serves_review_queue(
    transaction: &Transaction<'_>,
    actor: &ActorContext,
    queue: &str,
) -> Result<(), ReviewRuntimeError> {
    let membership_kind = match actor.role {
        CaseworkActsAs::Staff => "staff",
        CaseworkActsAs::Supervisor => "supervisor",
        CaseworkActsAs::Administrator
        | CaseworkActsAs::Requester
        | CaseworkActsAs::Operator
        | CaseworkActsAs::Recovery => {
            return Err(ReviewRuntimeError::Forbidden(FailedCheck::Operation));
        }
    };
    if transaction
        .query_opt(
            "SELECT 1 FROM casework_queue_service q
             JOIN casework_memberships m ON m.team_id=q.team_id
             WHERE q.queue_id=$1 AND m.issuer=$2 AND m.subject=$3
               AND m.membership_kind=$4 FOR KEY SHARE OF q,m",
            &[
                &queue,
                &actor.principal.issuer,
                &actor.principal.subject,
                &membership_kind,
            ],
        )
        .await?
        .is_none()
    {
        return Err(ReviewRuntimeError::Forbidden(FailedCheck::Operation));
    }
    Ok(())
}

async fn active_review_absences(
    transaction: &Transaction<'_>,
    person: &IssuerPrincipal,
    now: DateTime<Utc>,
) -> Result<Vec<AbsenceRecord>, ReviewRuntimeError> {
    let rows = transaction
        .query(
            "WITH RECURSIVE chain(
                absence_id,person_issuer,person_subject,starts_at,ends_at,
                cover_issuer,cover_subject,revision,depth
             ) AS (
                SELECT absence_id,person_issuer,person_subject,starts_at,ends_at,
                       cover_issuer,cover_subject,revision,1
                FROM casework_absences
                WHERE person_issuer=$1 AND person_subject=$2 AND starts_at<=$3 AND $3<ends_at
                UNION ALL
                SELECT a.absence_id,a.person_issuer,a.person_subject,a.starts_at,a.ends_at,
                       a.cover_issuer,a.cover_subject,a.revision,c.depth+1
                FROM casework_absences a JOIN chain c
                  ON a.person_issuer=c.cover_issuer AND a.person_subject=c.cover_subject
                WHERE a.starts_at<=$3 AND $3<a.ends_at AND c.depth<101
             )
             SELECT absence_id,person_issuer,person_subject,starts_at,ends_at,
                    cover_issuer,cover_subject,revision,depth
             FROM chain ORDER BY depth,starts_at,absence_id LIMIT 102",
            &[&person.issuer, &person.subject, &now],
        )
        .await?;
    if rows.len() > 101 || rows.iter().any(|row| row.get::<_, i32>(8) >= 101) {
        return Err(ReviewRuntimeError::Corrupt);
    }
    rows.into_iter()
        .map(|row| {
            Ok(AbsenceRecord {
                absence_id: row.get(0),
                person: IssuerPrincipal {
                    issuer: row.get(1),
                    subject: row.get(2),
                },
                from: row.get(3),
                until: row.get(4),
                cover: IssuerPrincipal {
                    issuer: row.get(5),
                    subject: row.get(6),
                },
                revision: row.get(7),
            })
        })
        .collect()
}

fn accepted(record: &ReviewRequestRecord) -> ReviewRequestAccepted {
    ReviewRequestAccepted {
        request_id: record.request_id,
        subject: record.subject.clone(),
        policy: record.policy.binding.clone(),
        submission_digest: record.submission_digest.clone(),
    }
}

fn request_view(record: &ReviewRequestRecord, include_progress: bool) -> ReviewRequestView {
    let document = &record.policy.document;
    ReviewRequestView {
        request_id: record.request_id,
        subject: record.subject.clone(),
        policy: record.policy.binding.clone(),
        submission_digest: record.submission_digest.clone(),
        requester_reference: record.requester_reference.clone(),
        lifecycle: record.lifecycle,
        active_stage: record
            .active_stage
            .and_then(|index| document.stage_id(index))
            .map(str::to_owned),
        progress_code: record
            .active_stage
            .filter(|_| include_progress && record.lifecycle == ReviewRequestLifecycle::Reviewing)
            .and_then(|index| document.progress_code(index)),
        created_at: record.created_at,
        updated_at: record.updated_at,
    }
}

fn review_decision_receipt(
    policy: &PolicyDocument,
    decision: &str,
    outcome: Option<String>,
    decided_at: DateTime<Utc>,
) -> Result<ReviewDecisionReceipt, ReviewRuntimeError> {
    let decision = match decision {
        "approve" => ReviewDecisionType::Approve,
        "reject" => ReviewDecisionType::Reject,
        "changes-requested" => ReviewDecisionType::ChangesRequested,
        "answer" => ReviewDecisionType::Answer,
        _ => return Err(ReviewRuntimeError::Corrupt),
    };
    let outcome = outcome.ok_or(ReviewRuntimeError::Corrupt)?;
    let outcome_label = policy
        .outcome_label(&outcome)
        .map(str::to_owned)
        .ok_or(ReviewRuntimeError::Corrupt)?;
    Ok(ReviewDecisionReceipt {
        policy: policy.binding().ok_or(ReviewRuntimeError::Corrupt)?,
        decision,
        outcome,
        outcome_label: Some(outcome_label),
        decided_at,
    })
}

fn policy_binding(policy: &ReviewPolicyClosure) -> PolicyBinding {
    PolicyBinding {
        id: policy.identity.id.clone(),
        version: policy.identity.version.clone(),
        digest: policy.identity.digest.clone(),
    }
}

// The review clock driver and the review preflight gate on the same source
// facts: an authoritative observation is usable only while it still describes
// the pinned occurrence the request was created against and the source
// reports live work. Superseded and cancelled occurrences refuse the
// operation, and a still-synchronizing occurrence refuses it because the
// source has not finished publishing the work. A completed occurrence stays
// reviewable, because Casework's bounded retention intentionally accepts
// fresh reviews for settled proposals and the source's pinned correlation,
// not this gate, refuses their results.

fn subject_lock_key(producer: &str, subject: &SubjectBinding, policy: &str) -> String {
    format!(
        "{}\u{1f}{}\u{1f}{}\u{1f}{}\u{1f}{}",
        producer, subject.source, subject.subject_type, subject.id, policy
    )
}

/// The procedure, step and round a request is stored with. One that names no
/// work has an empty procedure and step, which the protocol refuses in one
/// that does, so the two never match.
fn stored_work(request: &ReviewCreateRequest) -> (&str, &str, i64) {
    request.work.as_ref().map_or(("", "", 1), |work| {
        (&work.procedure, &work.step, i64::from(work.round))
    })
}

/// The digest a stored request is found by. The text of a request without
/// `work` never changes, or the requests stored before could not be recovered.
/// No part can hold the separator: the protocol refuses control characters.
fn review_submission_binding_digest(producer_id: &str, request: &ReviewCreateRequest) -> String {
    let mut binding = format!(
        "{}\u{1f}{}\u{1f}{}\u{1f}{}\u{1f}{}\u{1f}{}",
        producer_id,
        request.subject.source,
        request.subject.subject_type,
        request.subject.id,
        request.subject.version,
        request.policy.id
    );
    if let Some(work) = &request.work {
        binding = format!(
            "{binding}\u{1f}{}\u{1f}{}\u{1f}{}",
            work.procedure, work.step, work.round
        );
    }
    ContentDigest::for_bytes(binding.as_bytes()).to_string()
}

fn review_producer_tombstone(
    request_id: Uuid,
    producer_id: &str,
    issuer: &str,
    subject: &str,
) -> String {
    review_identity_tombstone(
        b"registry-casework-review-producer-tombstone/v1\0",
        request_id,
        &[producer_id, issuer, subject],
    )
}

fn review_initiator_tombstone(request_id: Uuid, issuer: &str, subject: &str) -> String {
    review_identity_tombstone(
        b"registry-casework-review-initiator-tombstone/v1\0",
        request_id,
        &[issuer, subject],
    )
}

fn review_identity_tombstone(domain: &[u8], request_id: Uuid, values: &[&str]) -> String {
    let mut hash = Sha256::new();
    hash.update(domain);
    hash.update(request_id.as_bytes());
    for value in values {
        hash.update(u64::try_from(value.len()).unwrap_or(u64::MAX).to_be_bytes());
        hash.update(value.as_bytes());
    }
    let digest = hash.finalize();
    format!(
        "sha256:{}",
        digest
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    )
}

fn parse_lifecycle(value: &str) -> Result<ReviewRequestLifecycle, ReviewRuntimeError> {
    match value {
        "reviewing" => Ok(ReviewRequestLifecycle::Reviewing),
        "approved" => Ok(ReviewRequestLifecycle::Approved),
        "rejected" => Ok(ReviewRequestLifecycle::Rejected),
        "changes-requested" => Ok(ReviewRequestLifecycle::ChangesRequested),
        "answered" => Ok(ReviewRequestLifecycle::Answered),
        "cancelled" => Ok(ReviewRequestLifecycle::Cancelled),
        "superseded" => Ok(ReviewRequestLifecycle::Superseded),
        "expired" => Ok(ReviewRequestLifecycle::Expired),
        _ => Err(ReviewRuntimeError::Corrupt),
    }
}

fn parse_result_status(value: &str) -> Result<TimedReviewResultStatus, ReviewRuntimeError> {
    match value {
        "approved" => Ok(ReviewResultStatus::Approved.into()),
        "rejected" => Ok(ReviewResultStatus::Rejected.into()),
        "changes-requested" => Ok(ReviewResultStatus::ChangesRequested.into()),
        "answered" => Ok(ReviewResultStatus::Answered.into()),
        "cancelled" => Ok(ReviewResultStatus::Cancelled.into()),
        "superseded" => Ok(ReviewResultStatus::Superseded.into()),
        "expired" => Ok(TimedReviewResultStatus::Expired),
        _ => Err(ReviewRuntimeError::Corrupt),
    }
}

fn result_status_name(value: TimedReviewResultStatus) -> &'static str {
    let TimedReviewResultStatus::Review(value) = value else {
        return "expired";
    };
    match value {
        ReviewResultStatus::Approved => "approved",
        ReviewResultStatus::Rejected => "rejected",
        ReviewResultStatus::ChangesRequested => "changes-requested",
        ReviewResultStatus::Answered => "answered",
        ReviewResultStatus::Cancelled => "cancelled",
        ReviewResultStatus::Superseded => "superseded",
    }
}

/// The stored columns of a decision: its name, outcome, structured result,
/// private reason, and public reason.
type DecisionColumns = (
    &'static str,
    Option<String>,
    Option<Value>,
    Option<String>,
    Option<String>,
);

fn decision_columns(decision: &DecisionKind) -> DecisionColumns {
    match decision {
        DecisionKind::ApproveForm {
            outcome,
            public_reason,
            result,
        } => (
            "approve",
            Some(outcome.clone()),
            Some(result.clone()),
            None,
            public_reason.clone(),
        ),
        DecisionKind::Approve {
            outcome,
            public_reason,
        } => (
            "approve",
            Some(outcome.clone()),
            None,
            None,
            public_reason.clone(),
        ),
        DecisionKind::Reject {
            outcome,
            reason,
            public_reason,
            result,
        } => (
            "reject",
            Some(outcome.clone()),
            result.clone(),
            reason.clone(),
            public_reason.clone(),
        ),
        DecisionKind::ChangesRequested {
            outcome,
            reason,
            public_reason,
            result,
        } => (
            "changes-requested",
            Some(outcome.clone()),
            result.clone(),
            reason.clone(),
            public_reason.clone(),
        ),
        DecisionKind::Answer {
            outcome,
            reason,
            public_reason,
            result,
        } => (
            "answer",
            Some(outcome.clone()),
            result.clone(),
            reason.clone(),
            public_reason.clone(),
        ),
    }
}

fn settlement_columns(
    settlement: &ReviewSettlement,
) -> (
    ReviewResultStatus,
    Option<String>,
    Option<String>,
    Option<Value>,
) {
    match settlement {
        ReviewSettlement::Approved {
            outcome,
            public_reason,
            result,
        } => (
            ReviewResultStatus::Approved,
            Some(outcome.clone()),
            public_reason.clone(),
            result.clone(),
        ),
        ReviewSettlement::Rejected {
            outcome,
            public_reason,
            result,
        } => (
            ReviewResultStatus::Rejected,
            Some(outcome.clone()),
            public_reason.clone(),
            result.clone(),
        ),
        ReviewSettlement::ChangesRequested {
            outcome,
            public_reason,
            result,
        } => (
            ReviewResultStatus::ChangesRequested,
            Some(outcome.clone()),
            public_reason.clone(),
            result.clone(),
        ),
        ReviewSettlement::Answered {
            outcome,
            public_reason,
            result,
        } => (
            ReviewResultStatus::Answered,
            Some(outcome.clone()),
            public_reason.clone(),
            result.clone(),
        ),
    }
}

fn transition_kind(transition: &ReviewTransition) -> &'static str {
    match transition {
        ReviewTransition::Recorded { .. } => "recorded",
        ReviewTransition::StageAdvanced { .. } => "stage-advanced",
        ReviewTransition::Settled { settlement } => match settlement {
            ReviewSettlement::Approved { .. } => "approved",
            ReviewSettlement::Rejected { .. } => "rejected",
            ReviewSettlement::ChangesRequested { .. } => "changes-requested",
            ReviewSettlement::Answered { .. } => "answered",
        },
    }
}

fn require_human_reviewer(actor: &ActorContext) -> Result<(), ReviewRuntimeError> {
    matches!(
        actor.role,
        registry_casework_core::CaseworkActsAs::Staff
            | registry_casework_core::CaseworkActsAs::Supervisor
    )
    .then_some(())
    .ok_or(ReviewRuntimeError::Forbidden(FailedCheck::Operation))
}

fn ensure_review_result_retained(record: &ReviewRequestRecord) -> Result<(), ReviewRuntimeError> {
    if record.lifecycle != ReviewRequestLifecycle::Reviewing
        && (record.result_erased_at.is_some()
            || record
                .result_available_until
                .is_none_or(|available_until| available_until <= Utc::now()))
    {
        return Err(ReviewRuntimeError::ResultExpired);
    }
    Ok(())
}

async fn ensure_review_reviewer_access(
    client: &impl GenericClient,
    record: &ReviewRequestRecord,
    actor: &ActorContext,
    task_id: Option<Uuid>,
    lock_membership: bool,
) -> Result<(), ReviewRuntimeError> {
    let eligible_stages = record.policy.document.stages_decided_by(&actor.profile_id);
    ensure_review_stage_queue_access(
        client,
        record.request_id,
        actor,
        &eligible_stages,
        task_id,
        lock_membership,
    )
    .await
}

async fn ensure_review_stage_queue_access(
    client: &impl GenericClient,
    request_id: Uuid,
    actor: &ActorContext,
    eligible_stages: &[i32],
    task_id: Option<Uuid>,
    lock_membership: bool,
) -> Result<(), ReviewRuntimeError> {
    let membership = match actor.role {
        CaseworkActsAs::Staff => "staff",
        CaseworkActsAs::Supervisor => "supervisor",
        CaseworkActsAs::Administrator
        | CaseworkActsAs::Requester
        | CaseworkActsAs::Operator
        | CaseworkActsAs::Recovery => {
            return Err(ReviewRuntimeError::Forbidden(FailedCheck::Operation));
        }
    };
    if eligible_stages.is_empty() {
        return Err(ReviewRuntimeError::NotFound);
    }
    let lock = if lock_membership {
        " FOR KEY SHARE OF m,q,t"
    } else {
        ""
    };
    let query = format!(
        "SELECT 1 FROM casework_review_tasks t
         JOIN casework_queue_service q ON q.queue_id=t.queue_id
         JOIN casework_memberships m ON m.team_id=q.team_id
         WHERE t.request_id=$1 AND t.stage_index=ANY($2)
           AND m.issuer=$3 AND m.subject=$4 AND m.membership_kind=$5
           AND ($6::uuid IS NULL OR t.task_id=$6) LIMIT 1{lock}"
    );
    client
        .query_opt(
            &query,
            &[
                &request_id,
                &eligible_stages,
                &actor.principal.issuer,
                &actor.principal.subject,
                &membership,
                &task_id,
            ],
        )
        .await?
        .ok_or(ReviewRuntimeError::NotFound)?;
    Ok(())
}

async fn ensure_review_mutation_actor_authorized(
    transaction: &impl GenericClient,
    record: &ReviewRequestRecord,
    actor: &ActorContext,
    task_id: Uuid,
) -> Result<(), ReviewRuntimeError> {
    match ensure_review_reviewer_access(transaction, record, actor, Some(task_id), true).await {
        Err(ReviewRuntimeError::NotFound) => {
            Err(ReviewRuntimeError::Forbidden(FailedCheck::Operation))
        }
        result => result,
    }
}

fn review_clock_from_row(row: &Row) -> Result<ReviewClockOccurrence, ReviewRuntimeError> {
    let correlation = match row.get::<_, String>(3).as_str() {
        "subject" => ReviewClockCorrelation::Subject {
            source: row.get(4),
            subject_type: row.get(5),
            id: row.get(6),
        },
        "activity" => ReviewClockCorrelation::Activity {
            task_id: row
                .get::<_, Option<Uuid>>(7)
                .ok_or(ReviewRuntimeError::Corrupt)?,
            stage_id: row
                .get::<_, Option<String>>(8)
                .ok_or(ReviewRuntimeError::Corrupt)?,
        },
        _ => return Err(ReviewRuntimeError::Corrupt),
    };
    let state = match row.get::<_, String>(9).as_str() {
        "running" => ReviewClockState::Running,
        "paused" => ReviewClockState::Paused,
        "completed" => ReviewClockState::Completed,
        "cancelled" => ReviewClockState::Cancelled,
        "source-facts-missing" => ReviewClockState::SourceFactsMissing,
        _ => return Err(ReviewRuntimeError::Corrupt),
    };
    Ok(ReviewClockOccurrence {
        clock_occurrence_id: row.get(0),
        clock_id: row.get(1),
        request_id: row.get(2),
        correlation,
        state,
        policy_digest: ContentDigest::parse(&row.get::<_, String>(10))
            .map_err(|_| ReviewRuntimeError::Corrupt)?,
        anchor_at: row.get(11),
        due_at: row.get(12),
        at_risk_at: row.get(13),
        completed_at: row.get(14),
    })
}

pub(crate) fn actor_reference(actor: &IssuerPrincipal) -> String {
    let mut hash = Sha256::new();
    hash.update(actor.issuer.as_bytes());
    hash.update([0]);
    hash.update(actor.subject.as_bytes());
    let digest = hash.finalize();
    format!(
        "actor_{}",
        digest[..16]
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    )
}

fn map_reviewer_conflict(error: tokio_postgres::Error) -> ReviewRuntimeError {
    if error
        .as_db_error()
        .is_some_and(|error| error.code() == &tokio_postgres::error::SqlState::UNIQUE_VIOLATION)
    {
        ReviewRuntimeError::Forbidden(FailedCheck::SeparationOfDuties)
    } else {
        ReviewRuntimeError::Store(StoreError::Postgres(error))
    }
}

fn map_review_source_error(error: ReviewContextError) -> ReviewRuntimeError {
    match error {
        ReviewContextError::VersionMismatch => ReviewRuntimeError::SourceVersionMismatch,
        ReviewContextError::VersionUnavailable => ReviewRuntimeError::SourceVersionUnavailable,
        ReviewContextError::Unavailable => ReviewRuntimeError::SourceUnavailable,
        ReviewContextError::SourceAuthorizationExpired => {
            ReviewRuntimeError::SourceAuthorizationExpired
        }
        ReviewContextError::Invalid | ReviewContextError::Unsupported => {
            ReviewRuntimeError::SourceInvalid
        }
        ReviewContextError::Concealed | ReviewContextError::Denied => {
            ReviewRuntimeError::SourceConcealed
        }
        _ => ReviewRuntimeError::NotFound,
    }
}

fn map_review_context_source_error(error: ReviewContextError) -> ReviewRuntimeError {
    match error {
        ReviewContextError::Concealed | ReviewContextError::Denied => {
            ReviewRuntimeError::SourceConcealed
        }
        ReviewContextError::BindingMoved | ReviewContextError::ContractChanged => {
            ReviewRuntimeError::NotFound
        }
        other => map_review_source_error(other),
    }
}

fn review_request_hash<T: Serialize>(value: &T) -> Result<String, ReviewRuntimeError> {
    let value = serde_json::to_value(value)?;
    let bytes = registry_platform_canonical_json::canonicalize_json(&value)
        .map_err(|_| ReviewRuntimeError::Invalid)?;
    Ok(ContentDigest::for_bytes(&bytes).to_string())
}

/// The task a command answered with before, for its retry. v0.60.0 stored
/// tasks without `receivedAt`, so the review they belong to gives it.
fn replayed_task(
    mut task: Value,
    record: &ReviewRequestRecord,
) -> Result<ReviewTask, ReviewRuntimeError> {
    if let Some(members) = task.as_object_mut() {
        members
            .entry("receivedAt")
            .or_insert_with(|| json!(record.created_at));
    }
    Ok(serde_json::from_value(task)?)
}

async fn review_idempotent_response(
    transaction: &Transaction<'_>,
    actor: &ActorContext,
    operation: &str,
    resource: &str,
    key: &str,
    request_hash: &str,
) -> Result<Option<Value>, ReviewRuntimeError> {
    if key.is_empty() || key.len() > 256 {
        return Err(ReviewRuntimeError::Invalid);
    }
    let row = transaction
        .query_opt(
            "SELECT request_hash,response FROM casework_idempotency
             WHERE issuer=$1 AND subject=$2 AND profile_id=$3 AND operation=$4
               AND resource=$5 AND idempotency_key=$6 FOR UPDATE",
            &[
                &actor.principal.issuer,
                &actor.principal.subject,
                &actor.profile_id,
                &operation,
                &resource,
                &key,
            ],
        )
        .await?;
    let Some(row) = row else {
        return Ok(None);
    };
    if row.get::<_, String>(0) != request_hash {
        return Err(ReviewRuntimeError::IdempotencyConflict);
    }
    row.get::<_, Option<Value>>(1)
        .ok_or(ReviewRuntimeError::IdempotencyExpired)
        .map(Some)
}

#[allow(clippy::too_many_arguments)]
async fn insert_review_idempotency(
    transaction: &Transaction<'_>,
    review_request_id: Uuid,
    actor: &ActorContext,
    operation: &str,
    resource: &str,
    key: &str,
    request_hash: &str,
    response: &Value,
) -> Result<(), ReviewRuntimeError> {
    transaction
        .execute(
            "INSERT INTO casework_idempotency(
                issuer,subject,profile_id,operation,resource,idempotency_key,
                request_hash,response,created_at,review_request_id)
             VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)",
            &[
                &actor.principal.issuer,
                &actor.principal.subject,
                &actor.profile_id,
                &operation,
                &resource,
                &key,
                &request_hash,
                &response,
                &Utc::now(),
                &review_request_id,
            ],
        )
        .await
        .map_err(|error| {
            if error.as_db_error().is_some_and(|error| {
                error.code() == &tokio_postgres::error::SqlState::UNIQUE_VIOLATION
            }) {
                ReviewRuntimeError::IdempotencyConflict
            } else {
                ReviewRuntimeError::Store(StoreError::Postgres(error))
            }
        })?;
    Ok(())
}

impl CaseworkService {
    pub(crate) async fn preflight_review_grant_human(
        &self,
        actor: &ActorContext,
        task_id: Uuid,
        source_profile: Option<&str>,
        token: &str,
    ) -> Result<(), crate::ServiceError> {
        self.review_task(actor, task_id, source_profile, token)
            .await
            .map(|_| ())
            .map_err(review_service_error)
    }
    pub(crate) async fn review_grant_fields(
        &self,
        task_id: Uuid,
        revision: i64,
        fields: &[String],
    ) -> Result<std::collections::BTreeMap<String, Value>, crate::ServiceError> {
        let record = self
            .store
            .review_request_for_task(task_id)
            .await
            .map_err(review_service_error)?;
        let context = record.context_policy().map_err(review_service_error)?;
        match (context, record.context.as_ref()) {
            (ReviewContextPolicy::Submitted, Some(ReviewContext::Submitted { snapshot })) => fields
                .iter()
                .map(|field| {
                    snapshot
                        .get(field)
                        .cloned()
                        .map(|value| (field.clone(), value))
                        .ok_or(crate::ServiceError::Forbidden(FailedCheck::Operation))
                })
                .collect(),
            (
                ReviewContextPolicy::CurrentSource { provider, contract },
                Some(ReviewContext::CurrentSource { .. }),
            ) => {
                let provider = self
                    .providers
                    .get(provider)
                    .ok_or(crate::ServiceError::Context(
                        ReviewContextError::Unavailable,
                    ))?;
                if fields.is_empty() {
                    let expected = ReviewContextIdentity {
                        subject: record.subject.clone(),
                        contract: contract.clone(),
                    };
                    let observed = tokio::time::timeout(
                        self.page_deadline(),
                        provider.service_status(&expected),
                    )
                    .await
                    .map_err(|_| crate::ServiceError::Context(ReviewContextError::Unavailable))??;
                    if observed.identity != expected {
                        return Err(ReviewContextError::Invalid.into());
                    }
                    if !observed.reviewable {
                        return Err(crate::ServiceError::Forbidden(FailedCheck::SourceAuthority));
                    }
                    return Ok(Default::default());
                }
                let expected = ServiceContextRequest {
                    identity: ReviewContextIdentity {
                        subject: record.subject.clone(),
                        contract: contract.clone(),
                    },
                    request_id: record.request_id,
                    task_id,
                    task_revision: revision,
                    policy: record.policy.binding.clone(),
                    purpose: "task-grant-recheck".to_owned(),
                    fields: fields.to_vec(),
                };
                let observed = tokio::time::timeout(
                    self.page_deadline(),
                    provider.task_grant_context(&expected),
                )
                .await
                .map_err(|_| crate::ServiceError::Context(ReviewContextError::Unavailable))??;
                observed.check(&expected)?;
                if !observed.reviewable {
                    return Err(crate::ServiceError::Forbidden(FailedCheck::SourceAuthority));
                }
                Ok(observed.fields)
            }
            _ => Err(crate::ServiceError::Store(StoreError::Corrupt)),
        }
    }
}
fn review_service_error(error: ReviewRuntimeError) -> crate::ServiceError {
    match error {
        ReviewRuntimeError::Store(error) => error.into(),
        ReviewRuntimeError::SourceAuthentication(error) => {
            crate::ServiceError::SourceAuthentication(error)
        }
        ReviewRuntimeError::SourceAuthorizationExpired => {
            ReviewContextError::SourceAuthorizationExpired.into()
        }
        ReviewRuntimeError::SourceHeaderNotAllowed => crate::ServiceError::SourceHeaderNotAllowed,
        ReviewRuntimeError::SourceUnavailable => ReviewContextError::Unavailable.into(),
        ReviewRuntimeError::SourceInvalid => ReviewContextError::Invalid.into(),
        ReviewRuntimeError::SourceVersionMismatch => ReviewContextError::VersionMismatch.into(),
        ReviewRuntimeError::SourceVersionUnavailable => {
            ReviewContextError::VersionUnavailable.into()
        }
        ReviewRuntimeError::NotFound | ReviewRuntimeError::ResultExpired => {
            crate::ServiceError::NotFound(FailedCheck::Visibility)
        }
        ReviewRuntimeError::SourceConcealed => {
            crate::ServiceError::NotFound(FailedCheck::SourceAuthority)
        }
        ReviewRuntimeError::RevisionConflict => StoreError::Conflict.into(),
        ReviewRuntimeError::SourceAuthorizationRequired => {
            crate::ServiceError::SourceAuthorizationRequired
        }
        ReviewRuntimeError::Forbidden(check) => crate::ServiceError::Forbidden(check),
        _ => crate::ServiceError::Forbidden(FailedCheck::Operation),
    }
}

async fn refresh_review_deadlines(
    tx: &impl GenericClient,
    request_id: Uuid,
) -> Result<(), ReviewRuntimeError> {
    tx.execute(
        "UPDATE casework_review_tasks t SET deadline_at=LEAST(r.expires_at,
            (SELECT min(c.due_at) FROM casework_review_clock_occurrences c
             WHERE c.request_id=t.request_id AND (c.task_id=t.task_id OR c.scope='subject')
               AND c.state IN('running','source-facts-missing')))
         FROM casework_review_requests r WHERE r.request_id=t.request_id
           AND t.request_id=$1 AND t.state IN('open','claimed')",
        &[&request_id],
    )
    .await?;
    Ok(())
}

fn invalid_provider_display(
    policy: &ReviewPolicyClosure,
    error: ReviewDecisionValidationError,
) -> ReviewRuntimeError {
    let ReviewDecisionValidationError::Structured(error) = error else {
        return ReviewRuntimeError::Corrupt;
    };
    let reason = serde_json::to_value(error.reason)
        .ok()
        .and_then(|value| value.as_str().map(str::to_owned))
        .unwrap_or_else(|| "invalid".into());
    tracing::warn!(review_policy=%policy.identity.id,validation_reason=%reason,"Casework context provider returned invalid display");
    ReviewRuntimeError::SourceInvalid
}

// Derive the notice from the current Directory, what each access profile acts
// as today, and the frozen stage rules. This set query returns only booleans, never the people used to calculate them.
async fn review_task_staffing_shortfalls(
    client: &impl GenericClient,
    configuration: &CurrentConfiguration<'_>,
    task_ids: &[Uuid],
) -> Result<std::collections::BTreeMap<Uuid, bool>, ReviewRuntimeError> {
    let (profiles, kinds) = configuration.reviewer_profiles();
    let rows = client.query(
        "SELECT t.task_id, t.state IN ('open','claimed') AND (
            SELECT count(*) FROM (
                SELECT m.issuer,m.subject FROM casework_queue_service q
                JOIN casework_memberships m ON m.team_id=q.team_id
                WHERE q.queue_id=t.queue_id
                  AND EXISTS(SELECT 1 FROM unnest($2::text[],$3::text[]) AS p(id,membership_kind)
                    WHERE (s.stage->'decidingProfiles') ? p.id
                      AND p.membership_kind=m.membership_kind)
                  AND (NOT COALESCE((s.stage->>'excludeInitiator')::boolean,false)
                    OR r.initiator_issuer IS NULL
                    OR (m.issuer,m.subject)<>(r.initiator_issuer,r.initiator_subject))
                  AND NOT EXISTS(SELECT 1 FROM casework_absences a
                    WHERE a.person_issuer=m.issuer AND a.person_subject=m.subject
                      AND a.starts_at<=now() AND now()<a.ends_at)
                  AND NOT EXISTS(SELECT 1 FROM casework_review_decisions d
                    WHERE d.request_id=t.request_id AND d.actor_issuer=m.issuer AND d.actor_subject=m.subject
                      AND (d.stage_index=t.stage_index OR
                        (COALESCE((s.stage->>'excludePreviousStageReviewers')::boolean,false) AND d.stage_index<t.stage_index)))
                  AND NOT (COALESCE((s.stage->>'excludePreviousStageReviewers')::boolean,false)
                    AND EXISTS(SELECT 1 FROM casework_review_prior_stage_reviewers p
                      WHERE p.request_id=t.request_id AND p.actor_issuer=m.issuer AND p.actor_subject=m.subject
                        AND p.stage_index<t.stage_index))
                UNION SELECT d.actor_issuer,d.actor_subject FROM casework_review_decisions d
                    WHERE d.request_id=t.request_id AND d.stage_index=t.stage_index AND d.decision='approve'
            ) people
        ) < (s.stage->>'requiredApprovals')::integer
        FROM casework_review_tasks t JOIN casework_review_requests r ON r.request_id=t.request_id
        CROSS JOIN LATERAL (SELECT r.policy_snapshot->'stages'->t.stage_index AS stage) s
        WHERE t.task_id=ANY($1)",
        &[&task_ids,&profiles,&kinds]).await?;
    Ok(rows
        .into_iter()
        .map(|row| (row.get(0), row.get(1)))
        .collect())
}

fn current_staffing_diagnostic(task: &mut ReviewTask, shortfall: bool) {
    if task.state == ReviewTaskState::Decided {
        task.staffing_diagnostic = None;
    } else if task.staffing_diagnostic != Some(StaffingDiagnostic::NoCoverAvailable) {
        task.staffing_diagnostic =
            shortfall.then_some(StaffingDiagnostic::InsufficientDistinctApprovers);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn binding_digest(work: Option<(&str, &str, u32)>) -> String {
        let mut request: ReviewCreateRequest = serde_json::from_value(json!({
            "policy": {"id": "office-question"},
            "subject": {
                "source": "events", "type": "event", "id": "event-7", "version": "1",
                "digest": ContentDigest::for_bytes(b"event-7"),
            },
            "requesterReference": "event-7",
            "context": {"mode": "submitted", "snapshot": {}},
        }))
        .unwrap();
        request.work = work.map(|(procedure, step, round)| ReviewWork {
            procedure: procedure.to_owned(),
            step: step.to_owned(),
            round,
        });
        review_submission_binding_digest("coordinator", &request)
    }

    /// Both values were computed outside this crate. A stored request is found
    /// by this digest, so the first is what v0.60.0 stored for the same request.
    #[test]
    fn the_binding_digest_without_work_is_the_one_stored_requests_have() {
        assert_eq!(
            binding_digest(None),
            "sha256:bd3e8308e06be4ebb276c7f315328bafbb18aa1b8198de881428320604f56664"
        );
        assert_eq!(
            binding_digest(Some(("small-event-permit", "check-place", 1))),
            "sha256:9c1e298339c1c40dc4aa3861f082f5ddc78c19d6e1b8428c824f1e40eecfdb37"
        );
    }

    #[test]
    fn different_work_never_has_the_same_binding_digest() {
        let digests = [
            None,
            Some(("small-event-permit", "check-place", 1)),
            Some(("small-event-permit", "check-place", 2)),
            Some(("small-event-permit", "check-place", 11)),
            Some(("small-event-permit", "check-place1", 1)),
            Some(("small-event-permit", "check-date", 1)),
            Some(("small-event", "permitcheck-place", 1)),
            Some(("check-place", "small-event-permit", 1)),
        ]
        .map(binding_digest);
        let distinct = digests.iter().collect::<std::collections::BTreeSet<_>>();
        assert_eq!(distinct.len(), digests.len());
    }

    #[test]
    fn filing_time_keeps_exact_evidence_and_reads_older_database_precision() {
        let at: DateTime<Utc> = "2026-03-02T10:00:00.123456Z".parse().unwrap();
        let producer = FilingTime::Producer(at + TimeDelta::nanoseconds(1));
        assert!(producer.matches(producer));
        assert!(!producer.matches(FilingTime::Producer(at)));
        assert!(producer.matches(FilingTime::Legacy(at)));
        assert!(FilingTime::Legacy(at).matches(producer));
        assert!(!producer.matches(FilingTime::Legacy(at + TimeDelta::microseconds(1))));
    }

    #[test]
    fn a_first_submission_is_never_later_than_the_receipt() {
        let received: DateTime<Utc> = "2026-03-02T10:00:00Z".parse().unwrap();
        let earlier = received - TimeDelta::days(40);
        assert_eq!(first_submission(None, received), None);
        assert_eq!(first_submission(Some(earlier), received), Some(earlier));
        // A producer's clock may run ahead, by a little or by a lot. The queue
        // still never holds a time later than the receipt.
        for ahead in [PRODUCER_CLOCK_SKEW, TimeDelta::days(2)] {
            assert_eq!(
                first_submission(Some(received + ahead), received),
                Some(received)
            );
        }
    }

    #[test]
    fn actor_references_are_stable_and_issuer_qualified() {
        let first = IssuerPrincipal {
            issuer: "https://issuer-a.example".to_owned(),
            subject: "person".to_owned(),
        };
        let second = IssuerPrincipal {
            issuer: "https://issuer-b.example".to_owned(),
            subject: "person".to_owned(),
        };
        assert_eq!(actor_reference(&first), actor_reference(&first));
        assert_ne!(actor_reference(&first), actor_reference(&second));
        assert!(!actor_reference(&first).contains("person"));
    }

    fn refused_check(error: ReviewRuntimeError) -> FailedCheck {
        match error {
            ReviewRuntimeError::Forbidden(check) => check,
            other => panic!("expected a forbidden answer, got {other:?}"),
        }
    }

    fn actor(role: CaseworkActsAs) -> ActorContext {
        ActorContext {
            principal: IssuerPrincipal {
                issuer: "https://issuer.example".to_owned(),
                subject: "person".to_owned(),
            },
            profile_id: "profile".to_owned(),
            role,
        }
    }

    #[test]
    fn a_reviewer_who_already_acted_is_refused_for_separation_of_duties() {
        for error in [
            ReviewDecisionError::DuplicateReviewer,
            ReviewDecisionError::PreviousStageReviewerExcluded,
        ] {
            assert_eq!(
                refused_check(map_review_decision_error(error)),
                FailedCheck::SeparationOfDuties
            );
        }
    }

    #[test]
    fn a_profile_outside_the_stage_is_refused_for_its_access_profile() {
        assert_eq!(
            refused_check(map_review_decision_error(
                ReviewDecisionError::ProfileNotEligible
            )),
            FailedCheck::AccessProfile
        );
    }

    #[test]
    fn only_staff_and_supervisors_pass_the_human_reviewer_check() {
        assert!(require_human_reviewer(&actor(CaseworkActsAs::Staff)).is_ok());
        assert!(require_human_reviewer(&actor(CaseworkActsAs::Supervisor)).is_ok());
        for role in [
            CaseworkActsAs::Administrator,
            CaseworkActsAs::Requester,
            CaseworkActsAs::Operator,
            CaseworkActsAs::Recovery,
        ] {
            assert_eq!(
                refused_check(require_human_reviewer(&actor(role)).unwrap_err()),
                FailedCheck::Operation
            );
        }
    }

    #[test]
    fn a_service_refusal_keeps_the_check_the_review_layer_named() {
        for check in [
            FailedCheck::SeparationOfDuties,
            FailedCheck::AccessProfile,
            FailedCheck::Ownership,
        ] {
            assert!(matches!(
                review_service_error(ReviewRuntimeError::Forbidden(check)),
                crate::ServiceError::Forbidden(kept) if kept == check
            ));
        }
        assert!(matches!(
            review_service_error(ReviewRuntimeError::TaskNotHeld),
            crate::ServiceError::Forbidden(FailedCheck::Operation)
        ));
    }
}
