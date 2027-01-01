// SPDX-License-Identifier: Apache-2.0

//! Durable source-owned review submission, completion, and application state.
//!
//! The review worker returns its database connection before network calls.
//! Submission, cancellation and result polling check the stored lease when
//! recording a reply. Answer delivery checks its claim token. Reconciliation
//! compares the result's subject and submission digest with the accepted request.

pub(crate) mod asks;

use chrono::{DateTime, Utc};
use registry_platform_authcommon::FailedCheck;
use registry_platform_crypto::delivery_signature::{
    self, DeliveryKey, DeliveryKeys, DeliverySignatureError, SignedContent, DELIVERY_TOLERANCE,
};
use registry_platform_httputil::client::TokenProvider;
use registry_review_client::{
    submission_digest, BearerToken, ReviewAuth, ReviewClient, ReviewClientError, ReviewCompletion,
    ReviewCompletionType, ReviewCreateRequest, ReviewRequestAccepted, ReviewResult,
    ReviewResultResponse, ReviewResultsQuery, ReviewValidationReason, SourceContextBinding,
    SubjectBinding, SubmissionDigest,
};
use registry_review_protocol::{
    canonical_bytes, ProtocolError, SubmissionIdentity, MAXIMUM_CANONICAL_CREATE_BYTES,
    MAXIMUM_IDENTIFIER_BYTES, MAXIMUM_REFERENCE_BYTES,
};
use serde::Deserialize;
use serde_json::Value;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;
use tokio_postgres::{GenericClient, Row, Transaction};
use uuid::Uuid;

use crate::model::{CompiledProposalReview, CompiledRegistry};
use crate::mutation::MutationError;
use crate::postgres::{RuntimePool, SqlIdentifier};
use crate::proposal_store::ProposalDocument;
use crate::proposal_workflow::{FrozenPlannerKind, ProposalSnapshot};

const APPLICATION_LEASE_MINIMUM_SECONDS: i64 = 30;
const MAXIMUM_PROGRESS_LOOKUPS_PER_AUTHORITY: usize = 8;
pub(crate) const MAXIMUM_COMPLETION_RECIPIENT_BYTES: usize = 256;
pub(crate) const MAXIMUM_REVIEW_RECOVERY_DAYS: u32 = 3_650;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum StoredSubmissionDigestCompatibility {
    Current,
    LegacyRegistryId,
}

/// Verify the digest retained with one frozen Review request. Current work is
/// keyed by its configured source. Accepted work created before that correction
/// may retain the registry-id-keyed digest, but only when the same complete
/// request and accepted binding carry that exact historical digest.
pub(crate) fn stored_submission_digest_compatibility(
    producer: &str,
    registry_id: &str,
    request: &ReviewCreateRequest,
    stored: &SubmissionDigest,
    accepted: Option<&ReviewRequestAccepted>,
) -> Result<(StoredSubmissionDigestCompatibility, SubmissionDigest), MutationError> {
    stored_submission_digest_compatibility_with(
        &request.subject.source,
        registry_id,
        stored,
        accepted,
        |namespace| submission_digest(producer, namespace, request),
    )
}

fn stored_submission_digest_compatibility_with(
    source: &str,
    registry_id: &str,
    stored: &SubmissionDigest,
    accepted: Option<&ReviewRequestAccepted>,
    digest: impl Fn(&str) -> Result<SubmissionDigest, ProtocolError>,
) -> Result<(StoredSubmissionDigestCompatibility, SubmissionDigest), MutationError> {
    let current = digest(source).map_err(|_| MutationError::PreconditionFailed)?;
    let compatibility = if *stored == current {
        StoredSubmissionDigestCompatibility::Current
    } else {
        let legacy = digest(registry_id).map_err(|_| MutationError::PreconditionFailed)?;
        if *stored != legacy {
            return Err(MutationError::PreconditionFailed);
        }
        StoredSubmissionDigestCompatibility::LegacyRegistryId
    };
    if accepted.is_some_and(|accepted| accepted.submission_digest != *stored) {
        return Err(MutationError::PreconditionFailed);
    }
    Ok((compatibility, current))
}

/// Verify the predecessor's named initiator for display-free status or
/// cancellation using a retained acceptance.
/// Its stored request must serialize exactly as issued, with no claim member.
fn verify_previous_submission_digest(
    producer: &str,
    registry_id: &str,
    request: &ReviewCreateRequest,
    stored_request: &Value,
    stored_digest: &SubmissionDigest,
    accepted: Option<&ReviewRequestAccepted>,
) -> Result<(), MutationError> {
    fn bounded_text(value: &str, maximum: usize) -> bool {
        !value.trim().is_empty() && value.len() <= maximum && !value.chars().any(char::is_control)
    }

    let valid_initiator = request.initiator.as_ref().is_some_and(|initiator| {
        initiator.principal_claim.is_empty()
            && bounded_text(&initiator.issuer, MAXIMUM_REFERENCE_BYTES)
            && bounded_text(&initiator.subject, MAXIMUM_REFERENCE_BYTES)
    });
    if !valid_initiator
        || serde_json::to_value(request).map_err(|_| MutationError::PreconditionFailed)?
            != *stored_request
        || canonical_bytes(request)
            .map_err(|_| MutationError::PreconditionFailed)?
            .len()
            > MAXIMUM_CANONICAL_CREATE_BYTES
    {
        return Err(MutationError::PreconditionFailed);
    }
    let mut without_initiator = request.clone();
    without_initiator.initiator = None;
    without_initiator
        .check()
        .map_err(|_| MutationError::PreconditionFailed)?;

    stored_submission_digest_compatibility_with(
        &request.subject.source,
        registry_id,
        stored_digest,
        accepted,
        |namespace| {
            if !bounded_text(producer, MAXIMUM_IDENTIFIER_BYTES)
                || !bounded_text(namespace, MAXIMUM_IDENTIFIER_BYTES)
            {
                return Err(ProtocolError::Text);
            }
            let bytes = canonical_bytes(&SubmissionIdentity {
                producer,
                source_namespace: namespace,
                request,
            })?;
            Ok(SubmissionDigest::for_bytes(&bytes))
        },
    )?;
    Ok(())
}

/// A review submission is claimable once it is due and no live lease holds
/// it: a `submitting` claim stays with its holder until its lease expires,
/// and a `cancelling` row is free when it has no lease or an expired one.
/// The worker selects its authorities and backs off token failures with this
/// predicate, and the metrics queue-age sample shares it, so a submission
/// the worker would claim always ages the review submission queue. Column
/// names are unqualified: every query this is spliced into reads only the
/// submissions table.
pub(crate) const REVIEW_SUBMISSION_CLAIMABLE: &str = "next_attempt_at <= transaction_timestamp()
        AND (state<>'submitting' OR lease_until < transaction_timestamp())
        AND (state<>'cancelling' OR lease_until IS NULL
             OR lease_until < transaction_timestamp())";

const RETAINED_REVIEW_SUBMISSION: &str =
    "s.state IN ('pending','submitting','uncertain','cancelling')
    OR (s.state='accepted' AND EXISTS (
        SELECT 1 FROM registry_internal.registry_proposal_state w
         WHERE (w.action_id,w.proposal_id,w.submission_version)=
               (s.action_id,s.proposal_id,s.submission_version)
           AND w.state='submitted'))";

const REVIEW_BINDING_COLUMNS: &str = "s.authority,s.proposal_digest,s.expected_policy,
    s.create_request,s.producer_id,s.expected_submission_digest,s.accepted_binding";

/// A named initiator from before claim binding. The preflight and operator
/// recovery read the same predicate on a review submission aliased as `s`.
pub(crate) const PREVIOUS_REVIEW_INITIATOR: &str =
    "jsonb_typeof(s.create_request->'initiator') = 'object'
    AND NULLIF(s.create_request->'initiator'->>'principalClaim','') IS NULL";
pub(crate) const REVIEW_RESULT_RECORDED: &str = "EXISTS (
    SELECT 1 FROM registry_internal.registry_proposal_review_results r
     WHERE (r.action_id,r.proposal_id,r.submission_version)
           =(s.action_id,s.proposal_id,s.submission_version))";

/// Operator guidance when work must settle on the release that created it.
pub const REVIEW_INITIATOR_UPGRADE_ADVICE: &str = "retained Review requests use the previous release's initiator format. Use the previous matching Registry Stack release to finish or cancel the affected work before retrying";

/// Inspect resumable Review work without claiming a job or rewriting a request.
pub(crate) async fn review_initiator_upgrade_required(
    client: &impl GenericClient,
    registry_id: &str,
) -> Result<bool, tokio_postgres::Error> {
    let has_review_store: bool = client
        .query_one(
            "SELECT to_regclass('registry_internal.registry_proposal_review_submissions') IS NOT NULL",
            &[],
        )
        .await?
        .get(0);
    if !has_review_store {
        return Ok(false);
    }
    let resubmittable_codes = crate::review_recovery::RESUBMITTABLE_FAILURE_CODES
        .into_iter()
        .map(str::to_owned)
        .collect::<Vec<_>>();
    // Failed requests count here exactly when operator recovery could requeue
    // them. Withdrawn cancellations have their own accepted-binding check.
    let create_required: bool = client
        .query_one(
            &format!(
                "SELECT EXISTS (
                    SELECT 1 FROM registry_internal.registry_proposal_review_submissions s
                     WHERE ({PREVIOUS_REVIEW_INITIATOR})
                       AND ((({RETAINED_REVIEW_SUBMISSION})
                             AND (s.state<>'cancelling' OR NOT s.withdrawn))
                           OR (s.state='failed' AND NOT s.withdrawn
                               AND s.last_error_code=ANY($1)
                               AND NOT {REVIEW_RESULT_RECORDED}
                               AND EXISTS (
                                   SELECT 1 FROM registry_internal.registry_proposal_state w
                                    WHERE (w.action_id,w.proposal_id,w.submission_version)
                                          =(s.action_id,s.proposal_id,s.submission_version)
                                      AND w.state='submitted' AND w.blocked_reason IS NULL))))"
            ),
            &[&resubmittable_codes],
        )
        .await?
        .get(0);
    if create_required {
        return Ok(true);
    }

    let cancellations = client
        .query(
            &format!(
                "SELECT {REVIEW_BINDING_COLUMNS},s.action_id,s.proposal_id,s.submission_version,
                        p.effect_digest,p.snapshot->'reviewRequirement',p.erased_at IS NOT NULL
                   FROM registry_internal.registry_proposal_review_submissions s
                   JOIN registry_internal.registry_proposal_submissions p
                     USING (action_id,proposal_id,submission_version)
                  WHERE s.state='cancelling' AND s.withdrawn AND ({PREVIOUS_REVIEW_INITIATOR})"
            ),
            &[],
        )
        .await?;
    Ok(cancellations
        .iter()
        .any(|row| verify_previous_cancellation(registry_id, row).is_err()))
}

fn verify_previous_cancellation(registry_id: &str, row: &Row) -> Result<(), MutationError> {
    let action_id: String = row.get(7);
    let effect_digest: String = row.get(10);
    let requirement = row
        .get::<_, Option<Value>>(11)
        .map(serde_json::from_value)
        .transpose()
        .map_err(|_| MutationError::PreconditionFailed)?;
    // Detail erasure retains the work row, its accepted binding and the
    // submission's effect digest until cancellation settles.
    if requirement.is_none() && !row.get::<_, bool>(12) {
        return Err(MutationError::PreconditionFailed);
    }
    verify_retained_review_binding(
        registry_id,
        &ReviewSubmissionReference {
            action_id: &action_id,
            proposal_id: row.get(8),
            version: row.get(9),
            effect_digest: &effect_digest,
            requirement: requirement.as_ref(),
        },
        row,
        true,
    )?
    .ok_or(MutationError::PreconditionFailed)?;
    Ok(())
}

fn outbound_lease_seconds(request_timeout: Duration) -> i64 {
    // The claim lease must outlive the outbound call it guards: an expiry
    // inside the request timeout lets another instance treat the job as
    // unclaimed while the original request is still in flight. A five second
    // grace absorbs scheduling delay and database clock difference; short
    // timeouts keep the thirty second floor so fast-failing jobs are retried
    // promptly.
    (i64::try_from(request_timeout.as_secs()).unwrap_or(i64::MAX) + 5)
        .max(APPLICATION_LEASE_MINIMUM_SECONDS)
}

pub fn valid_completion_recipient(recipient: &str) -> bool {
    !recipient.is_empty()
        && recipient.len() <= MAXIMUM_COMPLETION_RECIPIENT_BYTES
        && recipient.bytes().all(|byte| (0x21..=0x7e).contains(&byte))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReviewConfigurationError;

impl std::fmt::Display for ReviewConfigurationError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("invalid review integration configuration")
    }
}

impl std::error::Error for ReviewConfigurationError {}

/// Why retained review work cannot be served by the candidate runtime
/// bindings. The missing-authority case carries only the authored logical
/// identifier and an aggregate count; request identifiers and stored review
/// values remain outside startup diagnostics.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RetainedReviewBindingError {
    MissingAuthority {
        authority: String,
        retained_submissions: u64,
    },
    ReviewInitiatorUpgrade,
    Refused,
    Unavailable,
}

impl std::fmt::Display for RetainedReviewBindingError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MissingAuthority {
                authority,
                retained_submissions,
            } => write!(
                formatter,
                "review authority {authority} is required by {retained_submissions} retained submissions"
            ),
            Self::ReviewInitiatorUpgrade => formatter.write_str(REVIEW_INITIATOR_UPGRADE_ADVICE),
            Self::Refused => formatter.write_str("retained review bindings were refused"),
            Self::Unavailable => {
                formatter.write_str("retained review bindings could not be inspected")
            }
        }
    }
}

impl std::error::Error for RetainedReviewBindingError {}

/// Configured bindings must retain the producer identity of accepted work.
/// Missing bindings leave that immutable work pending and inspectable until
/// the dependency is restored, while unrelated registry operations stay usable.
pub async fn verify_retained_bindings(
    pool: &crate::postgres::RuntimePool,
    registry: &CompiledRegistry,
    authorities: Option<&ReviewAuthorityRegistry>,
) -> Result<(), RetainedReviewBindingError> {
    let client = pool
        .get()
        .await
        .map_err(|_| RetainedReviewBindingError::Unavailable)?;
    if review_initiator_upgrade_required(&**client, registry.registry_id())
        .await
        .map_err(|_| RetainedReviewBindingError::Unavailable)?
    {
        return Err(RetainedReviewBindingError::ReviewInitiatorUpgrade);
    }
    let authority_rows = client
        .query(
            &format!(
                "SELECT authority,
                        array_agg(DISTINCT producer_id ORDER BY producer_id),
                        count(*)::bigint
               FROM registry_internal.registry_proposal_review_submissions s
              WHERE {RETAINED_REVIEW_SUBMISSION}
              GROUP BY authority
              ORDER BY authority"
            ),
            &[],
        )
        .await
        .map_err(|_| RetainedReviewBindingError::Unavailable)?;
    for row in &authority_rows {
        let authority = row.get::<_, String>(0);
        // Missing configuration is a recoverable dependency outage. If a
        // binding is supplied, its retained producer identity must still match.
        let Some(configured) = authorities.filter(|configured| configured.contains(&authority))
        else {
            continue;
        };
        let producer_ids = row.get::<_, Vec<String>>(1);
        if producer_ids
            .iter()
            .any(|producer_id| !configured.contains_binding(&authority, producer_id))
        {
            return Err(RetainedReviewBindingError::Refused);
        }
    }
    if let Some(configured) = authorities {
        let current = registry
            .actions()
            .actions
            .iter()
            .filter_map(|action| match &action.execution {
                crate::model::CompiledActionExecution::Proposal { proposal } => match &proposal
                    .review
                {
                    CompiledProposalReview::Required { authority, .. } => Some(authority.as_str()),
                    CompiledProposalReview::None => None,
                },
                crate::model::CompiledActionExecution::Immediate => action
                    .approval
                    .as_ref()
                    .map(|guard| guard.authority.as_str()),
            })
            .collect::<std::collections::BTreeSet<_>>();
        if configured.authorities.keys().any(|authority| {
            !current.contains(authority.as_str())
                && !authority_rows
                    .iter()
                    .any(|row| row.get::<_, String>(0) == *authority)
        }) {
            return Err(RetainedReviewBindingError::Refused);
        }
    }
    Ok(())
}

#[cfg(feature = "postgres-test")]
#[doc(hidden)]
pub async fn run_review_authority_once_for_test(
    pool: &crate::postgres::RuntimePool,
    authorities: &ReviewAuthorityRegistry,
    mutations: &crate::postgres::PostgresRecordMutationService,
) -> Result<bool, MutationError> {
    authorities.run_one(pool, mutations).await
}

#[cfg(feature = "postgres-test")]
#[doc(hidden)]
pub async fn back_off_review_token_failure_for_test(
    client: &tokio_postgres::Client,
    authority: &str,
    states: &[&str],
) -> Result<(), MutationError> {
    ReviewAuthorityRegistry::back_off_token_failure(client, authority, states).await
}

#[cfg(feature = "postgres-test")]
#[doc(hidden)]
pub async fn install_review_storage_for_test(
    client: &impl GenericClient,
    runtime_role: &SqlIdentifier,
) -> Result<(), MutationError> {
    install(client, runtime_role).await
}

#[cfg(feature = "postgres-test")]
#[doc(hidden)]
pub async fn schedule_cancellation_for_test(
    transaction: &Transaction<'_>,
    action_id: &str,
    proposal_id: Uuid,
    submission_version: i64,
) -> Result<(), MutationError> {
    schedule_cancellation(transaction, action_id, proposal_id, submission_version).await
}

#[async_trait::async_trait]
pub trait ReviewResultSource: Send + Sync {
    async fn approved_evidence(
        &self,
        authority: &str,
        accepted: &ReviewRequestAccepted,
    ) -> Result<crate::review_integration::AcceptedReviewEvidence, MutationError>;
}

pub struct ReviewAuthorityClient {
    authority: String,
    client: ReviewClient,
    token_provider: Arc<dyn TokenProvider>,
    profile: String,
    producer_id: String,
    recovery_days: u32,
    completion_keys: Option<DeliveryKeys>,
    completion_recipient: Option<String>,
    lease_seconds: i64,
    progress_lookups: tokio::sync::Semaphore,
}

impl ReviewAuthorityClient {
    #[cfg(feature = "postgres-test")]
    #[doc(hidden)]
    pub fn with_lease_seconds_for_test(mut self, lease_seconds: i64) -> Self {
        self.lease_seconds = lease_seconds;
        self
    }

    #[allow(clippy::too_many_arguments)]
    pub fn new(
        authority: String,
        client: ReviewClient,
        token_provider: Arc<dyn TokenProvider>,
        profile: String,
        producer_id: String,
        recovery_days: u32,
        completion_keys: Option<DeliveryKeys>,
        completion_recipient: Option<String>,
    ) -> Result<Self, ReviewConfigurationError> {
        if authority.trim().is_empty()
            || authority.len() > 128
            || profile.is_empty()
            || profile.len() > 128
            || !profile.bytes().all(|byte| {
                byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b':')
            })
            || producer_id.trim().is_empty()
            || producer_id.len() > 128
            || producer_id.chars().any(char::is_control)
            || !(1..=MAXIMUM_REVIEW_RECOVERY_DAYS).contains(&recovery_days)
            || completion_keys.is_some() != completion_recipient.is_some()
            || completion_recipient
                .as_ref()
                .is_some_and(|recipient| !valid_completion_recipient(recipient))
        {
            return Err(ReviewConfigurationError);
        }
        // Submission, cancellation, and result-poll claims all guard one
        // outbound exchange on this authority's client, so their lease is
        // sized from that client's per-attempt timeout.
        let lease_seconds = outbound_lease_seconds(client.attempt_timeout());
        Ok(Self {
            authority,
            client,
            token_provider,
            profile,
            producer_id,
            recovery_days,
            completion_keys,
            completion_recipient,
            lease_seconds,
            progress_lookups: tokio::sync::Semaphore::new(MAXIMUM_PROGRESS_LOOKUPS_PER_AUTHORITY),
        })
    }
}

pub struct ReviewAuthorityRegistry {
    authorities: BTreeMap<String, Arc<ReviewAuthorityClient>>,
    completion_bindings: BTreeMap<String, String>,
    /// Result-feed backoff by authority. An authority with no entry is
    /// available and its feed is fetched on every worker pass.
    feed_backoff: std::sync::Mutex<BTreeMap<String, FeedBackoff>>,
    feed_clock: FeedClock,
    /// When a warning last said that an authority refuses the sign-in of BReg.
    sign_in_warnings: std::sync::Mutex<BTreeMap<String, tokio::time::Instant>>,
}

/// The result lookups after which the pause between two reaches 60 seconds.
const RESULT_POLL_BACKOFF_STEPS: i32 = 12;

/// The pause between two warnings that one authority refuses the sign-in.
const SIGN_IN_WARNING_INTERVAL: Duration = Duration::from_secs(60);

/// The time result-feed backoff is measured against: the runtime clock, or
/// one a test drives.
type FeedClock = Arc<dyn Fn() -> tokio::time::Instant + Send + Sync>;

/// The first wait after a result feed fetch fails. Each further consecutive
/// failure doubles it, up to [`FEED_BACKOFF_CEILING`].
const FEED_BACKOFF_INITIAL: Duration = Duration::from_secs(1);
/// The longest wait between fetches of an unavailable result feed, the same
/// ceiling `next_result_poll_at` applies to result polls.
const FEED_BACKOFF_CEILING: Duration = Duration::from_secs(60);

/// The consecutive failures of one authority's result feed and when it may
/// be fetched again.
struct FeedBackoff {
    failures: u32,
    retry_at: tokio::time::Instant,
}

/// The wait after `failures` consecutive failed fetches: 1, 2, 4, ... seconds,
/// capped at the ceiling.
fn feed_backoff_delay(failures: u32) -> Duration {
    let doublings = failures.saturating_sub(1).min(6);
    FEED_BACKOFF_INITIAL
        .saturating_mul(1 << doublings)
        .min(FEED_BACKOFF_CEILING)
}

impl ReviewAuthorityRegistry {
    #[cfg(test)]
    pub(crate) fn client_for_test(&self, authority: &str) -> &ReviewClient {
        &self.authorities[authority].client
    }

    pub(crate) async fn request_progress(
        &self,
        binding: &ReviewProgressBinding,
    ) -> Result<Option<String>, MutationError> {
        let configured = self
            .authorities
            .get(&binding.authority)
            .ok_or(MutationError::Unavailable)?;
        if configured.producer_id != binding.producer_id {
            return Err(MutationError::PreconditionFailed);
        }
        let Ok(_permit) = configured.progress_lookups.try_acquire() else {
            return Ok(None);
        };
        let token = configured
            .token_provider
            .bearer_token()
            .await
            .map_err(|_| MutationError::Unavailable)?;
        configured
            .client
            .request_progress(
                ReviewAuth::new(&token, &configured.profile),
                &binding.accepted,
            )
            .await
            .map(|progress| progress.map(|progress| progress.as_str().to_owned()))
            .map_err(|_| MutationError::Unavailable)
    }

    pub fn new(
        authorities: BTreeMap<String, Arc<ReviewAuthorityClient>>,
    ) -> Result<Self, ReviewConfigurationError> {
        if authorities.is_empty()
            || authorities
                .iter()
                .any(|(id, authority)| id != &authority.authority)
        {
            return Err(ReviewConfigurationError);
        }
        let mut completion_bindings = BTreeMap::new();
        for (id, authority) in &authorities {
            if let Some(recipient) = &authority.completion_recipient {
                if completion_bindings
                    .insert(recipient.clone(), id.clone())
                    .is_some()
                {
                    return Err(ReviewConfigurationError);
                }
            }
        }
        Ok(Self {
            authorities,
            completion_bindings,
            feed_backoff: std::sync::Mutex::new(BTreeMap::new()),
            feed_clock: Arc::new(tokio::time::Instant::now),
            sign_in_warnings: std::sync::Mutex::new(BTreeMap::new()),
        })
    }

    /// Name the cause while `authority` refuses the sign-in of BReg, at most
    /// once in each [`SIGN_IN_WARNING_INTERVAL`].
    fn warn_refused_sign_in(&self, authority: &str, refused: &RefusedSignIn) {
        let mut warnings = self
            .sign_in_warnings
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let now = (self.feed_clock)();
        if warnings
            .get(authority)
            .is_some_and(|last| now.saturating_duration_since(*last) < SIGN_IN_WARNING_INTERVAL)
        {
            return;
        }
        warnings.insert(authority.to_owned(), now);
        tracing::warn!(
            authority,
            status = 401,
            problem_code = refused.problem_code.as_deref(),
            answer = "remote-uncertain",
            "The review authority refuses the sign-in of BReg; check the client, key and token settings of this review authority, and that the authority trusts them; \
             BReg keeps the review handoffs and sends the same submissions again until their recovery deadline"
        );
    }

    fn feed_backoff(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, FeedBackoff>> {
        self.feed_backoff
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Whether `authority`'s result feed may be fetched on this pass: always
    /// while it is available, and once its backoff has elapsed after failures.
    fn feed_due(&self, authority: &str) -> bool {
        let now = (self.feed_clock)();
        self.feed_backoff()
            .get(authority)
            .is_none_or(|backoff| now >= backoff.retry_at)
    }

    /// Record the outcome of one result feed fetch. A failure schedules the
    /// next fetch on a doubling backoff; a successful page ends the backoff.
    /// Only the transitions warn, so an authority that stays unavailable is
    /// logged once instead of on every pass.
    fn record_feed_outcome(&self, authority: &str, available: bool) {
        let mut backoff = self.feed_backoff();
        if available {
            if let Some(ended) = backoff.remove(authority) {
                tracing::warn!(
                    authority,
                    failed_fetches = ended.failures,
                    "BReg review result feed is available again"
                );
            }
            return;
        }
        let failures = backoff
            .get(authority)
            .map_or(1, |backoff| backoff.failures.saturating_add(1));
        let delay = feed_backoff_delay(failures);
        backoff.insert(
            authority.to_owned(),
            FeedBackoff {
                failures,
                retry_at: (self.feed_clock)() + delay,
            },
        );
        if failures == 1 {
            tracing::warn!(
                authority,
                retry_in_seconds = delay.as_secs(),
                "BReg review result feed is unavailable; retrying with backoff"
            );
        } else {
            tracing::debug!(
                authority,
                failures,
                retry_in_seconds = delay.as_secs(),
                "BReg review result feed is still unavailable"
            );
        }
    }

    /// Measure result-feed backoff against `clock` instead of the runtime
    /// clock, so a test can drive many worker passes without waiting.
    #[cfg(feature = "postgres-test")]
    #[doc(hidden)]
    #[must_use]
    pub fn with_feed_clock_for_test(
        mut self,
        clock: Arc<dyn Fn() -> tokio::time::Instant + Send + Sync>,
    ) -> Self {
        self.feed_clock = clock;
        self
    }

    pub fn contains(&self, authority: &str) -> bool {
        self.authorities.contains_key(authority)
    }

    pub(crate) fn contains_binding(&self, authority: &str, producer_id: &str) -> bool {
        self.authorities
            .get(authority)
            .is_some_and(|configured| configured.producer_id == producer_id)
    }

    pub(crate) fn submission_binding(&self, authority: &str) -> Option<(&str, u32)> {
        self.authorities
            .get(authority)
            .map(|configured| (configured.producer_id.as_str(), configured.recovery_days))
    }

    /// Read the issuer's own acceptance before interpreting the decision.
    /// Neither the caller's clock nor a caller-supplied deadline is evidence.
    pub(crate) async fn approved_action_evidence(
        &self,
        authority: &str,
        expected: &ReviewRequestAccepted,
        seconds: Option<u32>,
        form: Option<&serde_json::Value>,
    ) -> Result<crate::review_integration::AcceptedReviewEvidence, MutationError> {
        let configured = self
            .authorities
            .get(authority)
            .ok_or(MutationError::PreconditionFailed)?;
        let token = configured
            .token_provider
            .bearer_token()
            .await
            .map_err(|_credential_failure| MutationError::Unavailable)?;
        let auth = || ReviewAuth::new(&token, &configured.profile);
        // The form is opt-in and bound to the policy from the compiled
        // guard. A caller never supplies the policy used to decode a result.
        let scoped = form.map(|_| {
            configured
                .client
                .with_trace_context(None)
                .with_approval_form(expected.policy.clone())
        });
        let client = scoped.as_ref().unwrap_or(&configured.client);
        // A failed owner lookup supplies no evidence for or against approval.
        // Only a checked reply below can establish a failed precondition.
        let unavailable_review = |_owner_exchange: ReviewClientError| MutationError::Unavailable;
        let acceptance = client
            .acceptance(auth(), expected)
            .await
            .map_err(unavailable_review)?
            .value;
        match (seconds, acceptance.timed_binding()) {
            (Some(seconds), Some(binding)) => {
                binding
                    .check_duration(seconds)
                    .map_err(|_interval_mismatch| MutationError::PreconditionFailed)?;
                let result = client
                    .timed_result(auth(), &binding)
                    .await
                    .map_err(unavailable_review)?;
                Self::check_action_result(authority, &acceptance, result, form)
            }
            (None, None) => {
                let result = client
                    .result(auth(), expected)
                    .await
                    .map_err(unavailable_review)?;
                Self::check_action_result(authority, &acceptance, result, form)
            }
            _ => Err(MutationError::PreconditionFailed),
        }
    }

    fn check_action_result<S: Copy + Into<registry_review_client::TimedReviewResultStatus>>(
        authority: &str,
        acceptance: &registry_review_client::ReviewAcceptance,
        response: ReviewResultResponse<ReviewResult<S>>,
        form: Option<&serde_json::Value>,
    ) -> Result<crate::review_integration::AcceptedReviewEvidence, MutationError> {
        let ReviewResultResponse::Available(result) = response else {
            return Err(MutationError::PreconditionFailed);
        };
        if result.value.result.as_ref() != form
            || acceptance.available_until != Some(result.value.available_until)
            || result.value.completed_at < acceptance.created_at
            || result.value.available_until <= chrono::Utc::now()
        {
            return Err(MutationError::PreconditionFailed);
        }
        crate::review_integration::AcceptedReviewEvidence::from_checked_result(
            authority,
            &acceptance.accepted,
            &result.value,
        )
        .map_err(|_mismatched_approval| MutationError::PreconditionFailed)
    }

    pub(crate) fn recovery_days(&self, authority: &str) -> Option<u32> {
        self.authorities
            .get(authority)
            .map(|configured| configured.recovery_days)
    }

    pub(crate) fn labeled_completion_keys(&self) -> impl Iterator<Item = (String, &DeliveryKey)> {
        self.authorities.iter().flat_map(|(id, authority)| {
            authority.completion_keys.iter().flat_map(move |keys| {
                crate::event_destination::labeled_delivery_keys(
                    &format!("reviewAuthorities.{id}.completion"),
                    keys,
                )
            })
        })
    }

    fn verify_completion(
        &self,
        recipient: &str,
        content: SignedContent<'_>,
        now: std::time::SystemTime,
    ) -> Result<(&str, u32), FailedCheck> {
        let id = self
            .completion_bindings
            .get(recipient)
            .ok_or(FailedCheck::DeliverySignature)?;
        let authority = &self.authorities[id];
        let keys = authority
            .completion_keys
            .as_ref()
            .ok_or(FailedCheck::DeliverySignature)?;
        delivery_signature::verify(keys, content, now, DELIVERY_TOLERANCE).map_err(|error| {
            #[deny(clippy::wildcard_enum_match_arm, unreachable_patterns)]
            match error {
                DeliverySignatureError::StaleDelivery
                | DeliverySignatureError::InvalidTimestamp => FailedCheck::DeliveryFreshness,
                DeliverySignatureError::InvalidId
                | DeliverySignatureError::MalformedSignature
                | DeliverySignatureError::UnsupportedVersion
                | DeliverySignatureError::SignatureMismatch
                | DeliverySignatureError::BodyTooLarge => FailedCheck::DeliverySignature,
            }
        })?;
        Ok((id, authority.recovery_days))
    }

    async fn authorities_for_pending(
        &self,
        client: &tokio_postgres::Client,
        states: &[&str],
    ) -> Result<Vec<Arc<ReviewAuthorityClient>>, MutationError> {
        // Bind an owned PostgreSQL text array. A slice of borrowed `&str`
        // values is not a supported tokio-postgres array parameter and fails
        // before the query reaches PostgreSQL.
        let states = states
            .iter()
            .map(|state| (*state).to_owned())
            .collect::<Vec<_>>();
        let rows = client
            .query(
                &format!(
                    "SELECT authority,min(next_attempt_at) AS ready_at
                       FROM registry_internal.registry_proposal_review_submissions
                      WHERE state=ANY($1) AND {REVIEW_SUBMISSION_CLAIMABLE}
                      GROUP BY authority ORDER BY ready_at,authority"
                ),
                &[&states],
            )
            .await
            .map_err(|_| MutationError::Unavailable)?;
        Ok(rows
            .into_iter()
            .filter_map(|row| {
                self.authorities
                    .get(row.get::<_, String>(0).as_str())
                    .cloned()
            })
            .collect())
    }

    async fn back_off_token_failure(
        client: &tokio_postgres::Client,
        authority: &str,
        states: &[&str],
    ) -> Result<(), MutationError> {
        let states = states
            .iter()
            .map(|state| (*state).to_owned())
            .collect::<Vec<_>>();
        client
            .execute(
                &format!(
                    "UPDATE registry_internal.registry_proposal_review_submissions
                        SET state=CASE WHEN state='submitting' THEN 'uncertain' ELSE state END,
                            lease_until=NULL,last_error_code='token-unavailable',
                            next_attempt_at=transaction_timestamp()+interval '5 seconds',
                            updated_at=transaction_timestamp()
                      WHERE authority=$1 AND state=ANY($2) AND {REVIEW_SUBMISSION_CLAIMABLE}"
                ),
                &[&authority, &states],
            )
            .await
            .map_err(|_| MutationError::Unavailable)?;
        Ok(())
    }

    #[cfg(feature = "postgres-test")]
    async fn run_one(
        &self,
        pool: &RuntimePool,
        mutations: &crate::postgres::PostgresRecordMutationService,
    ) -> Result<bool, MutationError> {
        self.run_one_with_housekeeping(pool, mutations, true).await
    }

    async fn run_one_after_receipt_maintenance(
        &self,
        pool: &RuntimePool,
        mutations: &crate::postgres::PostgresRecordMutationService,
    ) -> Result<bool, MutationError> {
        self.run_one_with_housekeeping(pool, mutations, false).await
    }

    async fn run_one_with_housekeeping(
        &self,
        pool: &RuntimePool,
        mutations: &crate::postgres::PostgresRecordMutationService,
        maintain_receipts: bool,
    ) -> Result<bool, MutationError> {
        // Both feeds get a turn even when ordinary work completed or failed.
        let review = self
            .run_one_review(pool, mutations, maintain_receipts)
            .await;
        let mut changed = review.as_ref().copied().unwrap_or(false);
        let mut unavailable = review.is_err();
        for authority in self.authorities.values() {
            let key = format!("asks:{}", authority.authority);
            if self.feed_due(&key) {
                let outcome = asks::consume_feed(pool, authority, mutations).await;
                self.record_feed_outcome(&key, outcome.is_ok());
                match outcome {
                    Ok(work) => changed |= work,
                    Err(_) => {
                        crate::startup::OperationalEvent::ReviewResultLookupsUnavailable.emit();
                        unavailable = true;
                    }
                }
            }
            match asks::deliver_one(pool, authority).await {
                Ok(work) => changed |= work,
                Err(_) => unavailable = true,
            }
        }
        if changed {
            Ok(true)
        } else if unavailable {
            Err(MutationError::Unavailable)
        } else {
            Ok(false)
        }
    }

    async fn run_one_review(
        &self,
        pool: &RuntimePool,
        mutations: &crate::postgres::PostgresRecordMutationService,
        maintain_receipts: bool,
    ) -> Result<bool, MutationError> {
        let client = review_connection(pool).await?;
        if maintain_receipts {
            let cleanup = maintain_review_receipts(&**client).await?;
            if cleanup.worked() {
                return Ok(true);
            }
        }
        let correlated_completions = correlate_stored_review_completions(&**client).await?;
        if correlated_completions > 0 {
            tracing::debug!(
                correlated = correlated_completions,
                "BReg review completion reconciliation matched stored results"
            );
            return Ok(true);
        }
        if client
            .execute(
                "UPDATE registry_internal.registry_proposal_review_submissions
                    SET state='failed',lease_until=NULL,last_error_code='submission-recovery-expired',
                        updated_at=transaction_timestamp()
                  WHERE accepted_binding IS NULL AND recovery_deadline <= transaction_timestamp()
                    AND state IN ('pending','submitting','uncertain')
                    AND (state<>'submitting' OR lease_until IS NULL
                         OR lease_until < transaction_timestamp())",
                &[],
            )
            .await
            .map_err(|_| MutationError::Unavailable)?
            > 0
        {
            return Ok(true);
        }
        // A cancelling submission whose result is already stored must not be
        // failed: the stored result proves the remote request settled, so the
        // submission converges to cancelled while retaining its binding.
        if client
            .execute(
                "UPDATE registry_internal.registry_proposal_review_submissions s
                    SET state='cancelled',lease_until=NULL,last_error_code=NULL,
                        updated_at=transaction_timestamp()
                  WHERE s.state='cancelling' AND s.accepted_binding IS NOT NULL
                    AND (s.recovery_deadline <= transaction_timestamp()
                         OR s.attempt_count >= 1000)
                    AND EXISTS (
                        SELECT 1 FROM registry_internal.registry_proposal_review_results r
                         WHERE (r.action_id,r.proposal_id,r.submission_version)
                               = (s.action_id,s.proposal_id,s.submission_version)
                    )",
                &[],
            )
            .await
            .map_err(|_| MutationError::Unavailable)?
            > 0
        {
            return Ok(true);
        }
        if client
            .execute(
                // The binding is kept, not cleared: `receive_completion` and an
                // operator reading the row both correlate a late Casework
                // settlement by the same `accepted_binding` a live cancellation
                // used, exactly as the result-bearing sweep above retains it.
                "UPDATE registry_internal.registry_proposal_review_submissions
                    SET state='failed',lease_until=NULL,
                        last_error_code=CASE
                            WHEN recovery_deadline <= transaction_timestamp()
                            THEN 'cancellation-recovery-expired'
                            ELSE 'cancellation-attempts-exhausted'
                        END,
                        updated_at=transaction_timestamp()
                  WHERE state='cancelling'
                    AND (recovery_deadline <= transaction_timestamp() OR attempt_count >= 1000)
                    AND (lease_until IS NULL OR lease_until < transaction_timestamp())",
                &[],
            )
            .await
            .map_err(|_| MutationError::Unavailable)?
            > 0
        {
            return Ok(true);
        }
        // An accepted row whose result lookup keeps getting unusable answers has
        // no other give-up path: it never returns to `pending`/`cancelling`, so
        // without this sweep a broken result endpoint would poll forever. Only
        // the saturated poll-attempt budget bounds it. The recovery deadline
        // bounds idempotent submission replay, not the life of a review the
        // authority accepted: a review may stay pending for as long as the
        // authority holds it, and neither a pending answer nor an authority that
        // is away spends this budget. The binding
        // is preserved for the same late-correlation reason as above.
        if client
            .execute(
                "UPDATE registry_internal.registry_proposal_review_submissions s
                    SET state='failed',lease_until=NULL,
                        last_error_code='result-poll-attempts-exhausted',
                        updated_at=transaction_timestamp()
                  WHERE s.state='accepted'
                    AND s.result_poll_attempts >= 1000
                    AND (s.lease_until IS NULL OR s.lease_until < transaction_timestamp())
                    AND NOT EXISTS (
                        SELECT 1 FROM registry_internal.registry_proposal_review_results r
                         WHERE (r.action_id,r.proposal_id,r.submission_version)
                               = (s.action_id,s.proposal_id,s.submission_version))",
                &[],
            )
            .await
            .map_err(|_| MutationError::Unavailable)?
            > 0
        {
            return Ok(true);
        }
        let mut authority_unavailable = false;
        let pending = self
            .authorities_for_pending(&client, &["pending", "uncertain", "submitting"])
            .await?;
        drop(client);
        for authority in pending {
            let token = match authority.token_provider.bearer_token().await {
                Ok(token) => token,
                Err(_) => {
                    authority_unavailable = true;
                    let Ok(client) = review_connection(pool).await else {
                        continue;
                    };
                    Self::back_off_token_failure(
                        &client,
                        &authority.authority,
                        &["pending", "uncertain", "submitting"],
                    )
                    .await?;
                    continue;
                }
            };
            match run_submission_turn(
                pool,
                &authority.authority,
                &authority.client,
                &authority.profile,
                &token,
                authority.lease_seconds,
                mutations,
            )
            .await?
            {
                SubmissionTurn::Idle => {}
                SubmissionTurn::Worked => return Ok(true),
                SubmissionTurn::SignInRefused(refused) => {
                    self.warn_refused_sign_in(&authority.authority, &refused);
                    return Ok(true);
                }
            }
        }
        let client = review_connection(pool).await?;
        let cancellations = self
            .authorities_for_pending(&client, &["cancelling"])
            .await?;
        drop(client);
        for authority in cancellations {
            let token = match authority.token_provider.bearer_token().await {
                Ok(token) => token,
                Err(_) => {
                    authority_unavailable = true;
                    let Ok(client) = review_connection(pool).await else {
                        continue;
                    };
                    Self::back_off_token_failure(&client, &authority.authority, &["cancelling"])
                        .await?;
                    continue;
                }
            };
            if run_one_cancellation(
                pool,
                &authority.authority,
                &authority.client,
                &authority.profile,
                &token,
                authority.lease_seconds,
                mutations,
            )
            .await?
            {
                return Ok(true);
            }
        }
        let mut unavailable_lookups = 0usize;
        // The feed also carries completions for submissions in every other
        // state, including ones not yet bound or already given up, so it is
        // read even for an authority with no accepted or cancelling review.
        // A failing feed backs off on its own schedule instead.
        for authority in self.authorities.values() {
            if !self.feed_due(&authority.authority) {
                continue;
            }
            let outcome = consume_result_feed(pool, authority).await;
            self.record_feed_outcome(&authority.authority, outcome.is_ok());
            match outcome {
                Ok(true) => return Ok(true),
                Ok(false) => {}
                Err(_) => authority_unavailable = true,
            }
        }
        let rows = review_connection(pool)
            .await?
            .query(
                "SELECT DISTINCT authority
                   FROM registry_internal.registry_proposal_review_submissions s
                  WHERE state='accepted' AND NOT EXISTS (
                    SELECT 1 FROM registry_internal.registry_proposal_review_results r
                     WHERE r.action_id=s.action_id AND r.proposal_id=s.proposal_id
                       AND r.submission_version=s.submission_version)
                    AND next_result_poll_at <= transaction_timestamp()
                  ORDER BY authority",
                &[],
            )
            .await
            .map_err(|_| MutationError::Unavailable)?;
        for row in rows {
            let authority_id = row.get::<_, String>(0);
            let Some(authority) = self.authorities.get(authority_id.as_str()) else {
                authority_unavailable = true;
                unavailable_lookups += 1;
                continue;
            };
            let (outcome, outage_code) = match authority.token_provider.bearer_token().await {
                Ok(token) => (
                    poll_one_result(
                        pool,
                        &authority.authority,
                        &authority.client,
                        &authority.profile,
                        &token,
                        authority.lease_seconds,
                        mutations,
                    )
                    .await,
                    None,
                ),
                Err(_) => (Err(MutationError::Unavailable), Some("token-unavailable")),
            };
            match outcome {
                Ok(true) => {
                    if unavailable_lookups > 0 {
                        crate::startup::OperationalEvent::ReviewResultLookupsUnavailable.emit();
                    }
                    return Ok(true);
                }
                Ok(false) => {}
                Err(_) => {
                    authority_unavailable = true;
                    unavailable_lookups += 1;
                    // Due rows back off without spending poll budget, so a
                    // healed outage resumes polling. Only a credential outage
                    // is authority-wide, so only it records operator attention
                    // on every due row; a failed lookup already recorded its
                    // code on the one row it claimed. A later answered lookup
                    // (pending or 404) or reconciled result clears the code.
                    // Another worker's live lookup keeps its own schedule.
                    let Ok(client) = review_connection(pool).await else {
                        continue;
                    };
                    client
                        .execute(
                            "UPDATE registry_internal.registry_proposal_review_submissions s
                                SET next_result_poll_at=transaction_timestamp()+interval '5 seconds',
                                    last_error_code=COALESCE($2,last_error_code),
                                    updated_at=transaction_timestamp()
                              WHERE s.authority=$1 AND s.state='accepted'
                                AND s.next_result_poll_at <= transaction_timestamp()
                                AND (s.lease_until IS NULL OR s.lease_until < transaction_timestamp())
                                AND NOT EXISTS (
                                    SELECT 1 FROM registry_internal.registry_proposal_review_results r
                                     WHERE (r.action_id,r.proposal_id,r.submission_version)
                                           = (s.action_id,s.proposal_id,s.submission_version))",
                            &[&authority.authority, &outage_code],
                        )
                        .await
                        .map_err(|_| MutationError::Unavailable)?;
                }
            }
        }
        if unavailable_lookups > 0 {
            crate::startup::OperationalEvent::ReviewResultLookupsUnavailable.emit();
        }
        if authority_unavailable {
            Err(MutationError::Unavailable)
        } else {
            Ok(false)
        }
    }
}

fn terminal_submission_error(error: &ReviewClientError) -> bool {
    match error {
        ReviewClientError::Configuration { .. } | ReviewClientError::InvalidRequest { .. } => true,
        ReviewClientError::Problem { status, .. } => {
            terminal_submission_problem_status(*status) && !outdated_authority_error(error)
        }
        _ => false,
    }
}

/// Whether the authority could not read a member of the request, as an
/// earlier release answers to a member it does not know. It stored nothing,
/// and the same request is accepted once the authority is upgraded.
fn outdated_authority_error(error: &ReviewClientError) -> bool {
    match error {
        ReviewClientError::Problem { status, problem } => outdated_authority_refusal(
            *status,
            problem.code.as_str(),
            problem.validation.as_ref().map(|refused| refused.reason),
        ),
        _ => false,
    }
}

fn outdated_authority_refusal(
    status: u16,
    code: &str,
    reason: Option<ReviewValidationReason>,
) -> bool {
    status == 422
        && code == "request.unprocessable"
        && reason == Some(ReviewValidationReason::SchemaMismatch)
}

/// The authority refusal codes a Proposal names as its hand-off refusal.
/// Each tells the author what to change; any other authority refusal reads
/// `review.refused`, and the authority's own text is never kept.
const PUBLIC_REFUSAL_CODES: [&str; 3] = [
    "review.initiator-required",
    "review.initiator-excluded",
    "review.policy-mismatch",
];

/// The hand-off refusal a Proposal names for a terminal hand-off failure.
/// Only a refusal the authority answered as a problem is one; a failure on
/// this side (configuration, an invalid request) names none, so the author
/// is not told to change a Proposal that was never judged. The operator
/// still sees every failure in the job's `last_error_code`.
fn public_refusal_code(error: &ReviewClientError) -> Option<&'static str> {
    match error {
        ReviewClientError::Problem { problem, .. } => {
            Some(allowlisted_refusal_code(Some(problem.code.as_str())))
        }
        _ => None,
    }
}

fn allowlisted_refusal_code(code: Option<&str>) -> &'static str {
    PUBLIC_REFUSAL_CODES
        .into_iter()
        .find(|allowed| Some(*allowed) == code)
        .unwrap_or("review.refused")
}

/// A 401 is about the sign-in of BReg, not about the submission, so it is
/// not final.
fn terminal_submission_problem_status(status: u16) -> bool {
    (400..=499).contains(&status) && !matches!(status, 401 | 429)
}

/// Whether the authority is away or cannot answer now. Such a failure says
/// nothing about the review, so it does not use up the attempts of a result
/// lookup, a cancellation or an answer. An answer that is there and cannot
/// be used does.
fn temporary_failure(error: &ReviewClientError) -> bool {
    use registry_platform_httputil::client::TransportKind;
    match error {
        ReviewClientError::Transport { kind } => matches!(
            kind,
            TransportKind::Connect | TransportKind::Timeout | TransportKind::Exchange
        ),
        ReviewClientError::Problem { status, .. } | ReviewClientError::Protocol { status, .. } => {
            matches!(status, 401 | 408 | 429 | 500..=599)
        }
        _ => false,
    }
}

/// An authority's refusal of the sign-in of BReg, as its answer named it.
struct RefusedSignIn {
    problem_code: Option<String>,
}

fn refused_sign_in(error: &ReviewClientError) -> Option<RefusedSignIn> {
    match error {
        ReviewClientError::Problem {
            status: 401,
            problem,
        } => Some(RefusedSignIn {
            problem_code: Some(problem.code.as_str().to_owned()),
        }),
        ReviewClientError::Protocol { status: 401, .. } => {
            Some(RefusedSignIn { problem_code: None })
        }
        _ => None,
    }
}

struct ReviewReceiptCleanup {
    completions_pruned: u64,
    ask_feed_events_pruned: u64,
}

impl ReviewReceiptCleanup {
    fn worked(&self) -> bool {
        self.completions_pruned > 0 || self.ask_feed_events_pruned > 0
    }
}

async fn maintain_review_receipts(
    client: &impl GenericClient,
) -> Result<ReviewReceiptCleanup, MutationError> {
    let completions_pruned = client
        .execute(
            "DELETE FROM registry_internal.registry_proposal_review_completions
              WHERE expires_at <= transaction_timestamp()",
            &[],
        )
        .await
        .map_err(|_| MutationError::Unavailable)?;
    let ask_feed_events_pruned=client.execute(
        "WITH expired AS (
            SELECT authority,event_id FROM registry_internal.registry_proposal_review_ask_feed_events
            WHERE observed_at <= transaction_timestamp()-interval '1 day'
              AND observed_at + (recovery_days*interval '1 day') <= transaction_timestamp()
            ORDER BY observed_at,authority,event_id LIMIT 1000
        ) DELETE FROM registry_internal.registry_proposal_review_ask_feed_events e USING expired x
          WHERE e.authority=x.authority AND e.event_id=x.event_id",
        &[]).await.map_err(|_|MutationError::Unavailable)?;
    let cleanup = ReviewReceiptCleanup {
        completions_pruned,
        ask_feed_events_pruned,
    };
    if completions_pruned > 0 {
        tracing::debug!(
            erased = completions_pruned,
            "BReg review completion retention pass erased expired rows"
        );
    }
    if ask_feed_events_pruned > 0 {
        tracing::debug!(
            ask_feed_events_pruned,
            "BReg review receipt maintenance pruned expired rows"
        );
    }
    Ok(cleanup)
}

async fn correlate_stored_review_completions(
    client: &impl GenericClient,
) -> Result<u64, MutationError> {
    client
        .execute(
            "UPDATE registry_internal.registry_proposal_review_completions c
                SET state='correlated'
               FROM registry_internal.registry_proposal_review_submissions s
               JOIN registry_internal.registry_proposal_review_results r
                 USING (action_id,proposal_id,submission_version)
              WHERE c.state IN ('pending','unmatched')
                AND c.authority=s.authority AND r.authority=s.authority
                AND s.accepted_binding->>'requestId'=c.review_request_id::text
                AND r.result_id=c.result_id",
            &[],
        )
        .await
        .map_err(|_| MutationError::Unavailable)
}

async fn consume_result_feed(
    pool: &RuntimePool,
    authority: &ReviewAuthorityClient,
) -> Result<bool, MutationError> {
    let token = authority
        .token_provider
        .bearer_token()
        .await
        .map_err(|_| MutationError::Unavailable)?;
    let cursor = review_connection(pool)
        .await?
        .query_opt(
            "SELECT cursor FROM registry_internal.registry_proposal_review_feed_checkpoints
              WHERE authority=$1",
            &[&authority.authority],
        )
        .await
        .map_err(|_| MutationError::Unavailable)?
        .and_then(|row| row.get::<_, Option<Uuid>>(0));
    let page = match authority
        .client
        .requester_results(
            ReviewAuth::new(&token, &authority.profile),
            &ReviewResultsQuery {
                cursor,
                limit: Some(100),
            },
        )
        .await
    {
        Ok(page) => page.value,
        Err(ReviewClientError::Problem { status: 410, .. }) if cursor.is_some() => {
            review_connection(pool)
                .await?
                .execute(
                    "INSERT INTO registry_internal.registry_proposal_review_feed_checkpoints
                     (authority,cursor,updated_at) VALUES ($1,NULL,transaction_timestamp())
                     ON CONFLICT (authority) DO UPDATE
                         SET cursor=NULL,updated_at=transaction_timestamp()",
                    &[&authority.authority],
                )
                .await
                .map_err(|_| MutationError::Unavailable)?;
            return Ok(true);
        }
        Err(_) => return Err(MutationError::Unavailable),
    };
    let had_items = !page.items.is_empty();
    let checkpoint = page
        .next_cursor
        .or_else(|| page.items.last().map(|item| item.event_id))
        .or(cursor);
    let mut client = review_connection(pool).await?;
    let transaction = client
        .transaction()
        .await
        .map_err(|_| MutationError::Unavailable)?;
    let expires_at =
        chrono::Utc::now() + chrono::Duration::days(i64::from(authority.recovery_days));
    for item in page.items {
        receive_completion(
            &transaction,
            &authority.authority,
            &ReviewCompletion {
                event_type: ReviewCompletionType::ReviewCompleted,
                event_id: item.event_id,
                request_id: item.request_id,
                result_id: item.result_id,
                completed_at: item.completed_at,
            },
            expires_at,
        )
        .await?;
    }
    transaction
        .execute(
            "INSERT INTO registry_internal.registry_proposal_review_feed_checkpoints
             (authority,cursor,updated_at) VALUES ($1,$2,transaction_timestamp())
             ON CONFLICT (authority) DO UPDATE
                 SET cursor=EXCLUDED.cursor,updated_at=transaction_timestamp()",
            &[&authority.authority, &checkpoint],
        )
        .await
        .map_err(|_| MutationError::Unavailable)?;
    transaction
        .commit()
        .await
        .map_err(|_| MutationError::Unavailable)?;
    Ok(had_items)
}

pub struct ReviewCompletionReceiver {
    pool: crate::postgres::RuntimePool,
    authorities: Arc<ReviewAuthorityRegistry>,
}

impl ReviewCompletionReceiver {
    pub fn new(
        pool: crate::postgres::RuntimePool,
        authorities: Arc<ReviewAuthorityRegistry>,
    ) -> Self {
        Self { pool, authorities }
    }

    pub(crate) fn contains_recipient(&self, recipient: &str) -> bool {
        self.authorities.completion_bindings.contains_key(recipient)
    }

    pub fn verify_completion(
        &self,
        recipient: &str,
        content: SignedContent<'_>,
        now: std::time::SystemTime,
    ) -> Result<(&str, u32), FailedCheck> {
        self.authorities.verify_completion(recipient, content, now)
    }

    pub async fn receive(
        &self,
        authority: &str,
        completion: &ReviewCompletion,
    ) -> Result<(), MutationError> {
        if !self.authorities.contains(authority) {
            return Err(MutationError::InvalidRequest);
        }
        let recovery_days = self
            .authorities
            .recovery_days(authority)
            .ok_or(MutationError::InvalidRequest)?;
        let mut client = self
            .pool
            .get()
            .await
            .map_err(|_| MutationError::Unavailable)?;
        let transaction = client
            .transaction()
            .await
            .map_err(|_| MutationError::Unavailable)?;
        receive_completion(
            &transaction,
            authority,
            completion,
            chrono::Utc::now() + chrono::Duration::days(i64::from(recovery_days)),
        )
        .await?;
        transaction
            .commit()
            .await
            .map_err(|_| MutationError::Unavailable)
    }
}

pub struct ReviewWorker {
    pool: crate::postgres::RuntimePool,
    authorities: Option<Arc<ReviewAuthorityRegistry>>,
    mutations: Arc<crate::postgres::PostgresRecordMutationService>,
    last_success: Arc<crate::metrics::LastSuccess>,
}

impl ReviewWorker {
    pub fn new(
        pool: crate::postgres::RuntimePool,
        authorities: Option<Arc<ReviewAuthorityRegistry>>,
        mutations: Arc<crate::postgres::PostgresRecordMutationService>,
    ) -> Self {
        Self {
            pool,
            authorities,
            mutations,
            last_success: Arc::default(),
        }
    }

    /// The handle this worker notes each iteration without failure on.
    #[must_use]
    pub fn last_success(&self) -> Arc<crate::metrics::LastSuccess> {
        Arc::clone(&self.last_success)
    }

    pub async fn run(self, mut shutdown: tokio::sync::watch::Receiver<bool>) {
        loop {
            if *shutdown.borrow() {
                return;
            }
            let mut failed = false;
            let worked = match self.pool.get().await {
                Ok(client) => {
                    let housekeeping_worked = match maintain_review_receipts(&**client).await {
                        Ok(cleanup) => cleanup.worked(),
                        Err(_) => {
                            failed = true;
                            false
                        }
                    };
                    drop(client);
                    // Authority recovery keeps a fair turn on every iteration:
                    // a sustained application backlog must not starve
                    // submissions, cancellations, result feeds, and polls.
                    let authority_worked = if housekeeping_worked {
                        false
                    } else {
                        match &self.authorities {
                            Some(authorities) => {
                                match authorities
                                    .run_one_after_receipt_maintenance(&self.pool, &self.mutations)
                                    .await
                                {
                                    Ok(worked) => worked,
                                    Err(_) => {
                                        failed = true;
                                        false
                                    }
                                }
                            }
                            None => false,
                        }
                    };
                    housekeeping_worked || authority_worked
                }
                Err(_) => {
                    failed = true;
                    false
                }
            };
            // Drop the review/housekeeping checkout before automatic apply
            // can acquire fresh dependency observations or its own transaction.
            let application_worked = match self.mutations.run_automatic_proposal_once().await {
                Ok(worked) => worked,
                Err(_) => {
                    failed = true;
                    false
                }
            };
            let worked = worked || application_worked;
            if failed {
                crate::startup::OperationalEvent::ReviewWorkerIterationFailed.emit();
            } else {
                self.last_success.record();
            }
            if worked {
                continue;
            }
            tokio::select! {
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() { return; }
                }
                () = tokio::time::sleep(std::time::Duration::from_secs(1)) => {}
            }
        }
    }
}

#[async_trait::async_trait]
impl ReviewResultSource for ReviewAuthorityRegistry {
    async fn approved_evidence(
        &self,
        authority: &str,
        accepted: &ReviewRequestAccepted,
    ) -> Result<crate::review_integration::AcceptedReviewEvidence, MutationError> {
        self.authorities
            .get(authority)
            .ok_or(MutationError::PreconditionFailed)?
            .approved_evidence(authority, accepted)
            .await
    }
}

#[async_trait::async_trait]
impl ReviewResultSource for ReviewAuthorityClient {
    async fn approved_evidence(
        &self,
        authority: &str,
        accepted: &ReviewRequestAccepted,
    ) -> Result<crate::review_integration::AcceptedReviewEvidence, MutationError> {
        if authority != self.authority {
            return Err(MutationError::PreconditionFailed);
        }
        let result = match self
            .client
            .result(
                ReviewAuth::new(
                    &self
                        .token_provider
                        .bearer_token()
                        .await
                        .map_err(|_| MutationError::Unavailable)?,
                    &self.profile,
                ),
                accepted,
            )
            .await
            .map_err(|_| MutationError::Unavailable)?
        {
            ReviewResultResponse::Available(complete) => complete.value,
            ReviewResultResponse::Pending { .. }
            | ReviewResultResponse::ConcealedOrUnknown { .. }
            | ReviewResultResponse::Expired { .. } => {
                return Err(MutationError::PreconditionFailed);
            }
        };
        if result.available_until <= chrono::Utc::now() {
            return Err(MutationError::PreconditionFailed);
        }
        crate::review_integration::AcceptedReviewEvidence::from_protocol(
            authority, accepted, &result,
        )
        .map_err(|_| MutationError::PreconditionFailed)
    }
}

/// Reasons a submission can end before the Review provider accepts it, in the
/// closed vocabulary a status read may name. Stored codes outside this list
/// never reach a caller.
const HANDOFF_FAILURE_REASONS: [&str; 6] = [
    "remote-refused",
    "producer-identity-mismatch",
    "review-acceptance-changed",
    "review-policy-changed",
    "submission-recovery-expired",
    "operator-closed",
];

/// Project the handoff of the frozen submission to the Review provider: still
/// `pending` (queued, in flight or retrying), `accepted`, `failed` with a
/// closed `reason`, or `withdrawn` before the provider accepted it. Acceptance
/// follows the stored binding, like `requestId`, so a later stage of the same
/// review failing never reads as a failed handoff.
pub(crate) async fn load_handoff_status(
    client: &impl GenericClient,
    action_id: &str,
    proposal_id: Uuid,
    submission_version: i64,
) -> Result<Value, MutationError> {
    let row = client
        .query_opt(
            "SELECT state,withdrawn,accepted_binding IS NOT NULL,last_error_code
            FROM registry_internal.registry_proposal_review_submissions
            WHERE action_id=$1 AND proposal_id=$2 AND submission_version=$3",
            &[&action_id, &proposal_id, &submission_version],
        )
        .await
        .map_err(|_| MutationError::Unavailable)?
        .ok_or(MutationError::PreconditionFailed)?;
    let state: String = row.get(0);
    let withdrawn: bool = row.get(1);
    let accepted: bool = row.get(2);
    let code: Option<String> = row.get(3);
    let reason = code
        .as_deref()
        .filter(|code| HANDOFF_FAILURE_REASONS.contains(code));
    Ok(match (state.as_str(), reason) {
        ("failed", Some(reason)) => serde_json::json!({"state":"failed","reason":reason}),
        _ if accepted => serde_json::json!({"state":"accepted"}),
        ("failed", None) => serde_json::json!({"state":"failed","reason":"unspecified"}),
        ("cancelled", _) => serde_json::json!({"state":"withdrawn"}),
        _ if withdrawn => serde_json::json!({"state":"withdrawn"}),
        _ => serde_json::json!({"state":"pending"}),
    })
}

/// Read the exact accepted correlation with the current request contract,
/// without treating worker state as authority.
pub(crate) async fn load_status_binding(
    client: &impl GenericClient,
    registry: &CompiledRegistry,
    action_id: &str,
    proposal_id: Uuid,
    frozen: &ProposalSnapshot,
) -> Result<Option<ReviewRequestAccepted>, MutationError> {
    load_status_binding_inner(client, registry, action_id, proposal_id, frozen, false).await
}

/// Read the exact retained correlation for display-free status. The original
/// frozen request and any accepted binding govern this metadata read.
/// Cancellation keeps the original accepted binding while it settles.
/// Eligibility to dispatch or resume the Review is independent of this read.
pub(crate) async fn load_review_status_binding(
    client: &impl GenericClient,
    registry: &CompiledRegistry,
    document: &ProposalDocument,
    frozen: &ProposalSnapshot,
) -> Result<Option<ReviewRequestAccepted>, MutationError> {
    load_status_binding_inner(
        client,
        registry,
        &document.action_id,
        document.proposal_id,
        frozen,
        true,
    )
    .await
}

async fn load_status_binding_inner(
    client: &impl GenericClient,
    registry: &CompiledRegistry,
    action_id: &str,
    proposal_id: Uuid,
    frozen: &ProposalSnapshot,
    allow_previous_initiator: bool,
) -> Result<Option<ReviewRequestAccepted>, MutationError> {
    let row = client
        .query_opt(
            &format!(
                "SELECT {REVIEW_BINDING_COLUMNS}
                   FROM registry_internal.registry_proposal_review_submissions s
                  WHERE action_id=$1 AND proposal_id=$2 AND submission_version=$3"
            ),
            &[&action_id, &proposal_id, &i64::from(frozen.version().get())],
        )
        .await
        .map_err(|_| MutationError::Unavailable)?
        .ok_or(MutationError::PreconditionFailed)?;
    verify_retained_review_binding(
        registry.registry_id(),
        &ReviewSubmissionReference {
            action_id,
            proposal_id,
            version: i64::from(frozen.version().get()),
            effect_digest: frozen.effect_digest().as_str(),
            requirement: Some(frozen.review_requirement()),
        },
        &row,
        allow_previous_initiator,
    )
}

struct ReviewSubmissionReference<'a> {
    action_id: &'a str,
    proposal_id: Uuid,
    version: i64,
    effect_digest: &'a str,
    requirement: Option<&'a CompiledProposalReview>,
}

fn verify_retained_review_binding(
    registry_id: &str,
    submission: &ReviewSubmissionReference<'_>,
    row: &Row,
    allow_previous_initiator: bool,
) -> Result<Option<ReviewRequestAccepted>, MutationError> {
    let stored_request: Value = row.get(3);
    let create = ReviewCreateRequest::deserialize(&stored_request)
        .map_err(|_| MutationError::PreconditionFailed)?;
    let context_reference = format!(
        "breg:{}:{}:{}:{}",
        registry_id, submission.action_id, submission.proposal_id, submission.version
    );
    let stored_digest = SubmissionDigest::parse(&row.get::<_, String>(5))
        .map_err(|_| MutationError::PreconditionFailed)?;
    let accepted = row
        .get::<_, Option<Value>>(6)
        .map(serde_json::from_value::<registry_review_client::ReviewRequestAccepted>)
        .transpose()
        .map_err(|_| MutationError::PreconditionFailed)?;
    if let Some(requirement) = submission.requirement {
        let CompiledProposalReview::Required {
            authority,
            source,
            policy,
        } = requirement
        else {
            return Err(MutationError::PreconditionFailed);
        };
        if row.get::<_, String>(0) != *authority
            || create.subject.source != *source
            || create.policy != *policy
        {
            return Err(MutationError::PreconditionFailed);
        }
    }
    if row.get::<_, String>(1) != submission.effect_digest
        || row.get::<_, Value>(2)
            != serde_json::to_value(&create.policy).map_err(|_| MutationError::Unavailable)?
        || create.subject.subject_type != "proposal"
        || create.subject.id != submission.proposal_id.to_string()
        || create.subject.version != submission.version.to_string()
        || create.subject.digest.as_str() != submission.effect_digest
        || !matches!(&create.context,registry_review_client::ReviewContext::CurrentSource { binding }
                if binding.reference == context_reference)
        || accepted.as_ref().is_some_and(|accepted| {
            accepted.request_id.is_nil()
                || accepted.subject.check().is_err()
                || accepted.policy.check().is_err()
                || accepted.subject != create.subject
                || !create.policy.matches(&accepted.policy)
        })
    {
        return Err(MutationError::PreconditionFailed);
    }
    let producer: String = row.get(4);
    if allow_previous_initiator
        && create
            .initiator
            .as_ref()
            .is_some_and(|initiator| initiator.principal_claim.is_empty())
    {
        verify_previous_submission_digest(
            &producer,
            registry_id,
            &create,
            &stored_request,
            &stored_digest,
            accepted.as_ref(),
        )?;
    } else {
        stored_submission_digest_compatibility(
            &producer,
            registry_id,
            &create,
            &stored_digest,
            accepted.as_ref(),
        )?;
    }
    Ok(accepted)
}

/// Load the accepted binding only while the source still owns a current,
/// non-withdrawn review acceptance. Status reads intentionally retain their
/// historical correlation through cancellation; task context must not.
pub(crate) async fn load_task_context_binding(
    client: &impl GenericClient,
    registry: &CompiledRegistry,
    action_id: &str,
    proposal_id: Uuid,
    frozen: &ProposalSnapshot,
) -> Result<ReviewRequestAccepted, MutationError> {
    let accepted = load_status_binding(client, registry, action_id, proposal_id, frozen)
        .await?
        .ok_or(MutationError::PreconditionFailed)?;
    let row = client
        .query_opt(
            "SELECT state,withdrawn FROM registry_internal.registry_proposal_review_submissions
            WHERE action_id=$1 AND proposal_id=$2 AND submission_version=$3 FOR SHARE",
            &[&action_id, &proposal_id, &i64::from(frozen.version().get())],
        )
        .await
        .map_err(|_| MutationError::Unavailable)?
        .ok_or(MutationError::PreconditionFailed)?;
    if row.get::<_, String>(0) != "accepted" || row.get::<_, bool>(1) {
        return Err(MutationError::PreconditionFailed);
    }
    Ok(accepted)
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ReviewProgressBinding {
    authority: String,
    producer_id: String,
    accepted: ReviewRequestAccepted,
}

pub(crate) async fn load_progress_binding(
    client: &impl GenericClient,
    registry: &CompiledRegistry,
    action_id: &str,
    proposal_id: Uuid,
    frozen: &ProposalSnapshot,
) -> Result<Option<ReviewProgressBinding>, MutationError> {
    let CompiledProposalReview::Required {
        authority: expected_authority,
        ..
    } = frozen.review_requirement()
    else {
        return Ok(None);
    };
    let row = client
        .query_opt(
            "SELECT s.authority,s.producer_id,s.state,s.withdrawn,s.accepted_binding,
                    NOT EXISTS (SELECT 1
                        FROM registry_internal.registry_proposal_review_results r
                        WHERE r.action_id=s.action_id
                          AND r.proposal_id=s.proposal_id
                          AND r.submission_version=s.submission_version)
               FROM registry_internal.registry_proposal_review_submissions s
              WHERE s.action_id=$1 AND s.proposal_id=$2 AND s.submission_version=$3
              FOR SHARE",
            &[&action_id, &proposal_id, &i64::from(frozen.version().get())],
        )
        .await
        .map_err(|_| MutationError::Unavailable)?
        .ok_or(MutationError::PreconditionFailed)?;
    // The local status already validates retained correlation. Only a live
    // acceptance needs the current request contract for a provider lookup.
    if row.get::<_, String>(2) != "accepted" || row.get::<_, bool>(3) || !row.get::<_, bool>(5) {
        return Ok(None);
    }
    let Some(accepted) =
        load_status_binding(client, registry, action_id, proposal_id, frozen).await?
    else {
        return Ok(None);
    };
    let retained: ReviewRequestAccepted = serde_json::from_value(
        row.get::<_, Option<Value>>(4)
            .ok_or(MutationError::PreconditionFailed)?,
    )
    .map_err(|_| MutationError::PreconditionFailed)?;
    if row.get::<_, String>(0) != *expected_authority || retained != accepted {
        return Ok(None);
    }
    Ok(Some(ReviewProgressBinding {
        authority: expected_authority.clone(),
        producer_id: row.get(1),
        accepted,
    }))
}

pub(crate) async fn load_accepted_binding(
    client: &impl GenericClient,
    action_id: &str,
    proposal_id: Uuid,
    submission_version: i64,
    proposal_digest: &str,
) -> Result<(String, ReviewRequestAccepted), MutationError> {
    let row = client
        .query_opt(
            "SELECT authority,accepted_binding
               FROM registry_internal.registry_proposal_review_submissions
              WHERE action_id=$1 AND proposal_id=$2 AND submission_version=$3
                AND proposal_digest=$4 AND state='accepted'",
            &[
                &action_id,
                &proposal_id,
                &submission_version,
                &proposal_digest,
            ],
        )
        .await
        .map_err(|_| MutationError::Unavailable)?
        .ok_or(MutationError::PreconditionFailed)?;
    let accepted = serde_json::from_value(row.get(1)).map_err(|_| MutationError::Unavailable)?;
    Ok((row.get(0), accepted))
}

pub(crate) const REVIEW_TABLES: &[(&str, &[&str])] = &[
    (
        "registry_proposal_review_ask_announcements",
        &["INSERT", "SELECT", "DELETE"],
    ),
    (
        "registry_proposal_review_asks",
        &["INSERT", "SELECT", "UPDATE"],
    ),
    (
        "registry_proposal_review_ask_answers",
        &["INSERT", "SELECT", "UPDATE"],
    ),
    ("registry_proposal_form_entries", &["INSERT", "SELECT"]),
    (
        "registry_proposal_review_ask_form_entries",
        &["INSERT", "SELECT"],
    ),
    ("registry_proposal_review_ask_files", &["INSERT", "SELECT"]),
    (
        "registry_proposal_review_ask_feed_events",
        &["INSERT", "SELECT", "DELETE"],
    ),
    (
        "registry_proposal_review_ask_feed_checkpoints",
        &["INSERT", "SELECT", "UPDATE"],
    ),
    (
        "registry_proposal_review_submissions",
        &["INSERT", "SELECT", "UPDATE"],
    ),
    (
        "registry_proposal_review_completions",
        &["INSERT", "SELECT", "UPDATE", "DELETE"],
    ),
    (
        "registry_proposal_review_results",
        &["INSERT", "SELECT", "UPDATE"],
    ),
    (
        "registry_proposal_review_feed_checkpoints",
        &["INSERT", "SELECT", "UPDATE"],
    ),
    (
        "registry_proposal_application_jobs",
        &["INSERT", "SELECT", "UPDATE"],
    ),
];

pub(crate) const INDEXES: &[crate::postgres::prepared_indexes::StaticInternalIndexSpec] = &[
    crate::postgres::prepared_indexes::InternalIndexSpec::static_ref(
        "registry_internal",
        "registry_proposal_review_submission_jobs",
        "registry_internal.registry_proposal_review_submissions",
        "CREATE INDEX registry_proposal_review_submission_jobs
             ON registry_internal.registry_proposal_review_submissions
             (next_attempt_at, created_at)
             WHERE state IN ('pending','submitting','uncertain')",
    ),
    crate::postgres::prepared_indexes::InternalIndexSpec::static_ref(
        "registry_internal",
        "registry_proposal_review_completion_reconcile",
        "registry_internal.registry_proposal_review_completions",
        "CREATE INDEX registry_proposal_review_completion_reconcile
             ON registry_internal.registry_proposal_review_completions
             (state, received_at) WHERE state IN ('pending','unmatched')",
    ),
];

pub(crate) async fn install(
    client: &impl GenericClient,
    runtime_role: &SqlIdentifier,
) -> Result<(), MutationError> {
    client
        .batch_execute(
            "CREATE TABLE IF NOT EXISTS registry_internal.registry_proposal_review_submissions (
                 action_id text NOT NULL CHECK (action_id <> ''),
                 proposal_id uuid NOT NULL,
                 submission_version bigint NOT NULL CHECK (submission_version BETWEEN 1 AND 4294967295),
                 proposal_digest text NOT NULL CHECK (proposal_digest ~ '^sha256:[0-9a-f]{64}$'),
                 job_id uuid NOT NULL UNIQUE,
                 authority text NOT NULL CHECK (authority <> '' AND octet_length(authority) <= 128),
                 producer_id text NOT NULL CHECK (producer_id <> '' AND octet_length(producer_id) <= 128),
                 policy_id text NOT NULL CHECK (policy_id <> '' AND octet_length(policy_id) <= 128),
                 expected_policy jsonb NOT NULL CHECK (jsonb_typeof(expected_policy) = 'object'),
                 idempotency_key text NOT NULL UNIQUE CHECK (
                     idempotency_key <> '' AND octet_length(idempotency_key) <= 128
                 ),
                 create_request jsonb NOT NULL CHECK (
                     jsonb_typeof(create_request) = 'object'
                     AND octet_length(create_request::text) <= 98304
                 ),
                 expected_submission_digest text NOT NULL
                     CHECK (expected_submission_digest ~ '^sha256:[0-9a-f]{64}$'),
                 on_approved_mode text NOT NULL CHECK (on_approved_mode IN ('manual','automatic')),
                 executor text CHECK (executor IS NULL OR (executor <> '' AND octet_length(executor) <= 128)),
                 state text NOT NULL CHECK (state IN
                     ('pending','submitting','accepted','uncertain','cancelling','cancelled','failed')),
                 accepted_binding jsonb CHECK (
                     accepted_binding IS NULL OR (
                         jsonb_typeof(accepted_binding) = 'object'
                         AND octet_length(accepted_binding::text) <= 8192
                     )
                 ),
                 attempt_count integer NOT NULL DEFAULT 0 CHECK (attempt_count BETWEEN 0 AND 1000),
                 withdrawn boolean NOT NULL DEFAULT false,
                 recovery_deadline timestamptz NOT NULL
                     DEFAULT (transaction_timestamp()+interval '30 days'),
                 result_poll_attempts integer NOT NULL DEFAULT 0
                     CHECK (result_poll_attempts BETWEEN 0 AND 1000),
                 next_result_poll_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
                 next_attempt_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
                 lease_until timestamptz,
                 last_error_code text CHECK (
                     last_error_code IS NULL OR
                     (last_error_code <> '' AND octet_length(last_error_code) <= 128)
                 ),
                 created_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
                 updated_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
                 PRIMARY KEY (action_id, proposal_id, submission_version),
                 FOREIGN KEY (action_id, proposal_id, submission_version)
                     REFERENCES registry_internal.registry_proposal_submissions,
                 CHECK ((on_approved_mode = 'manual' AND executor IS NULL)
                     OR (on_approved_mode = 'automatic' AND executor IS NOT NULL)),
                 CHECK ((state IN ('accepted','cancelling') AND accepted_binding IS NOT NULL)
                     OR state NOT IN ('accepted','cancelling'))
             );
             -- The public reason a remote-refused hand-off reads on the
             -- Proposal: one allowlisted authority code, never its text.
             ALTER TABLE registry_internal.registry_proposal_review_submissions
                 ADD COLUMN IF NOT EXISTS refusal_code text CHECK (refusal_code IS NULL OR refusal_code IN
                     ('review.initiator-required','review.initiator-excluded',
                      'review.policy-mismatch','review.refused'));
             CREATE TABLE IF NOT EXISTS registry_internal.registry_proposal_review_completions (
                 authority text NOT NULL CHECK (authority <> '' AND octet_length(authority) <= 128),
                 event_id uuid NOT NULL,
                 review_request_id uuid NOT NULL,
                 result_id uuid NOT NULL,
                 completed_at timestamptz NOT NULL,
                 state text NOT NULL CHECK (state IN
                     ('pending','correlated','unmatched','applied','exhausted')),
                 received_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
                 expires_at timestamptz NOT NULL,
                 PRIMARY KEY (authority, event_id),
                 CHECK (expires_at > received_at)
             );
             CREATE TABLE IF NOT EXISTS registry_internal.registry_proposal_review_results (
                 action_id text NOT NULL,
                 proposal_id uuid NOT NULL,
                 submission_version bigint NOT NULL CHECK (submission_version BETWEEN 1 AND 4294967295),
                 authority text NOT NULL CHECK (authority <> '' AND octet_length(authority) <= 128),
                 result_id uuid NOT NULL,
                 result jsonb NOT NULL,
                 status text NOT NULL CHECK (status IN
                     ('approved','rejected','changes-requested','answered','cancelled','superseded')),
                 completed_at timestamptz NOT NULL,
                 available_until timestamptz NOT NULL,
                 verified_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
                 PRIMARY KEY (action_id, proposal_id, submission_version),
                 UNIQUE (authority, result_id),
                 FOREIGN KEY (action_id, proposal_id, submission_version)
                     REFERENCES registry_internal.registry_proposal_review_submissions,
                 CHECK (available_until > completed_at),
                 CONSTRAINT registry_proposal_review_results_result_size CHECK (
                     jsonb_typeof(result)='object'
                     AND octet_length(result::text)<=1048576
                 )
             );
             CREATE TABLE IF NOT EXISTS registry_internal.registry_proposal_review_feed_checkpoints (
                 authority text PRIMARY KEY CHECK (authority <> '' AND octet_length(authority) <= 128),
                 cursor uuid,
                 updated_at timestamptz NOT NULL DEFAULT transaction_timestamp()
             );
             CREATE TABLE IF NOT EXISTS registry_internal.registry_proposal_application_jobs (
                 action_id text NOT NULL,
                 proposal_id uuid NOT NULL,
                 submission_version bigint NOT NULL CHECK (submission_version BETWEEN 1 AND 4294967295),
                 job_id uuid NOT NULL UNIQUE,
                 proposal_digest text NOT NULL CHECK (proposal_digest ~ '^sha256:[0-9a-f]{64}$'),
                 result_id uuid,
                 executor text NOT NULL CHECK (executor <> '' AND octet_length(executor) <= 128),
                 maximum_attempts integer NOT NULL CHECK (maximum_attempts BETWEEN 1 AND 1000),
                 system_grant_revision text NOT NULL CHECK (system_grant_revision ~ '^sha256:[0-9a-f]{64}$'),
                 state text NOT NULL CHECK (state IN ('queued','applying','applied','blocked','cancelled')),
                 attempt_count integer NOT NULL DEFAULT 0 CHECK (attempt_count BETWEEN 0 AND 1000),
                 next_attempt_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
                 claim_token uuid,
                 last_error_code text CHECK (
                     last_error_code IS NULL OR
                     (last_error_code <> '' AND octet_length(last_error_code) <= 128)
                 ),
                 action_href text CHECK (
                     action_href IS NULL OR
                     (action_href <> '' AND octet_length(action_href) <= 2048)
                 ),
                 action_if_match text CHECK (
                     action_if_match IS NULL OR
                     (action_if_match <> '' AND octet_length(action_if_match) <= 1024)
                 ),
                 application_id uuid,
                 receipt_recovered boolean NOT NULL DEFAULT false,
                 created_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
                 updated_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
                 PRIMARY KEY (action_id, proposal_id, submission_version),
                 FOREIGN KEY (action_id, proposal_id, submission_version)
                     REFERENCES registry_internal.registry_proposal_submissions,
                 CHECK ((state = 'applied' AND application_id IS NOT NULL)
                     OR (state <> 'applied' AND application_id IS NULL)),
                 CONSTRAINT registry_proposal_application_jobs_receipt_recovered_check
                     CHECK (NOT receipt_recovered OR state = 'applied'),
                 CONSTRAINT registry_proposal_application_jobs_action_binding_check
                     CHECK ((action_href IS NULL) = (action_if_match IS NULL))
             );",
        )
        .await
        .map_err(|_| MutationError::Unavailable)?;
    crate::postgres::prepared_indexes::ensure_static_internal_indexes(client, INDEXES)
        .await
        .map_err(|_| MutationError::Unavailable)?;
    asks::install(client).await?;
    let revoke_grantees = crate::postgres::RuntimeRevoke::detect(client, runtime_role)
        .await
        .map_err(|_| MutationError::Unavailable)?
        .with_public();
    for (table, privileges) in REVIEW_TABLES {
        let role = runtime_role.as_str();
        client
            .batch_execute(&format!(
                "REVOKE ALL ON registry_internal.{table} FROM {revoke_grantees};
                 GRANT {} ON registry_internal.{table} TO \"{role}\";",
                privileges.join(", ")
            ))
            .await
            .map_err(|_| MutationError::Unavailable)?;
    }
    Ok(())
}

/// The most submission versions a resubmission compares to name its changed
/// inputs. A longer run since the last accepted review names none.
const MAXIMUM_COMPARED_VERSIONS: i64 = 32;

/// The members of a frozen version that hold neither its reviewed effect nor
/// anything its inputs determine: bookkeeping that differs between versions,
/// including the Proposal's own input revision, which every Revise advances.
const VERSION_BOOKKEEPING: [&str; 9] = [
    "submissionVersion",
    "inputRevision",
    "effectDigest",
    "combinedSnapshotBytes",
    "submittedBy",
    "submittedAt",
    "submittedProfile",
    "contextSchemaRevision",
    "submitGuards",
];

/// Everything a frozen version's effect holds that its inputs do not
/// determine: its targets and their base revisions, the values each change
/// replaces, every value the server generates, and every binding, policy and
/// attachment. Only the inputs, the copies of them that application
/// preconditions and reference bindings keep, and the other values a
/// declarative plan writes, which come from inputs and the reviewed plan
/// alone, are left out. A Create
/// reserves a new Record identifier on every Submit, so a reserved identifier
/// is compared by the effect that reserved it. `generated` says whether a
/// Record type's field is generated by the server. None when the version
/// cannot be read this way.
fn frozen_beyond_inputs(
    snapshot: &ProposalSnapshot,
    generated: &dyn Fn(&str, &str) -> bool,
) -> Option<Value> {
    let mut value = serde_json::to_value(snapshot).ok()?;
    let object = value.as_object_mut()?;
    object.remove("inputs");
    // The Records that reference inputs name, repeated from the inputs. An
    // effect's own target and a guarded Record are still compared.
    object.remove("inputTargets");
    for member in VERSION_BOOKKEEPING {
        object.remove(member);
    }
    // Application preconditions repeat the input values they check.
    if let Some(preconditions) = object
        .get_mut("applicationPreconditions")
        .and_then(Value::as_object_mut)
    {
        preconditions.remove("inputValues");
    }
    let mut reserved = BTreeMap::new();
    for effect in object
        .get_mut("effects")
        .and_then(Value::as_array_mut)
        .into_iter()
        .flatten()
    {
        let effect_id = effect.get("id")?.as_str()?.to_owned();
        let target = effect.get("target")?;
        let entity = target.get("entity_id")?.as_str()?.to_owned();
        if let Some(reserved_id) = target.get("reserved_record_id") {
            reserved.insert(
                reserved_id.as_str()?.to_owned(),
                format!("reserved-by-effect:{effect_id}"),
            );
        }
        for change in effect
            .get_mut("fieldChanges")
            .and_then(Value::as_array_mut)
            .into_iter()
            .flatten()
        {
            let field = change.get("field")?.as_str()?.to_owned();
            if !generated(&entity, &field) {
                change.as_object_mut()?.remove("after");
            }
        }
    }
    replace_strings(&mut value, &reserved);
    Some(value)
}

/// Replace every string in `value` that `replacements` names.
fn replace_strings(value: &mut Value, replacements: &BTreeMap<String, String>) {
    match value {
        Value::String(text) => {
            if let Some(replacement) = replacements.get(text.as_str()) {
                replacement.clone_into(text);
            }
        }
        Value::Array(items) => items
            .iter_mut()
            .for_each(|item| replace_strings(item, replacements)),
        Value::Object(members) => members
            .values_mut()
            .for_each(|member| replace_strings(member, replacements)),
        _ => {}
    }
}

/// The names of the inputs changed across `versions`, the version the review
/// authority accepted first and the resubmitted one last, compared pair by
/// pair. None when a version was planned by a Rhai planner (which may read the
/// date or other Records), when anything beyond the inputs moved between two
/// versions, or when more than
/// [`registry_review_protocol::MAXIMUM_CHANGED_INPUTS`] names changed.
fn inputs_changed_across(
    versions: &[&ProposalSnapshot],
    generated: &dyn Fn(&str, &str) -> bool,
) -> Option<Vec<String>> {
    if versions.iter().any(|version| {
        version
            .planning_binding()
            .is_some_and(|binding| binding.kind() != FrozenPlannerKind::Declarative)
    }) {
        return None;
    }
    let mut changed = std::collections::BTreeSet::new();
    for pair in versions.windows(2) {
        let (before, after) = (pair[0], pair[1]);
        if frozen_beyond_inputs(before, generated)? != frozen_beyond_inputs(after, generated)? {
            return None;
        }
        let (before, after) = (before.inputs(), after.inputs());
        changed.extend(
            after
                .keys()
                .chain(before.keys())
                .filter(|name| after.get(*name) != before.get(*name))
                .cloned(),
        );
    }
    (changed.len() <= registry_review_protocol::MAXIMUM_CHANGED_INPUTS)
        .then(|| changed.into_iter().collect())
}

/// On a resubmission, the names of the inputs whose frozen values changed since
/// the latest earlier version the same review authority, producer and policy
/// accepted, never the values, so the review provider can decide whether that
/// review's approvals still hold. The submission digest that review was accepted
/// under goes with them, so the provider can tell whether the round it holds is
/// the one these names were compared with. Every version since then is compared
/// in turn, because one that never reached the provider leaves the accepted
/// review as the provider's latest. No accepted version, an erased or
/// unreadable acceptance or snapshot, more than [`MAXIMUM_COMPARED_VERSIONS`]
/// versions, and every case [`inputs_changed_across`] refuses name none, which
/// the provider treats as a change it cannot narrow.
async fn changed_inputs_since_accepted_review(
    transaction: &Transaction<'_>,
    registry: &CompiledRegistry,
    action_id: &str,
    proposal_id: Uuid,
    proposal: &ProposalSnapshot,
    (authority, producer_id, policy_id): (&str, &str, &str),
) -> Result<Option<(Vec<String>, SubmissionDigest)>, MutationError> {
    let version = i64::from(proposal.version().get());
    let Some(row) = transaction
        .query_opt(
            "SELECT submission_version,accepted_binding->>'submissionDigest'
               FROM registry_internal.registry_proposal_review_submissions
              WHERE action_id=$1 AND proposal_id=$2 AND submission_version<$3
                AND accepted_binding IS NOT NULL
                AND authority=$4 AND producer_id=$5 AND policy_id=$6
              ORDER BY submission_version DESC LIMIT 1",
            &[
                &action_id,
                &proposal_id,
                &version,
                &authority,
                &producer_id,
                &policy_id,
            ],
        )
        .await
        .map_err(|_| MutationError::Unavailable)?
    else {
        return Ok(None);
    };
    let accepted: i64 = row.get(0);
    let Some(compared) = row
        .get::<_, Option<String>>(1)
        .and_then(|digest| SubmissionDigest::parse(&digest).ok())
    else {
        return Ok(None);
    };
    if version - accepted > MAXIMUM_COMPARED_VERSIONS {
        return Ok(None);
    }
    let rows = transaction
        .query(
            "SELECT snapshot FROM registry_internal.registry_proposal_submissions
              WHERE action_id=$1 AND proposal_id=$2
                AND submission_version>=$3 AND submission_version<$4
              ORDER BY submission_version",
            &[&action_id, &proposal_id, &accepted, &version],
        )
        .await
        .map_err(|_| MutationError::Unavailable)?;
    if i64::try_from(rows.len()).ok() != Some(version - accepted) {
        return Ok(None);
    }
    let mut earlier = Vec::with_capacity(rows.len());
    for row in rows {
        let Some(snapshot) = row
            .get::<_, Option<Value>>(0)
            .and_then(|snapshot| ProposalSnapshot::from_stored(snapshot).ok())
        else {
            return Ok(None);
        };
        earlier.push(snapshot);
    }
    let versions = earlier
        .iter()
        .chain(std::iter::once(proposal))
        .collect::<Vec<_>>();
    let generated = |entity: &str, field: &str| {
        registry.entities().get(entity).is_none_or(|entity| {
            entity
                .generated_fields()
                .any(|generated| generated.id == field)
        })
    };
    Ok(inputs_changed_across(&versions, &generated).map(|changed| (changed, compared)))
}

#[allow(clippy::too_many_arguments)] // Preserve each source and authority binding explicitly.
pub(crate) async fn enqueue_submission(
    transaction: &Transaction<'_>,
    registry: &CompiledRegistry,
    action_id: &str,
    proposal_id: Uuid,
    proposal: &ProposalSnapshot,
    title: Option<&str>,
    requester_reference: &str,
    initiator: Option<&registry_review_client::HumanIdentity>,
    authorities: &ReviewAuthorityRegistry,
) -> Result<(), MutationError> {
    let CompiledProposalReview::Required {
        authority,
        source,
        policy,
    } = proposal.review_requirement()
    else {
        return Ok(());
    };
    let registry_id = registry.registry_id();
    let (producer_id, recovery_days) = authorities
        .submission_binding(authority)
        .ok_or(MutationError::Unavailable)?;
    let source_reference = format!(
        "breg:{registry_id}:{action_id}:{proposal_id}:{}",
        proposal.version().get()
    );
    let first_submitted_at =
        crate::proposal_store::first_submitted_at(transaction, action_id, proposal_id).await?;
    let (changed_inputs, compared_submission_digest) = changed_inputs_since_accepted_review(
        transaction,
        registry,
        action_id,
        proposal_id,
        proposal,
        (authority, producer_id, &policy.id),
    )
    .await?
    .unzip();
    let create = ReviewCreateRequest {
        policy: policy.clone(),
        subject: SubjectBinding {
            source: source.clone(),
            subject_type: "proposal".to_owned(),
            id: proposal_id.to_string(),
            version: proposal.version().get().to_string(),
            digest: registry_review_client::ContentDigest::parse(proposal.effect_digest().as_str())
                .map_err(|_| MutationError::Unavailable)?,
        },
        requester_reference: requester_reference.to_owned(),
        title: title.filter(|title| !title.is_empty()).map(str::to_owned),
        first_submitted_at,
        initiator: initiator.cloned(),
        changed_inputs,
        compared_submission_digest,
        work: None,
        context: registry_review_client::ReviewContext::CurrentSource {
            binding: SourceContextBinding {
                reference: source_reference,
            },
        },
        result_constraints: None,
    };
    let expected_digest = submission_digest(producer_id, source, &create)
        .map_err(|_| MutationError::InvalidRequest)?;
    let job_id = Uuid::new_v4();
    let idempotency_key = format!("breg-review-{job_id}");
    let create_value = serde_json::to_value(&create).map_err(|_| MutationError::Unavailable)?;
    let mode = if proposal.application_policy().is_automatic() {
        "automatic"
    } else {
        "manual"
    };
    let executor = proposal
        .application_policy()
        .is_automatic()
        .then_some("builtin");
    let inserted = transaction
        .execute(
            "INSERT INTO registry_internal.registry_proposal_review_submissions
             (action_id, proposal_id, submission_version, proposal_digest,
              job_id, authority, producer_id, policy_id, idempotency_key, create_request,
              expected_submission_digest, on_approved_mode, executor, state,recovery_deadline,expected_policy)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,'pending',
                     transaction_timestamp()+($14::bigint * interval '1 day'),$15)
             ON CONFLICT DO NOTHING",
            &[
                &action_id,
                &proposal_id,
                &i64::from(proposal.version().get()),
                &proposal.effect_digest().as_str(),
                &job_id,
                &authority,
                &producer_id,
                &policy.id,
                &idempotency_key,
                &create_value,
                &expected_digest.as_str(),
                &mode,
                &executor,
                &i64::from(recovery_days),
                &serde_json::to_value(policy).map_err(|_|MutationError::Unavailable)?,
            ],
        )
        .await
        .map_err(|_| MutationError::Unavailable)?;
    if inserted != 1 {
        let row = transaction
            .query_one(
                "SELECT proposal_digest, authority, producer_id, policy_id, create_request,
                        expected_submission_digest, on_approved_mode, executor, expected_policy
                   FROM registry_internal.registry_proposal_review_submissions
                  WHERE action_id=$1 AND proposal_id=$2 AND submission_version=$3",
                &[
                    &action_id,
                    &proposal_id,
                    &i64::from(proposal.version().get()),
                ],
            )
            .await
            .map_err(|_| MutationError::Unavailable)?;
        let exact = row.get::<_, String>(0) == proposal.effect_digest().as_str()
            && row.get::<_, String>(1) == *authority
            && row.get::<_, String>(2) == producer_id
            && row.get::<_, String>(3) == policy.id
            && row.get::<_, Value>(4) == create_value
            && row.get::<_, String>(5) == expected_digest.as_str()
            && row.get::<_, String>(6) == mode
            && row.get::<_, Option<String>>(7).as_deref() == executor
            && row.get::<_, Value>(8)
                == serde_json::to_value(policy).map_err(|_| MutationError::Unavailable)?;
        if !exact {
            return Err(MutationError::IdempotencyConflict);
        }
    }
    Ok(())
}

const CLOSE_APPLICATION_JOBS_SQL: &str =
    "UPDATE registry_internal.registry_proposal_application_jobs j
    SET state='cancelled',claim_token=NULL,updated_at=transaction_timestamp()
    WHERE j.state IN ('queued','applying','blocked')";

/// Close every unapplied application job of a Proposal being cancelled, or
/// whose submitted version is being revised or rebased, in that lifecycle
/// transaction. A closed job is never claimed or recovered again.
pub(crate) async fn close_application_jobs(
    transaction: &impl GenericClient,
    action_id: &str,
    proposal_id: Uuid,
) -> Result<(), MutationError> {
    transaction
        .execute(
            &format!("{CLOSE_APPLICATION_JOBS_SQL} AND j.action_id=$1 AND j.proposal_id=$2"),
            &[&action_id, &proposal_id],
        )
        .await
        .map_err(|_| MutationError::Unavailable)?;
    Ok(())
}

/// Queue the engine's own authority. This row contains no author credential.
pub(crate) async fn enqueue_automatic_application(
    transaction: &Transaction<'_>,
    action_id: &str,
    proposal_id: Uuid,
    proposal: &ProposalSnapshot,
) -> Result<(), MutationError> {
    if !proposal.application_policy().is_automatic() {
        return Err(MutationError::InvalidRequest);
    }
    let grant = proposal
        .system_grant_revision()
        .ok_or(MutationError::PreconditionFailed)?;
    let maximum = i32::from(proposal.application_policy().maximum_attempts());
    let version = i64::from(proposal.version().get());
    transaction
        .execute(
            "INSERT INTO registry_internal.registry_proposal_application_jobs
        (action_id,proposal_id,submission_version,job_id,proposal_digest,result_id,executor,
         maximum_attempts,system_grant_revision,state)
        SELECT $1,$2,$3,$4,$5,r.result_id,'builtin',$6,$7,'queued'
        FROM (SELECT 1) anchor LEFT JOIN registry_internal.registry_proposal_review_results r
          ON r.action_id=$1 AND r.proposal_id=$2 AND r.submission_version=$3
        ON CONFLICT DO NOTHING",
            &[
                &action_id,
                &proposal_id,
                &version,
                &Uuid::new_v4(),
                &proposal.effect_digest().as_str(),
                &maximum,
                &grant,
            ],
        )
        .await
        .map_err(|_| MutationError::Unavailable)?;
    let row = transaction
        .query_one(
            "SELECT proposal_digest,maximum_attempts,system_grant_revision,state,attempt_count
        FROM registry_internal.registry_proposal_application_jobs
        WHERE action_id=$1 AND proposal_id=$2 AND submission_version=$3",
            &[&action_id, &proposal_id, &version],
        )
        .await
        .map_err(|_| MutationError::Unavailable)?;
    if row.get::<_, String>(0) != proposal.effect_digest().as_str()
        || row.get::<_, String>(2) != grant
        || !crate::mutation::application_budget_matches(
            proposal.application_policy().maximum_attempts(),
            row.get(3),
            row.get(4),
            row.get(1),
        )
    {
        return Err(MutationError::IdempotencyConflict);
    }
    Ok(())
}

// An operator can retry after restoring a dependency, resolving identifier
// exhaustion, or correcting an Evidence response BReg did not accept.
// Both persisted counters must stay within the job table's limit.
const RETRYABLE_APPLICATION_JOB: &str = "j.state='blocked' AND (
    (j.attempt_count<=j.maximum_attempts AND j.attempt_count<1000
        AND j.last_error_code IN ('dependency-outage','identifier-exhausted','evidence-not-accepted','source-unavailable','executor-unavailable'))
    OR (j.attempt_count<j.maximum_attempts AND j.last_error_code='lease-expired'))";

/// Retry retained work without changing its immutable plan, job key, or consumed attempts.
pub(crate) async fn submission_work_is_retryable(
    client: &impl GenericClient,
    action_id: &str,
    proposal_id: Uuid,
    version: i64,
) -> Result<bool, MutationError> {
    let sql = format!(
        "SELECT EXISTS (
            SELECT 1 FROM registry_internal.registry_proposal_application_jobs j
            WHERE action_id=$1 AND proposal_id=$2 AND submission_version=$3
              AND {RETRYABLE_APPLICATION_JOB}
            UNION ALL SELECT 1 FROM registry_internal.registry_proposal_review_submissions s
            WHERE action_id=$1 AND proposal_id=$2 AND submission_version=$3 AND NOT withdrawn
              AND state IN ('pending','uncertain','accepted') AND lease_until IS NULL
              AND NOT EXISTS (SELECT 1 FROM registry_internal.registry_proposal_review_results r
                WHERE (r.action_id,r.proposal_id,r.submission_version)=(s.action_id,s.proposal_id,s.submission_version)))"
    );
    client
        .query_one(&sql, &[&action_id, &proposal_id, &version])
        .await
        .map(|row| row.get(0))
        .map_err(|_| MutationError::Unavailable)
}

/// How a blocked job `j` goes back to the queue. The state change and the
/// single extra attempt at exhaustion are atomic, so retries cannot stack.
const REQUEUED_APPLICATION_JOB: &str = "state='queued',claim_token=NULL,last_error_code=NULL,
    maximum_attempts=GREATEST(j.maximum_attempts,j.attempt_count+1),
    next_attempt_at=transaction_timestamp(),updated_at=transaction_timestamp()";

/// Human and operator Retry release the same blocked job.
pub(crate) async fn requeue_application(
    transaction: &Transaction<'_>,
    action_id: &str,
    proposal_id: Uuid,
    version: i64,
) -> Result<u64, tokio_postgres::Error> {
    transaction
        .execute(
            &format!(
                "UPDATE registry_internal.registry_proposal_application_jobs j
                    SET {REQUEUED_APPLICATION_JOB}
                  WHERE action_id=$1 AND proposal_id=$2 AND submission_version=$3
                    AND {RETRYABLE_APPLICATION_JOB}"
            ),
            &[&action_id, &proposal_id, &version],
        )
        .await
}

/// Release the jobs of `proposals` that wait because BReg did not accept
/// Evidence's answer. The activation that calls this adopted another Evidence
/// configuration revision, which is what those jobs wait for, so nobody has
/// to retry them one by one.
pub(crate) async fn requeue_unaccepted_evidence(
    transaction: &Transaction<'_>,
    action_id: &str,
    proposals: &[Uuid],
) -> Result<u64, tokio_postgres::Error> {
    transaction
        .execute(
            &format!(
                "UPDATE registry_internal.registry_proposal_application_jobs j
                    SET {REQUEUED_APPLICATION_JOB}
                   FROM registry_internal.registry_proposal_state s
                  WHERE j.action_id=$1 AND j.proposal_id=ANY($2)
                    AND s.action_id=j.action_id AND s.proposal_id=j.proposal_id
                    AND s.submission_version=j.submission_version
                    AND j.last_error_code='evidence-not-accepted'
                    AND {RETRYABLE_APPLICATION_JOB}"
            ),
            &[&action_id, &proposals],
        )
        .await
}

pub(crate) async fn retry_submission_work(
    transaction: &Transaction<'_>,
    action_id: &str,
    proposal_id: Uuid,
    proposal: &ProposalSnapshot,
) -> Result<(), MutationError> {
    let version = i64::from(proposal.version().get());
    let application = requeue_application(transaction, action_id, proposal_id, version)
        .await
        .map_err(|_| MutationError::Unavailable)?;
    let review=transaction.execute("UPDATE registry_internal.registry_proposal_review_submissions s
        SET next_attempt_at=transaction_timestamp(),next_result_poll_at=transaction_timestamp(),
            last_error_code=NULL,updated_at=transaction_timestamp()
        WHERE action_id=$1 AND proposal_id=$2 AND submission_version=$3 AND NOT withdrawn
          AND state IN ('pending','uncertain','accepted') AND lease_until IS NULL
          AND NOT EXISTS (SELECT 1 FROM registry_internal.registry_proposal_review_results r
            WHERE (r.action_id,r.proposal_id,r.submission_version)=(s.action_id,s.proposal_id,s.submission_version))",
        &[&action_id,&proposal_id,&version]).await.map_err(|_|MutationError::Unavailable)?;
    if application + review == 0 {
        return Err(MutationError::PreconditionFailed);
    }
    Ok(())
}

// Failed rounds still need withdrawal when the source ends them. A retained
// acceptance can be cancelled; an exhausted delivery without one stays failed.
// Do not reopen an already withdrawn failed cancellation on later activations.
// A review can stay open longer than the recovery window of its submission, so
// the window starts again when its cancellation does. A review with a stored
// result is not open, and the next round does not wait for an answer about it.
const SCHEDULE_CANCELLATION_SQL: &str =
    "UPDATE registry_internal.registry_proposal_review_submissions s
    SET withdrawn=true,
        attempt_count=CASE
            WHEN s.accepted_binding IS NOT NULL AND s.state<>'cancelling' THEN 0
            ELSE s.attempt_count
        END,
        recovery_deadline=CASE
            WHEN s.accepted_binding IS NOT NULL AND s.state<>'cancelling'
                AND NOT EXISTS (
                    SELECT 1 FROM registry_internal.registry_proposal_review_results r
                     WHERE (r.action_id,r.proposal_id,r.submission_version)
                           =(s.action_id,s.proposal_id,s.submission_version))
            THEN transaction_timestamp()+(s.recovery_deadline-s.created_at)
            ELSE s.recovery_deadline
        END,
        state=CASE
            WHEN s.accepted_binding IS NOT NULL THEN 'cancelling'
            WHEN s.state='pending' AND s.attempt_count=0 THEN 'cancelled'
            WHEN s.state IN ('submitting','uncertain') THEN 'uncertain'
            ELSE s.state
        END,
        lease_until=NULL,next_attempt_at=transaction_timestamp(),
        updated_at=transaction_timestamp()
    WHERE (s.state NOT IN ('cancelled','failed') OR (s.state='failed' AND NOT s.withdrawn))";

pub(crate) async fn schedule_cancellation(
    transaction: &impl GenericClient,
    action_id: &str,
    proposal_id: Uuid,
    submission_version: i64,
) -> Result<(), MutationError> {
    asks::close_submission(transaction, action_id, proposal_id, submission_version).await?;
    transaction
        .execute(
            &format!(
                "{SCHEDULE_CANCELLATION_SQL}
                AND s.action_id=$1 AND s.proposal_id=$2 AND s.submission_version=$3"
            ),
            &[&action_id, &proposal_id, &submission_version],
        )
        .await
        .map_err(|_| MutationError::Unavailable)?;
    Ok(())
}

/// Withdraw work for the Proposals an activation classified as incompatible.
/// The caller supplies that classification independently of the durable
/// blocked reason, whose application refusal remains dominant until Rebase.
/// Jobs close across versions; only the current submitted Review round is
/// withdrawn. Ordinary lifecycle calls share the same state transitions above.
pub(crate) async fn withdraw_incompatible_proposals(
    transaction: &impl GenericClient,
    action_id: &str,
    proposal_ids: &[Uuid],
) -> Result<(), MutationError> {
    if proposal_ids.is_empty() {
        return Ok(());
    }
    let proposal_ids = proposal_ids.to_vec();
    transaction
        .execute(
            &format!(
                "{CLOSE_APPLICATION_JOBS_SQL} AND EXISTS (
            SELECT 1 FROM registry_internal.registry_proposal_state p
             WHERE p.action_id=$1 AND p.action_id=j.action_id AND p.proposal_id=j.proposal_id
               AND p.state='submitted' AND p.proposal_id=ANY($2::uuid[]))"
            ),
            &[&action_id, &proposal_ids],
        )
        .await
        .map_err(|_| MutationError::Unavailable)?;
    transaction
        .execute(
            &format!(
                "{SCHEDULE_CANCELLATION_SQL} AND EXISTS (
            SELECT 1 FROM registry_internal.registry_proposal_state p
             WHERE p.action_id=$1 AND p.action_id=s.action_id AND p.proposal_id=s.proposal_id
               AND p.submission_version=s.submission_version
               AND p.state='submitted' AND p.proposal_id=ANY($2::uuid[]))"
            ),
            &[&action_id, &proposal_ids],
        )
        .await
        .map_err(|_| MutationError::Unavailable)?;
    for row in transaction.query("SELECT proposal_id,submission_version FROM registry_internal.registry_proposal_state WHERE action_id=$1 AND proposal_id=ANY($2::uuid[])",&[&action_id,&proposal_ids]).await.map_err(|_|MutationError::Unavailable)? {
        asks::close_submission(transaction,action_id,row.get(0),row.get(1)).await?;
    }
    Ok(())
}

#[derive(Clone, Debug)]
pub struct ClaimedReviewSubmission {
    pub attempt_count: i32,
    pub legacy_digest_repairable: bool,
    pub producer_id: String,
    pub action_id: String,
    pub proposal_id: Uuid,
    pub submission_version: i64,
    pub proposal_digest: String,
    pub authority: String,
    pub idempotency_key: String,
    pub request: ReviewCreateRequest,
    pub expected_submission_digest: registry_review_client::SubmissionDigest,
    pub lease_until: DateTime<Utc>,
    pub expected_policy: registry_review_protocol::PolicySelection,
    pub accepted_binding: Option<ReviewRequestAccepted>,
}

pub async fn claim_submission(
    client: &impl GenericClient,
    authority: &str,
    lease_seconds: i64,
) -> Result<Option<ClaimedReviewSubmission>, MutationError> {
    let row = client
        .query_opt(
            "WITH candidate AS (
                 SELECT s.action_id, s.proposal_id, s.submission_version,
                        s.state='pending' AND s.attempt_count=0
                            AND s.accepted_binding IS NULL AND s.updated_at=s.created_at
                            AS legacy_digest_repairable
                   FROM registry_internal.registry_proposal_review_submissions s
                  WHERE next_attempt_at <= transaction_timestamp()
                    AND authority=$2
                    AND recovery_deadline > transaction_timestamp()
                    AND (withdrawn OR EXISTS (
                        SELECT 1 FROM registry_internal.registry_proposal_state p
                         WHERE (p.action_id,p.proposal_id)=(s.action_id,s.proposal_id)
                           AND p.state='submitted' AND p.submission_version=s.submission_version
                           AND p.blocked_reason IS NULL
                    ))
                    AND (state IN ('pending','uncertain')
                         OR (state='submitting' AND lease_until < transaction_timestamp()))
                    AND (
                        withdrawn OR NOT EXISTS (
                            SELECT 1
                             FROM registry_internal.registry_proposal_review_submissions older
                             WHERE older.action_id=s.action_id
                               AND older.proposal_id=s.proposal_id
                               AND older.submission_version<s.submission_version
                               AND older.withdrawn
                               AND older.state IN ('pending','submitting','uncertain','cancelling')
                        )
                    )
                  ORDER BY next_attempt_at, created_at
                  FOR UPDATE SKIP LOCKED LIMIT 1
             )
             UPDATE registry_internal.registry_proposal_review_submissions s
                SET state='submitting', attempt_count=LEAST(attempt_count+1,1000),
                    lease_until=transaction_timestamp()+($1::bigint * interval '1 second'),
                    updated_at=transaction_timestamp()
               FROM candidate c
              WHERE s.action_id=c.action_id
                AND s.proposal_id=c.proposal_id AND s.submission_version=c.submission_version
             RETURNING s.action_id,s.proposal_id,s.submission_version,s.authority,
                       s.idempotency_key,s.create_request,s.expected_submission_digest,
                       s.lease_until,s.expected_policy,s.accepted_binding,s.producer_id,s.attempt_count,
                       s.proposal_digest,c.legacy_digest_repairable",
            &[&lease_seconds, &authority],
        )
        .await
        .map_err(|_| MutationError::Unavailable)?;
    row.map(|row| {
        Ok(ClaimedReviewSubmission {
            attempt_count: row.get(11),
            legacy_digest_repairable: row.get(13),
            producer_id: row.get(10),
            action_id: row.get(0),
            proposal_id: row.get(1),
            submission_version: row.get(2),
            proposal_digest: row.get(12),
            authority: row.get(3),
            idempotency_key: row.get(4),
            request: serde_json::from_value(row.get(5)).map_err(|_| MutationError::Unavailable)?,
            expected_submission_digest: registry_review_client::SubmissionDigest::parse(
                &row.get::<_, String>(6),
            )
            .map_err(|_| MutationError::Unavailable)?,
            lease_until: row.get(7),
            expected_policy: serde_json::from_value(row.get(8))
                .map_err(|_| MutationError::Unavailable)?,
            accepted_binding: row
                .get::<_, Option<serde_json::Value>>(9)
                .map(serde_json::from_value)
                .transpose()
                .map_err(|_| MutationError::Unavailable)?,
        })
    })
    .transpose()
}

/// End a claimed submission whose review request was refused for good, and
/// carry the refusal into the Proposal lifecycle in the same transaction. A
/// withdrawn submission no longer waits on the request, so it records none.
/// Returns false when the claim was lost.
async fn refuse_submission(
    client: &mut tokio_postgres::Client,
    job: &ClaimedReviewSubmission,
    code: &str,
    refusal_code: Option<&str>,
    mutations: &crate::postgres::PostgresRecordMutationService,
) -> Result<bool, MutationError> {
    let transaction = client
        .transaction()
        .await
        .map_err(|_| MutationError::Unavailable)?;
    // Lock the lifecycle row before the review submission, as mutations and
    // result reconciliation do.
    transaction
        .query_opt(
            "SELECT 1 FROM registry_internal.registry_proposal_state
              WHERE action_id=$1 AND proposal_id=$2 FOR UPDATE",
            &[&job.action_id, &job.proposal_id],
        )
        .await
        .map_err(|_| MutationError::Unavailable)?;
    let Some(refused) = transaction
        .query_opt(
            "UPDATE registry_internal.registry_proposal_review_submissions
                SET state='failed',lease_until=NULL,last_error_code=$5,
                    refusal_code=$6,updated_at=transaction_timestamp()
              WHERE action_id=$1 AND proposal_id=$2 AND submission_version=$3
                AND state='submitting' AND lease_until=$4
              RETURNING withdrawn",
            &[
                &job.action_id,
                &job.proposal_id,
                &job.submission_version,
                &job.lease_until,
                &code,
                &refusal_code,
            ],
        )
        .await
        .map_err(|_| MutationError::Unavailable)?
    else {
        return Ok(false);
    };
    if !refused.get::<_, bool>(0) {
        mutations
            .record_review_change(
                &transaction,
                &job.authority,
                &job.action_id,
                job.proposal_id,
                job.submission_version,
                "review-request-refused",
            )
            .await?;
    }
    transaction
        .commit()
        .await
        .map_err(|_| MutationError::Unavailable)?;
    Ok(true)
}

async fn review_connection(pool: &RuntimePool) -> Result<deadpool_postgres::Client, MutationError> {
    pool.get().await.map_err(|_| MutationError::Unavailable)
}

// Always try one full checkout, even after a slow exchange. The stored
// lease or claim token decides who can record the reply. Bound further
// attempts by elapsed time since the claim began to avoid clock skew.
async fn settlement_connection(
    pool: &RuntimePool,
    started: tokio::time::Instant,
    lease_seconds: i64,
) -> Result<deadpool_postgres::Client, MutationError> {
    let lease = Duration::from_secs(
        lease_seconds
            .try_into()
            .map_err(|_| MutationError::Unavailable)?,
    );
    if let Ok(client) = pool.get().await {
        return Ok(client);
    }
    let remaining = lease
        .checked_sub(started.elapsed())
        .ok_or(MutationError::Unavailable)?;
    tokio::time::timeout(remaining, async {
        loop {
            // A failed connection attempt may return without waiting.
            tokio::time::sleep(Duration::from_millis(50)).await;
            if let Ok(client) = pool.get().await {
                return client;
            }
        }
    })
    .await
    .map_err(|_| MutationError::Unavailable)
}

/// What one turn on an authority's due submissions did.
enum SubmissionTurn {
    /// No submission was due.
    Idle,
    /// One submission was sent and its answer recorded.
    Worked,
    /// The authority refused the sign-in. All its due submissions wait.
    SignInRefused(RefusedSignIn),
}

pub async fn run_one_submission(
    pool: &RuntimePool,
    authority: &str,
    review_client: &ReviewClient,
    profile: &str,
    token: &BearerToken,
    lease_seconds: i64,
    mutations: &crate::postgres::PostgresRecordMutationService,
) -> Result<bool, MutationError> {
    let turn = run_submission_turn(
        pool,
        authority,
        review_client,
        profile,
        token,
        lease_seconds,
        mutations,
    )
    .await?;
    Ok(!matches!(turn, SubmissionTurn::Idle))
}

async fn run_submission_turn(
    pool: &RuntimePool,
    authority: &str,
    review_client: &ReviewClient,
    profile: &str,
    token: &BearerToken,
    lease_seconds: i64,
    mutations: &crate::postgres::PostgresRecordMutationService,
) -> Result<SubmissionTurn, MutationError> {
    let client = review_connection(pool).await?;
    let started = tokio::time::Instant::now();
    let Some(mut job) = claim_submission(&**client, authority, lease_seconds).await? else {
        return Ok(SubmissionTurn::Idle);
    };
    job.request
        .check()
        .map_err(|_| MutationError::PreconditionFailed)?;
    let registry_review_client::ReviewContext::CurrentSource { binding } = &job.request.context
    else {
        return Err(MutationError::PreconditionFailed);
    };
    let suffix = format!(
        ":{}:{}:{}",
        job.action_id, job.proposal_id, job.submission_version
    );
    let registry_id = binding
        .reference
        .strip_prefix("breg:")
        .and_then(|reference| reference.strip_suffix(&suffix))
        .filter(|id| !id.is_empty())
        .ok_or(MutationError::PreconditionFailed)?;
    if job.authority != authority
        || job.request.policy != job.expected_policy
        || job.request.subject.subject_type != "proposal"
        || job.request.subject.id != job.proposal_id.to_string()
        || job.request.subject.version != job.submission_version.to_string()
        || job.request.subject.digest.as_str() != job.proposal_digest
        || job.accepted_binding.as_ref().is_some_and(|accepted| {
            accepted.request_id.is_nil()
                || accepted.subject.check().is_err()
                || accepted.policy.check().is_err()
                || accepted.subject != job.request.subject
                || !job.expected_policy.matches(&accepted.policy)
        })
    {
        return Err(MutationError::PreconditionFailed);
    }
    let (compatibility, current_digest) = stored_submission_digest_compatibility(
        &job.producer_id,
        registry_id,
        &job.request,
        &job.expected_submission_digest,
        job.accepted_binding.as_ref(),
    )?;
    if compatibility == StoredSubmissionDigestCompatibility::LegacyRegistryId
        && job.accepted_binding.is_none()
        && job.attempt_count == 1
        && job.legacy_digest_repairable
    {
        // The claim increments attempt_count before returning the job. One is
        // necessary but not sufficient because operator resubmission resets the
        // delivery budget; the candidate flag also requires the untouched
        // initial row. Preserve every possibly delivered digest because its
        // acceptance may exist remotely without a local accepted binding.
        let updated = client
            .execute(
                "UPDATE registry_internal.registry_proposal_review_submissions
                SET expected_submission_digest=$7,updated_at=transaction_timestamp()
              WHERE action_id=$1 AND proposal_id=$2 AND submission_version=$3
                AND state='submitting' AND lease_until=$4
                AND expected_submission_digest=$5 AND producer_id=$6
                AND accepted_binding IS NULL",
                &[
                    &job.action_id,
                    &job.proposal_id,
                    &job.submission_version,
                    &job.lease_until,
                    &job.expected_submission_digest.as_str(),
                    &job.producer_id,
                    &current_digest.as_str(),
                ],
            )
            .await
            .map_err(|_| MutationError::Unavailable)?;
        if updated != 1 {
            return Err(MutationError::PreconditionFailed);
        }
        job.expected_submission_digest = current_digest;
    }
    let proposal_reference =
        registry_review_client::ContentDigest::for_bytes(job.proposal_id.to_string().as_bytes());
    if job.attempt_count == 1 {
        tracing::info!(
            authority,
            proposal_reference = %proposal_reference,
            attempt = job.attempt_count,
            "BReg review handoff started"
        );
    }
    drop(client);
    let response = review_client
        .create_or_recover_request_for_producer(
            ReviewAuth::new(token, profile),
            &job.idempotency_key,
            &job.request,
            &job.expected_submission_digest,
            &job.producer_id,
        )
        .await;
    let mut client = settlement_connection(pool, started, lease_seconds).await?;
    match response {
        Ok(complete) => {
            let refusal = if job
                .accepted_binding
                .as_ref()
                .is_some_and(|accepted| accepted != &complete.value)
            {
                Some("review-acceptance-changed")
            } else if !job.expected_policy.matches(&complete.value.policy) {
                Some("review-policy-changed")
            } else {
                None
            };
            if let Some(code) = refusal {
                refuse_submission(&mut client, &job, code, None, mutations).await?;
                return Ok(SubmissionTurn::Worked);
            }
            let accepted =
                serde_json::to_value(&complete.value).map_err(|_| MutationError::Unavailable)?;
            let updated = client
                .execute(
                    "UPDATE registry_internal.registry_proposal_review_submissions
                        SET state=CASE WHEN withdrawn THEN 'cancelling' ELSE 'accepted' END,
                            accepted_binding=$4,lease_until=NULL,
                            attempt_count=CASE WHEN withdrawn THEN 0 ELSE attempt_count END,
                            last_error_code=NULL,updated_at=transaction_timestamp()
                      WHERE action_id=$1 AND proposal_id=$2 AND submission_version=$3
                        AND state='submitting' AND expected_submission_digest=$5
                        AND lease_until=$6",
                    &[
                        &job.action_id,
                        &job.proposal_id,
                        &job.submission_version,
                        &accepted,
                        &job.expected_submission_digest.as_str(),
                        &job.lease_until,
                    ],
                )
                .await
                .map_err(|_| MutationError::Unavailable)?;
            if updated != 1 {
                return Err(MutationError::PreconditionFailed);
            }
            tracing::info!(
                authority,
                proposal_reference = %proposal_reference,
                attempt = job.attempt_count,
                answer = "accepted",
                "BReg review handoff settled"
            );
        }
        Err(ReviewClientError::ProducerIdentityMismatch {
            expected, actual, ..
        }) => {
            if refuse_submission(
                &mut client,
                &job,
                "producer-identity-mismatch",
                None,
                mutations,
            )
            .await?
            {
                tracing::warn!(
                    configured_producer_id = %expected,
                    provider_producer_id = %actual,
                    "BReg review handoff recorded producer-identity-mismatch; align reviewAuthorities producerId with the provider's trustedProducers identity before new submissions; the provider may retain the mismatched review"
                );
            }
        }
        Err(error) if terminal_submission_error(&error) => {
            if refuse_submission(
                &mut client,
                &job,
                "remote-refused",
                public_refusal_code(&error),
                mutations,
            )
            .await?
            {
                let (status, problem_code) = match &error {
                    ReviewClientError::Problem { status, problem } => {
                        (Some(*status), Some(problem.code.as_str()))
                    }
                    _ => (None, None),
                };
                tracing::warn!(
                    authority,
                    status,
                    problem_code,
                    "BReg review handoff was refused by the review authority and recorded remote-refused; \
                     check the review producer configuration and its grant at the authority; the Proposal reads review-ended and its author revises it"
                );
            }
        }
        Err(error) => {
            let outdated = outdated_authority_error(&error);
            let code = if outdated {
                "remote-outdated"
            } else {
                "remote-uncertain"
            };
            let updated = client
                .execute(
                    "UPDATE registry_internal.registry_proposal_review_submissions
                        SET state='uncertain',lease_until=NULL,last_error_code=$5,
                            next_attempt_at=transaction_timestamp()+interval '5 seconds',
                            updated_at=transaction_timestamp()
                      WHERE action_id=$1 AND proposal_id=$2 AND submission_version=$3
                        AND state='submitting' AND lease_until=$4",
                    &[
                        &job.action_id,
                        &job.proposal_id,
                        &job.submission_version,
                        &job.lease_until,
                        &code,
                    ],
                )
                .await
                .map_err(|_| MutationError::Unavailable)?;
            if let Some(refused) = refused_sign_in(&error) {
                postpone_due_submissions(&client, authority).await?;
                return Ok(SubmissionTurn::SignInRefused(refused));
            }
            if updated == 1 && outdated {
                tracing::warn!(
                    authority,
                    proposal_reference = %proposal_reference,
                    attempt = job.attempt_count,
                    answer = code,
                    "BReg review handoff recorded remote-outdated: the review authority does not know or cannot read a member of the request; \
                     check that the review authority is not older than BReg; BReg sends the same submission again until its recovery deadline"
                );
            } else if updated == 1 {
                tracing::warn!(
                    authority,
                    proposal_reference = %proposal_reference,
                    attempt = job.attempt_count,
                    answer = code,
                    "BReg review handoff recorded remote-uncertain; retry the same submission to recover its acceptance"
                );
            }
        }
    }
    Ok(SubmissionTurn::Worked)
}

/// Let the other due submissions of `authority` wait as long as the one it
/// just refused the sign-in for. They would get the same answer one by one
/// and keep the worker from its other work. None of them was sent, so
/// nothing else about them changes.
async fn postpone_due_submissions(
    client: &tokio_postgres::Client,
    authority: &str,
) -> Result<(), MutationError> {
    client
        .execute(
            "UPDATE registry_internal.registry_proposal_review_submissions
                SET next_attempt_at=transaction_timestamp()+interval '5 seconds'
              WHERE authority=$1 AND state IN ('pending','uncertain')
                AND next_attempt_at<=transaction_timestamp()",
            &[&authority],
        )
        .await
        .map_err(|_may_quote_database_detail| MutationError::Unavailable)?;
    Ok(())
}

/// The reason a Review cancel names when the requester cancelled, rebased or
/// revised the Proposal.
pub const WITHDRAWN_CANCELLATION_REASON: &str = "source proposal withdrawn or superseded";
/// The reason a Review cancel names when a package activation changed the
/// Proposal's Action, so the frozen submission can no longer be applied.
pub const PACKAGE_CHANGED_CANCELLATION_REASON: &str =
    "source package changed the proposal's action; the proposal is blocked until its requester rebases or cancels it";

/// Whether an activation withdrew this submission: it is still the submitted
/// version, and activation blocked it because its Action changed.
async fn package_changed_cancellation(
    client: &tokio_postgres::Client,
    action_id: &str,
    proposal_id: Uuid,
    submission_version: i64,
) -> Result<bool, MutationError> {
    let blocked = client
        .query_opt(
            "SELECT 1 FROM registry_internal.registry_proposal_state
              WHERE action_id=$1 AND proposal_id=$2 AND submission_version=$3
                AND state='submitted' AND blocked_reason='package-changed'",
            &[&action_id, &proposal_id, &submission_version],
        )
        .await
        .map_err(|_| MutationError::Unavailable)?;
    Ok(blocked.is_some())
}

pub async fn run_one_cancellation(
    pool: &RuntimePool,
    authority_id: &str,
    review_client: &ReviewClient,
    profile: &str,
    token: &BearerToken,
    lease_seconds: i64,
    mutations: &crate::postgres::PostgresRecordMutationService,
) -> Result<bool, MutationError> {
    let client = review_connection(pool).await?;
    let started = tokio::time::Instant::now();
    let Some(row) = client
        .query_opt(
            "UPDATE registry_internal.registry_proposal_review_submissions
                SET lease_until=transaction_timestamp()+($1::bigint * interval '1 second'),
                    attempt_count=LEAST(attempt_count+1,1000),updated_at=transaction_timestamp()
              WHERE (action_id,proposal_id,submission_version)=(
                    SELECT action_id,proposal_id,submission_version
                      FROM registry_internal.registry_proposal_review_submissions
                     WHERE state='cancelling' AND authority=$2
                       AND next_attempt_at <= transaction_timestamp()
                       AND (lease_until IS NULL OR lease_until < transaction_timestamp())
                     ORDER BY next_attempt_at,created_at FOR UPDATE SKIP LOCKED LIMIT 1)
              RETURNING action_id,proposal_id,submission_version,authority,
                        idempotency_key,accepted_binding,lease_until",
            &[&lease_seconds, &authority_id],
        )
        .await
        .map_err(|_| MutationError::Unavailable)?
    else {
        return Ok(false);
    };
    let entity_id: String = row.get(0);
    let proposal_id: Uuid = row.get(1);
    let version: i64 = row.get(2);
    let authority: String = row.get(3);
    let accepted: ReviewRequestAccepted =
        serde_json::from_value(row.get(5)).map_err(|_| MutationError::Unavailable)?;
    let lease_until: chrono::DateTime<chrono::Utc> = row.get(6);
    // The cause is part of the request the authority keys its idempotency on,
    // so each cause has its own key: a retry that finds another cause asks
    // again under a new key, which the authority answers as already terminal.
    let (key_suffix, reason) =
        if package_changed_cancellation(&client, &entity_id, proposal_id, version).await? {
            (
                "cancel-package-changed",
                PACKAGE_CHANGED_CANCELLATION_REASON,
            )
        } else {
            ("cancel", WITHDRAWN_CANCELLATION_REASON)
        };
    let key = format!("{}-{key_suffix}", row.get::<_, String>(4));
    let cancellation = registry_review_client::ReviewCancelRequest {
        subject: accepted.subject.clone(),
        reason: reason.to_owned(),
    };
    drop(client);
    let response = review_client
        .cancel_request(
            ReviewAuth::new(token, profile),
            &accepted,
            &key,
            &cancellation,
        )
        .await;
    let mut client = settlement_connection(pool, started, lease_seconds).await?;
    match response {
        Ok(complete) => {
            let result = match complete.value {
                registry_review_client::ReviewCancelResponse::Cancelled { result }
                | registry_review_client::ReviewCancelResponse::AlreadyTerminal { result } => {
                    result
                }
            };
            let transaction = client
                .transaction()
                .await
                .map_err(|_| MutationError::Unavailable)?;
            reconcile_result(&transaction, &authority, &accepted, &result, mutations).await?;
            let updated = transaction
                .execute(
                    "UPDATE registry_internal.registry_proposal_review_submissions
                        SET state='cancelled',lease_until=NULL,last_error_code=NULL,
                            updated_at=transaction_timestamp()
                      WHERE action_id=$1 AND proposal_id=$2 AND submission_version=$3
                        AND state='cancelling' AND lease_until=$4",
                    &[&entity_id, &proposal_id, &version, &lease_until],
                )
                .await
                .map_err(|_| MutationError::Unavailable)?;
            if updated == 0 {
                transaction
                    .rollback()
                    .await
                    .map_err(|_| MutationError::Unavailable)?;
                return Ok(true);
            }
            transaction
                .commit()
                .await
                .map_err(|_| MutationError::Unavailable)?;
        }
        Err(error) => {
            // The claim counted this attempt. An authority that is away gives
            // it back, so only the recovery deadline ends the wait for it.
            let given_back = i32::from(temporary_failure(&error));
            client
                .execute(
                    "UPDATE registry_internal.registry_proposal_review_submissions
                        SET lease_until=NULL,last_error_code='cancellation-uncertain',
                            attempt_count=GREATEST(attempt_count-$5,0),
                            next_attempt_at=transaction_timestamp()+interval '5 seconds',
                            updated_at=transaction_timestamp()
                      WHERE action_id=$1 AND proposal_id=$2 AND submission_version=$3
                        AND state='cancelling' AND lease_until=$4",
                    &[
                        &entity_id,
                        &proposal_id,
                        &version,
                        &lease_until,
                        &given_back,
                    ],
                )
                .await
                .map_err(|_| MutationError::Unavailable)?;
        }
    }
    Ok(true)
}

pub async fn receive_completion(
    transaction: &Transaction<'_>,
    authority: &str,
    completion: &ReviewCompletion,
    expires_at: chrono::DateTime<chrono::Utc>,
) -> Result<(), MutationError> {
    // Reconciliation locks this same submission before storing its result and
    // updating early completions. Taking the lock here closes the inverse
    // ordering, where a result commits immediately before a late completion.
    let matched = transaction
        .query_opt(
            "SELECT 1 FROM registry_internal.registry_proposal_review_submissions
              WHERE authority=$1 AND accepted_binding->>'requestId'=$2
              FOR UPDATE",
            &[&authority, &completion.request_id.to_string()],
        )
        .await
        .map_err(|_| MutationError::Unavailable)?;
    let state = if matched.is_some() {
        if transaction
            .query_opt(
                "SELECT 1
                   FROM registry_internal.registry_proposal_review_results r
                   JOIN registry_internal.registry_proposal_review_submissions s
                     USING (action_id,proposal_id,submission_version)
                  WHERE r.authority=$1 AND s.authority=r.authority
                    AND s.accepted_binding->>'requestId'=$2 AND r.result_id=$3",
                &[
                    &authority,
                    &completion.request_id.to_string(),
                    &completion.result_id,
                ],
            )
            .await
            .map_err(|_| MutationError::Unavailable)?
            .is_some()
        {
            "correlated"
        } else {
            "pending"
        }
    } else {
        "unmatched"
    };
    let persisted = transaction
        .execute(
            "INSERT INTO registry_internal.registry_proposal_review_completions
             (authority,event_id,review_request_id,result_id,completed_at,state,expires_at)
             VALUES ($1,$2,$3,$4,$5,$6,$7)
             ON CONFLICT (authority,event_id) DO UPDATE
                 SET state=registry_proposal_review_completions.state
               WHERE registry_proposal_review_completions.review_request_id=EXCLUDED.review_request_id
                 AND registry_proposal_review_completions.result_id=EXCLUDED.result_id
                 AND registry_proposal_review_completions.completed_at=EXCLUDED.completed_at",
            &[
                &authority,
                &completion.event_id,
                &completion.request_id,
                &completion.result_id,
                &completion.completed_at,
                &state,
                &expires_at,
            ],
        )
        .await
        .map_err(|_| MutationError::Unavailable)?;
    if persisted != 1 {
        return Err(MutationError::PreconditionFailed);
    }
    if state == "pending" {
        // The authority announced a result BReg does not hold yet, so the
        // review's lookup is due now instead of after its backoff.
        transaction
            .execute(
                "UPDATE registry_internal.registry_proposal_review_submissions
                    SET next_result_poll_at=LEAST(next_result_poll_at,transaction_timestamp())
                  WHERE authority=$1 AND accepted_binding->>'requestId'=$2
                    AND state='accepted'",
                &[&authority, &completion.request_id.to_string()],
            )
            .await
            .map_err(|_| MutationError::Unavailable)?;
    }
    Ok(())
}

pub async fn reconcile_result(
    transaction: &Transaction<'_>,
    authority: &str,
    accepted: &ReviewRequestAccepted,
    result: &ReviewResult,
    mutations: &crate::postgres::PostgresRecordMutationService,
) -> Result<(), MutationError> {
    result
        .check()
        .map_err(|_| MutationError::PreconditionFailed)?;
    if result.request_id != accepted.request_id
        || result.subject != accepted.subject
        || result.policy != accepted.policy
        || result.submission_digest != accepted.submission_digest
    {
        return Err(MutationError::PreconditionFailed);
    }
    // The accepted subject and result agree above. Lock that lifecycle row
    // before the review submission, matching mutations and public observations.
    // The exact accepted-binding lookup and id/version/digest checks below
    // prove it is the same Proposal before retaining a result or creating a job.
    let locked_proposal =
        Uuid::parse_str(&accepted.subject.id).map_err(|_| MutationError::PreconditionFailed)?;
    let lifecycle = transaction
        .query_opt(
            "SELECT state,submission_version,blocked_reason
               FROM registry_internal.registry_proposal_state
              WHERE proposal_id=$1 FOR UPDATE",
            &[&locked_proposal],
        )
        .await
        .map_err(|_| MutationError::Unavailable)?
        .ok_or(MutationError::PreconditionFailed)?;
    let accepted_value = serde_json::to_value(accepted).map_err(|_| MutationError::Unavailable)?;
    let row = transaction
        .query_opt(
            "SELECT action_id,proposal_id,submission_version,proposal_digest,
                    on_approved_mode,executor,withdrawn
               FROM registry_internal.registry_proposal_review_submissions
              WHERE authority=$1 AND accepted_binding=$2 AND state IN ('accepted','cancelling')
              FOR UPDATE",
            &[&authority, &accepted_value],
        )
        .await
        .map_err(|_| MutationError::Unavailable)?
        .ok_or(MutationError::PreconditionFailed)?;
    let entity_id: String = row.get(0);
    let proposal_id: Uuid = row.get(1);
    let version: i64 = row.get(2);
    let proposal_digest: String = row.get(3);
    if proposal_id != locked_proposal
        || result.subject.id != proposal_id.to_string()
        || result.subject.version != version.to_string()
        || result.subject.digest.as_str() != proposal_digest
    {
        return Err(MutationError::PreconditionFailed);
    }
    let status = result_status(result.status);
    let value = serde_json::to_value(result).map_err(|_| MutationError::Unavailable)?;
    let persisted = transaction
        .execute(
            "INSERT INTO registry_internal.registry_proposal_review_results
             (action_id,proposal_id,submission_version,authority,result_id,result,
              status,completed_at,available_until)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
             ON CONFLICT (action_id,proposal_id,submission_version) DO UPDATE
                 SET result=EXCLUDED.result
               WHERE registry_proposal_review_results.result_id=EXCLUDED.result_id
                 AND registry_proposal_review_results.result=EXCLUDED.result",
            &[
                &entity_id,
                &proposal_id,
                &version,
                &authority,
                &result.result_id,
                &value,
                &status,
                &result.completed_at,
                &result.available_until,
            ],
        )
        .await
        .map_err(|_| MutationError::Unavailable)?;
    if persisted != 1 {
        return Err(MutationError::PreconditionFailed);
    }
    // The recorded result settles the review, so an error an earlier lookup
    // or delivery left on the submission no longer calls for operator
    // attention. A later failure on this row records its own code again.
    transaction
        .execute(
            "UPDATE registry_internal.registry_proposal_review_submissions
                SET last_error_code=NULL,updated_at=transaction_timestamp()
              WHERE action_id=$1 AND proposal_id=$2 AND submission_version=$3",
            &[&entity_id, &proposal_id, &version],
        )
        .await
        .map_err(|_| MutationError::Unavailable)?;
    transaction
        .execute(
            "UPDATE registry_internal.registry_proposal_review_completions
                SET state='correlated'
              WHERE authority=$1 AND review_request_id=$2 AND result_id=$3
                AND state IN ('pending','unmatched')",
            &[&authority, &result.request_id, &result.result_id],
        )
        .await
        .map_err(|_| MutationError::Unavailable)?;
    let mode: String = row.get(4);
    let withdrawn: bool = row.get(6);
    // Retain exact historical evidence even when activation or the requester
    // ended this round. Only the current unblocked round can advance work.
    let current = lifecycle.get::<_, String>(0) == "submitted"
        && lifecycle.get::<_, i64>(1) == version
        && lifecycle.get::<_, Option<String>>(2).is_none();
    if status == "approved" && mode == "automatic" && !withdrawn && current {
        let workflow =
            crate::proposal_store::load(transaction, &entity_id, proposal_id, false).await?;
        let frozen = workflow
            .current_proposal()
            .ok_or(MutationError::PreconditionFailed)?;
        if i64::from(frozen.version().get()) != version
            || frozen.effect_digest().as_str() != proposal_digest
        {
            return Err(MutationError::PreconditionFailed);
        }
        enqueue_automatic_application(transaction, &entity_id, proposal_id, frozen).await?;
    }
    if !withdrawn && current {
        mutations
            .record_review_change(
                transaction,
                authority,
                &entity_id,
                proposal_id,
                version,
                status,
            )
            .await?;
    }
    Ok(())
}

pub async fn poll_one_result(
    pool: &RuntimePool,
    authority_id: &str,
    review_client: &ReviewClient,
    profile: &str,
    token: &BearerToken,
    lease_seconds: i64,
    mutations: &crate::postgres::PostgresRecordMutationService,
) -> Result<bool, MutationError> {
    // The lookup is claimed with a lease before the outbound exchange so two
    // instances cannot both act on one submission's result at once. Among due
    // reviews, one a hook completion already announced goes first, and one
    // the authority last answered as unknown goes last, so reviews an
    // authority lost (a restored or replaced review environment) cannot hold
    // back live ones. Every due review is still reached in turn. A completed
    // exchange releases its claim; next_result_poll_at owns the backoff.
    let client = review_connection(pool).await?;
    let started = tokio::time::Instant::now();
    let Some(row) = client
        .query_opt(
            "UPDATE registry_internal.registry_proposal_review_submissions s
                SET lease_until=transaction_timestamp()+($2::bigint * interval '1 second'),
                    updated_at=transaction_timestamp()
              WHERE (s.action_id,s.proposal_id,s.submission_version)=(
                    SELECT c.action_id,c.proposal_id,c.submission_version
                      FROM registry_internal.registry_proposal_review_submissions c
                     WHERE c.state='accepted' AND c.authority=$1
                       AND c.next_result_poll_at <= transaction_timestamp()
                       AND (c.lease_until IS NULL OR c.lease_until < transaction_timestamp())
                       AND NOT EXISTS (
                           SELECT 1 FROM registry_internal.registry_proposal_review_results r
                            WHERE r.action_id=c.action_id
                              AND r.proposal_id=c.proposal_id
                              AND r.submission_version=c.submission_version)
                     ORDER BY EXISTS (
                                  SELECT 1
                                    FROM registry_internal.registry_proposal_review_completions k
                                   WHERE k.authority=c.authority AND k.state='pending'
                                     AND k.review_request_id::text=c.accepted_binding->>'requestId')
                                  DESC,
                              c.last_error_code IS NOT DISTINCT FROM 'result-unknown-to-authority',
                              c.updated_at
                     FOR UPDATE SKIP LOCKED LIMIT 1)
              RETURNING s.action_id,s.proposal_id,s.submission_version,
                        s.authority,s.accepted_binding,s.lease_until",
            &[&authority_id, &lease_seconds],
        )
        .await
        .map_err(|_| MutationError::Unavailable)?
    else {
        return Ok(false);
    };
    let entity_id: String = row.get(0);
    let proposal_id: Uuid = row.get(1);
    let version: i64 = row.get(2);
    let authority: String = row.get(3);
    let accepted: ReviewRequestAccepted =
        serde_json::from_value(row.get(4)).map_err(|_| MutationError::Unavailable)?;
    let lease_until: chrono::DateTime<chrono::Utc> = row.get(5);
    drop(client);
    let response = review_client
        .result(ReviewAuth::new(token, profile), &accepted)
        .await;
    let mut client = settlement_connection(pool, started, lease_seconds).await?;
    let response = match response {
        Ok(response) => response,
        Err(error) => {
            // A failed lookup leaves row-level evidence. An unusable answer
            // spends the give-up budget, so a broken endpoint is bounded by the
            // poll-attempt sweep in `run_one` instead of polling forever in
            // silence. An authority that is away raises the count only to the
            // step where the backoff reaches its 60-second ceiling.
            let most = if temporary_failure(&error) {
                RESULT_POLL_BACKOFF_STEPS
            } else {
                1000
            };
            client
                .execute(
                    "UPDATE registry_internal.registry_proposal_review_submissions
                        SET lease_until=NULL,
                            result_poll_attempts=
                              GREATEST(result_poll_attempts,LEAST(result_poll_attempts+1,$5)),
                            last_error_code='result-lookup-uncertain',
                            next_result_poll_at=transaction_timestamp()+
                              (LEAST(60,5*LEAST(result_poll_attempts+1,1000)) * interval '1 second'),
                            updated_at=transaction_timestamp()
                      WHERE action_id=$1 AND proposal_id=$2 AND submission_version=$3
                        AND state='accepted' AND lease_until=$4",
                    &[&entity_id, &proposal_id, &version, &lease_until, &most],
                )
                .await
                .map_err(|_| MutationError::Unavailable)?;
            return Err(MutationError::Unavailable);
        }
    };
    match response {
        ReviewResultResponse::Available(complete) => {
            let transaction = client
                .transaction()
                .await
                .map_err(|_| MutationError::Unavailable)?;
            reconcile_result(
                &transaction,
                &authority,
                &accepted,
                &complete.value,
                mutations,
            )
            .await?;
            // Reconciliation locks the lifecycle before the submission and
            // leaves the claim intact. Fence all its effects in that order.
            let updated = transaction
                .execute(
                    "UPDATE registry_internal.registry_proposal_review_submissions
                        SET lease_until=NULL
                      WHERE action_id=$1 AND proposal_id=$2 AND submission_version=$3
                        AND state='accepted' AND lease_until=$4",
                    &[&entity_id, &proposal_id, &version, &lease_until],
                )
                .await
                .map_err(|_| MutationError::Unavailable)?;
            if updated == 0 {
                transaction
                    .rollback()
                    .await
                    .map_err(|_| MutationError::Unavailable)?;
                return Ok(true);
            }
            transaction
                .commit()
                .await
                .map_err(|_| MutationError::Unavailable)?;
        }
        ReviewResultResponse::Pending { .. } => {
            // A conforming 202 proves the result endpoint works and the
            // authority still holds the review open, and the authority, not
            // BReg, owns how long a review may take. So a pending answer
            // never spends the give-up budget: it settles the count at the
            // step where the backoff reaches its 60-second ceiling, which
            // also forgives earlier failed lookups, and it clears the lookup
            // error those failures recorded. The lease fence keeps a worker
            // that lost its claim from republishing over the new holder.
            client
                .execute(
                    "UPDATE registry_internal.registry_proposal_review_submissions
                        SET lease_until=NULL,
                            result_poll_attempts=LEAST(result_poll_attempts+1,12),
                            last_error_code=NULL,
                            next_result_poll_at=transaction_timestamp()+
                              (LEAST(60,5*LEAST(result_poll_attempts+1,12)) * interval '1 second'),
                            updated_at=transaction_timestamp()
                      WHERE action_id=$1 AND proposal_id=$2 AND submission_version=$3
                        AND state='accepted' AND lease_until=$4",
                    &[&entity_id, &proposal_id, &version, &lease_until],
                )
                .await
                .map_err(|_| MutationError::Unavailable)?;
        }
        ReviewResultResponse::ConcealedOrUnknown { .. } => {
            // An empty 404 cannot tell a live review from a lost or concealed
            // one, so it spends the give-up budget like a failed lookup. The
            // lease fence keeps a worker that lost its claim (expired lease,
            // reclaimed row) from republishing a backoff over the new
            // holder's schedule. The lookup itself answered, so its own code
            // replaces the lookup error a previous failure or credential
            // outage recorded: the authority reached BReg and does not know
            // the review, which a slow reviewer never produces.
            client
                .execute(
                    "UPDATE registry_internal.registry_proposal_review_submissions
                        SET lease_until=NULL,
                            result_poll_attempts=LEAST(result_poll_attempts+1,1000),
                            last_error_code='result-unknown-to-authority',
                            next_result_poll_at=transaction_timestamp()+
                              (LEAST(60,5*LEAST(result_poll_attempts+1,1000)) * interval '1 second'),
                            updated_at=transaction_timestamp()
                      WHERE action_id=$1 AND proposal_id=$2 AND submission_version=$3
                        AND state='accepted' AND lease_until=$4",
                    &[&entity_id, &proposal_id, &version, &lease_until],
                )
                .await
                .map_err(|_| MutationError::Unavailable)?;
        }
        ReviewResultResponse::Expired { .. } => {
            // Terminal failure is fenced the same way, and never marks a
            // submission another worker already reconciled a result for.
            client
                .execute(
                    "UPDATE registry_internal.registry_proposal_review_submissions
                        SET state='failed',last_error_code='result-expired',lease_until=NULL,
                            updated_at=transaction_timestamp()
                      WHERE action_id=$1 AND proposal_id=$2 AND submission_version=$3
                        AND state='accepted' AND lease_until=$4
                        AND NOT EXISTS (
                            SELECT 1 FROM registry_internal.registry_proposal_review_results r
                             WHERE r.action_id=$1 AND r.proposal_id=$2
                               AND r.submission_version=$3)",
                    &[&entity_id, &proposal_id, &version, &lease_until],
                )
                .await
                .map_err(|_| MutationError::Unavailable)?;
        }
    }
    Ok(true)
}

fn result_status(status: registry_review_client::ReviewResultStatus) -> &'static str {
    match status {
        registry_review_client::ReviewResultStatus::Approved => "approved",
        registry_review_client::ReviewResultStatus::Rejected => "rejected",
        registry_review_client::ReviewResultStatus::ChangesRequested => "changes-requested",
        registry_review_client::ReviewResultStatus::Answered => "answered",
        registry_review_client::ReviewResultStatus::Cancelled => "cancelled",
        registry_review_client::ReviewResultStatus::Superseded => "superseded",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A frozen declarative version of an Action that writes the `value`
    /// input to the `name` field of one existing Record, as Submit freezes it.
    fn patch_version(value: &str) -> Value {
        serde_json::json!({
            "applicationPolicy":{"mode":"manual"},
            "applicationPreconditions":{"contract":[{"input":"target","recordType":"target","revisionUnchanged":true}],
                "evidenceTimestampInputs":[],"inputValues":{"target":"091ea4d7-961b-42ec-841f-75c5fd3b331e","value":value},
                "targets":[{"entityId":"target","expectedRevision":1,"id":"target","recordId":"091ea4d7-961b-42ec-841f-75c5fd3b331e","values":{}}]},
            "combinedSnapshotBytes":801,
            "contextSchemaRevision":format!("sha256:{}", "8".repeat(64)),
            "contractFingerprint":format!("sha256:{}", "9".repeat(64)),
            "effectDigest":format!("sha256:{}", "2".repeat(64)),
            "effects":[{"fieldChanges":[{"after":{"kind":"present","value":value},"before":{"kind":"present","value":"Before"},"field":"name"}],
                "id":"name","operation":"patch",
                "target":{"base_revision":1,"entity_id":"target","kind":"existing","record_id":"091ea4d7-961b-42ec-841f-75c5fd3b331e"}}],
            "evaluationContract":crate::proposal_workflow::CURRENT_EVALUATION_CONTRACT,
            "inputRevision":1,
            "inputTargets":[{"recordId":"091ea4d7-961b-42ec-841f-75c5fd3b331e","recordType":"target"}],
            "inputs":{"target":"091ea4d7-961b-42ec-841f-75c5fd3b331e","value":value},
            "originatingPackage":"14ef6154-0185-432c-8aa0-d4102f9accea",
            "planningBinding":{"abiIdentifier":"registry.action-plan/v1","kind":"declarative"},
            "reviewRequirement":{"authority":"review-authority","policy":{"digest":format!("sha256:{}", "b".repeat(64)),"id":"name-correction","version":"1"},"source":"proposal-test","type":"required"},
            "submissionVersion":1,
            "submittedAt":"2026-12-21T16:09:22.281242+00:00",
            "submittedBy":"hmac-sha256:44f7cd423c000dcebcd590853a3fa0d5d8db8e97ac755eedd8a2c748c895e48b",
            "submittedProfile":"clerk"
        })
    }

    /// The same Action creating a Record: Submit reserves `reserved` for it
    /// and the server generates its `number`.
    fn create_version(value: &str, reserved: &str, number: Value) -> Value {
        let mut version = patch_version(value);
        version["effects"] = serde_json::json!([{
            "fieldChanges":[
                {"after":{"kind":"present","value":value},"before":{"kind":"missing"},"field":"name"},
                {"after":number,"before":{"kind":"missing"},"field":"number"}],
            "id":"register","operation":"create",
            "target":{"entity_id":"target","kind":"reservedCreate","reserved_record_id":reserved}}]);
        version
    }

    fn frozen(value: Value) -> ProposalSnapshot {
        serde_json::from_value(value).expect("a frozen version")
    }

    /// `number` is the only generated field.
    fn changed(versions: &[Value]) -> Option<Vec<String>> {
        let versions = versions.iter().cloned().map(frozen).collect::<Vec<_>>();
        let versions = versions.iter().collect::<Vec<_>>();
        inputs_changed_across(&versions, &|entity, field| {
            entity == "target" && field == "number"
        })
    }

    #[test]
    fn a_declarative_patch_names_only_the_inputs_that_changed() {
        assert_eq!(
            changed(&[patch_version("After"), patch_version("Corrected")]),
            Some(vec!["value".to_owned()])
        );
        assert_eq!(
            changed(&[
                patch_version("After"),
                patch_version("Corrected"),
                patch_version("Corrected")
            ]),
            Some(vec!["value".to_owned()]),
            "every version since the accepted one counts"
        );
        assert_eq!(
            changed(&[patch_version("After"), patch_version("After")]),
            Some(Vec::new())
        );
    }

    #[test]
    fn a_guard_comparing_with_an_input_names_it_and_keeps_its_value_out() {
        let guarded = |value: &str| {
            let mut version = patch_version(value);
            version["applicationPreconditions"]["contract"] = serde_json::json!([{
                "input":"target","recordType":"target","revisionUnchanged":false,
                "when":{"field":"name","atMost":{"input":"value"}},
                "fieldTypes":{"name":{"type":"string","maximumLength":80}}}]);
            version["applicationPreconditions"]["targets"][0]["values"] =
                serde_json::json!({"name":"Before"});
            version
        };
        assert_eq!(
            changed(&[guarded("After"), guarded("Corrected")]),
            Some(vec!["value".to_owned()])
        );
        let compared = frozen_beyond_inputs(&frozen(guarded("Corrected")), &|_, _| false)
            .expect("a readable version")
            .to_string();
        assert!(
            compared.contains(r#""atMost":{"input":"value"}"#),
            "the guard is compared by the input it names: {compared}"
        );
        assert!(!compared.contains("Corrected"), "{compared}");

        let mut moved = guarded("Corrected");
        moved["applicationPreconditions"]["contract"][0]["when"] =
            serde_json::json!({"field":"name","atLeast":{"input":"value"}});
        assert_eq!(
            changed(&[guarded("After"), moved]),
            None,
            "a changed guard names no inputs"
        );
    }

    #[test]
    fn anything_beyond_the_inputs_names_no_inputs() {
        type Move = (&'static str, fn(&mut Value));
        let moves: [Move; 8] = [
            ("a moved target", |v| {
                v["effects"][0]["target"]["base_revision"] = 2.into()
            }),
            ("a replaced value", |v| {
                v["effects"][0]["fieldChanges"][0]["before"]["value"] = "Moved".into()
            }),
            (
                "an attachment",
                |v| v["attachments"] = serde_json::json!({"other":{"sha256":"a".repeat(64),"contentType":"text/plain","byteSize":3}}),
            ),
            ("the Action's contract", |v| {
                v["contractFingerprint"] = format!("sha256:{}", "7".repeat(64)).into()
            }),
            ("the activated package", |v| {
                v["originatingPackage"] = "24ef6154-0185-432c-8aa0-d4102f9accea".into()
            }),
            ("the review policy", |v| {
                v["reviewRequirement"]["policy"]["version"] = "2".into()
            }),
            ("a guard Record", |v| {
                v["applicationPreconditions"]["targets"][0]["expectedRevision"] = 2.into()
            }),
            (
                "a Rhai planner",
                |v| v["planningBinding"] = serde_json::json!({"abiIdentifier":"registry.action-plan/v1","kind":"rhai","scriptDigest":format!("sha256:{}", "c".repeat(64))}),
            ),
        ];
        for (what, change) in moves {
            let mut moved = patch_version("Corrected");
            change(&mut moved);
            assert_eq!(
                changed(&[patch_version("After"), moved]),
                None,
                "{what} names no inputs"
            );
        }
        let mut rhai = patch_version("After");
        rhai["planningBinding"] = serde_json::json!({"abiIdentifier":"registry.action-plan/v1","kind":"rhai","scriptDigest":format!("sha256:{}", "c".repeat(64))});
        assert_eq!(
            changed(&[rhai.clone(), rhai]),
            None,
            "a Rhai planner names none even when nothing changed"
        );
    }

    #[test]
    fn a_corrected_create_names_its_inputs_across_new_reservations() {
        let at_apply = serde_json::json!({"kind":"generateAtApply"});
        assert_eq!(
            changed(&[
                create_version(
                    "After",
                    "11111111-1111-4111-8111-111111111111",
                    at_apply.clone()
                ),
                create_version(
                    "Corrected",
                    "22222222-2222-4222-8222-222222222222",
                    at_apply
                ),
            ]),
            Some(vec!["value".to_owned()]),
            "a new reservation is the same effect"
        );
        assert_eq!(
            changed(&[
                create_version(
                    "After",
                    "11111111-1111-4111-8111-111111111111",
                    serde_json::json!({"kind":"present","value":"REG-1"})
                ),
                create_version(
                    "Corrected",
                    "22222222-2222-4222-8222-222222222222",
                    serde_json::json!({"kind":"present","value":"REG-2"})
                ),
            ]),
            None,
            "an identifier issued again at Submit is a change no input names"
        );
    }

    #[test]
    fn previous_status_digest_requires_the_exact_frozen_request_and_acceptance() {
        use registry_review_client::PolicyBinding;
        use serde_json::json;

        let producer = "review-producer";
        let registry_id = "registry";
        let source = "review-source";
        let previous = json!({
            "policy":{"id":"review-policy"},
            "subject":{"source":source,"type":"proposal","id":"proposal-7","version":"1",
                "digest":SubmissionDigest::for_bytes(b"effect")},
            "requesterReference":"proposal-reference",
            "initiator":{"issuer":"https://previous.example.test","subject":"previous-human"},
            "context":{"mode":"current-source","binding":{"reference":"breg:registry:action:proposal-7:1"}}
        });
        let digest_for = |namespace: &str, value: &Value| {
            let identity = json!({"producer":producer,"sourceNamespace":namespace,"request":value});
            SubmissionDigest::for_bytes(&canonical_bytes(&identity).unwrap())
        };
        let request = ReviewCreateRequest::deserialize(&previous).unwrap();
        let old_digest = digest_for(registry_id, &previous);
        let source_digest = digest_for(source, &previous);
        let mut accepted = ReviewRequestAccepted {
            request_id: Uuid::from_u128(1),
            subject: request.subject.clone(),
            policy: PolicyBinding {
                id: request.policy.id.clone(),
                version: "1".to_owned(),
                digest: SubmissionDigest::for_bytes(b"policy"),
            },
            submission_digest: old_digest.clone(),
        };
        assert!(request.check().is_err());
        assert!(submission_digest(producer, source, &request).is_err());
        assert!(verify_previous_submission_digest(
            producer,
            registry_id,
            &request,
            &previous,
            &source_digest,
            None,
        )
        .is_ok());
        assert!(verify_previous_submission_digest(
            producer,
            registry_id,
            &request,
            &previous,
            &old_digest,
            Some(&accepted),
        )
        .is_ok());

        accepted.submission_digest = source_digest;
        assert!(verify_previous_submission_digest(
            producer,
            registry_id,
            &request,
            &previous,
            &old_digest,
            Some(&accepted),
        )
        .is_err());
        let changed = |key: &str, value: Value| {
            let mut changed = previous.clone();
            changed["initiator"][key] = value;
            changed
        };
        let empty_claim = changed("principalClaim", json!(""));
        let empty_issuer = changed("issuer", json!(""));
        let different_subject = changed("subject", json!("different-human"));
        for (different, digest) in [
            (&different_subject, &old_digest),
            (&empty_claim, &old_digest),
            (&empty_claim, &digest_for(registry_id, &empty_claim)),
            (&empty_issuer, &digest_for(registry_id, &empty_issuer)),
        ] {
            let parsed = ReviewCreateRequest::deserialize(different).unwrap();
            assert!(verify_previous_submission_digest(
                producer,
                registry_id,
                &parsed,
                different,
                digest,
                None,
            )
            .is_err());
        }
    }

    #[test]
    fn stored_digest_accepts_only_current_or_exact_legacy_request_and_binding() {
        let proposal_id = Uuid::new_v4();
        let request = ReviewCreateRequest {
            policy: serde_json::from_value(serde_json::json!({"id":"review-policy"})).unwrap(),
            subject: SubjectBinding {
                source: "shared.registry:v1".to_owned(),
                subject_type: "proposal".to_owned(),
                id: proposal_id.to_string(),
                version: "1".to_owned(),
                digest: registry_review_client::ContentDigest::for_bytes(b"effect"),
            },
            requester_reference: "proposal-reference".to_owned(),
            title: None,
            first_submitted_at: None,
            initiator: None,
            changed_inputs: None,
            compared_submission_digest: None,
            work: None,
            context: registry_review_client::ReviewContext::CurrentSource {
                binding: SourceContextBinding {
                    reference: format!("breg:registry-id:correct-name:{proposal_id}:1"),
                },
            },
            result_constraints: None,
        };
        let producer = "proposal-producer";
        let current = submission_digest(producer, &request.subject.source, &request).unwrap();
        let legacy = submission_digest(producer, "registry-id", &request).unwrap();
        assert_ne!(current, legacy);
        let mut accepted = ReviewRequestAccepted {
            request_id: Uuid::new_v4(),
            subject: request.subject.clone(),
            policy: serde_json::from_value(serde_json::json!({
                "id":"review-policy",
                "version":"1",
                "digest":registry_review_client::ContentDigest::for_bytes(b"policy"),
            }))
            .unwrap(),
            submission_digest: legacy.clone(),
        };

        assert_eq!(
            stored_submission_digest_compatibility(
                producer,
                "registry-id",
                &request,
                &current,
                None,
            )
            .unwrap()
            .0,
            StoredSubmissionDigestCompatibility::Current
        );
        assert_eq!(
            stored_submission_digest_compatibility(
                producer,
                "registry-id",
                &request,
                &legacy,
                Some(&accepted),
            )
            .unwrap(),
            (
                StoredSubmissionDigestCompatibility::LegacyRegistryId,
                current.clone(),
            )
        );

        let arbitrary = SubmissionDigest::parse(&format!("sha256:{}", "c".repeat(64))).unwrap();
        assert!(stored_submission_digest_compatibility(
            producer,
            "registry-id",
            &request,
            &arbitrary,
            None,
        )
        .is_err());
        accepted.submission_digest = current;
        assert!(stored_submission_digest_compatibility(
            producer,
            "registry-id",
            &request,
            &legacy,
            Some(&accepted),
        )
        .is_err());
        let mut rebound_source = request.clone();
        rebound_source.subject.source = "another-source".to_owned();
        let mut rebound_policy = request.clone();
        rebound_policy.policy =
            serde_json::from_value(serde_json::json!({"id":"another-policy"})).unwrap();
        let mut rebound_action = request.clone();
        rebound_action.context = registry_review_client::ReviewContext::CurrentSource {
            binding: SourceContextBinding {
                reference: format!("breg:registry-id:other-action:{proposal_id}:1"),
            },
        };
        let mut rebound_input = request.clone();
        rebound_input.requester_reference = "another-reference".to_owned();
        let mut rebound_effect = request;
        rebound_effect.subject.digest =
            registry_review_client::ContentDigest::for_bytes(b"another-effect");
        for altered in [
            rebound_source,
            rebound_policy,
            rebound_action,
            rebound_input,
            rebound_effect,
        ] {
            assert!(stored_submission_digest_compatibility(
                producer,
                "registry-id",
                &altered,
                &legacy,
                None,
            )
            .is_err());
        }
    }

    fn authority(id: &str, completion: Option<(u8, &str)>) -> Arc<ReviewAuthorityClient> {
        let client = ReviewClient::new(
            registry_review_client::ReviewClientConfig::new_without_peer_policy(
                "https://casework.example.test/".parse().expect("URL"),
            ),
        )
        .expect("client");
        Arc::new(
            ReviewAuthorityClient::new(
                id.to_owned(),
                client,
                Arc::new(
                    registry_platform_httputil::StaticToken::new("outgoing-token".to_owned())
                        .expect("outgoing token"),
                ),
                "producer".to_owned(),
                format!("{id}-producer"),
                30,
                completion.map(|(key, _)| test_completion_keys(key)),
                completion.map(|(_, recipient)| recipient.to_owned()),
            )
            .expect("authority"),
        )
    }

    fn test_completion_keys(byte: u8) -> DeliveryKeys {
        DeliveryKeys::new(DeliveryKey::new(&[byte; 32]).unwrap(), None).unwrap()
    }

    #[test]
    fn a_completion_binding_selects_one_authority_and_its_keys() {
        let registry = ReviewAuthorityRegistry::new(BTreeMap::from([
            (
                "casework-a".to_owned(),
                authority("casework-a", Some((1, "registry-a"))),
            ),
            (
                "casework-b".to_owned(),
                authority("casework-b", Some((2, "registry-b"))),
            ),
        ]))
        .expect("registry");
        let now = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1000);
        let signature =
            delivery_signature::sign(&test_completion_keys(1), "event", 1000, b"{}").unwrap();
        let content = || SignedContent {
            id: "event",
            timestamp: "1000",
            signature: &signature,
            body: b"{}",
        };
        assert_eq!(
            registry.verify_completion("registry-a", content(), now),
            Ok(("casework-a", 30))
        );
        for edge in [now - DELIVERY_TOLERANCE, now + DELIVERY_TOLERANCE] {
            assert_eq!(
                registry.verify_completion("registry-a", content(), edge),
                Ok(("casework-a", 30)),
            );
        }
        assert_eq!(
            registry.verify_completion("registry-b", content(), now),
            Err(FailedCheck::DeliverySignature)
        );
        assert_eq!(
            registry.verify_completion("unknown", content(), now),
            Err(FailedCheck::DeliverySignature)
        );
    }

    #[test]
    fn completion_recipient_bindings_must_be_unique() {
        assert!(ReviewAuthorityRegistry::new(BTreeMap::from([
            (
                "casework-a".to_owned(),
                authority("casework-a", Some((1, "registry-a")))
            ),
            (
                "casework-b".to_owned(),
                authority("casework-b", Some((2, "registry-a")))
            ),
        ]))
        .is_err());
    }

    #[test]
    fn only_an_authority_that_cannot_answer_now_spends_no_attempt() {
        use registry_platform_httputil::client::TransportKind;
        for (kind, temporary) in [
            (TransportKind::Connect, true),
            (TransportKind::Timeout, true),
            (TransportKind::Exchange, true),
            (TransportKind::ResponseTooLarge, false),
        ] {
            let error = ReviewClientError::Transport { kind };
            assert_eq!(temporary_failure(&error), temporary, "{error}");
        }
        for (status, temporary) in [
            (200, false),
            (201, false),
            (302, false),
            (400, false),
            (401, true),
            (403, false),
            (404, false),
            (408, true),
            (409, false),
            (410, false),
            (422, false),
            (429, true),
            (500, true),
            (503, true),
        ] {
            let error = ReviewClientError::Protocol {
                status,
                failure: registry_review_client::ReviewProtocolFailure::Body,
                trace_id: None,
            };
            assert_eq!(temporary_failure(&error), temporary, "{status}");
        }
        assert!(!temporary_failure(&ReviewClientError::DevelopmentPeer));
    }

    #[test]
    fn submission_error_classification_retries_only_uncertain_failures() {
        assert!(terminal_submission_error(
            &ReviewClientError::Configuration {
                reason: "invalid configuration"
            }
        ));
        assert!(terminal_submission_error(
            &ReviewClientError::InvalidRequest {
                reason: "invalid request"
            }
        ));
        assert!(!terminal_submission_error(&ReviewClientError::Protocol {
            status: 201,
            failure: registry_review_client::ReviewProtocolFailure::Body,
            trace_id: None,
        }));
        for status in [400, 403, 404, 409, 410, 422] {
            assert!(terminal_submission_problem_status(status), "{status}");
        }
        assert!(!terminal_submission_problem_status(401));
        assert!(!terminal_submission_problem_status(429));
        assert!(!terminal_submission_problem_status(503));
        assert!(!terminal_submission_error(&ReviewClientError::Transport {
            kind: registry_platform_httputil::client::TransportKind::Timeout,
        }));
    }

    #[test]
    fn only_a_member_the_authority_does_not_know_reads_as_an_outdated_authority() {
        let mismatch = Some(ReviewValidationReason::SchemaMismatch);
        assert!(outdated_authority_refusal(
            422,
            "request.unprocessable",
            mismatch
        ));
        for (status, code, reason) in [
            (422, "request.unprocessable", None),
            (
                422,
                "request.unprocessable",
                Some(ReviewValidationReason::ConstraintViolated),
            ),
            (422, "request.invalid", mismatch),
            (400, "request.unprocessable", mismatch),
            (400, "request.invalid", mismatch),
            (409, "review.submission-conflict", None),
        ] {
            assert!(
                !outdated_authority_refusal(status, code, reason),
                "{status} {code} {reason:?}"
            );
            assert!(terminal_submission_problem_status(status));
        }
    }

    #[test]
    fn a_hand_off_refusal_names_only_an_allowlisted_authority_code() {
        for code in PUBLIC_REFUSAL_CODES {
            assert_eq!(allowlisted_refusal_code(Some(code)), code);
        }
        for other in [None, Some("producer.refused"), Some("review.refused-later")] {
            assert_eq!(
                allowlisted_refusal_code(other),
                "review.refused",
                "{other:?}"
            );
        }
        assert_eq!(
            public_refusal_code(&ReviewClientError::Configuration {
                reason: "invalid configuration"
            }),
            None,
            "a failure on this side is not an authority refusal"
        );
    }

    #[test]
    fn completion_recipient_accepts_only_bounded_visible_ascii() {
        let at_bound = "x".repeat(MAXIMUM_COMPLETION_RECIPIENT_BYTES);
        authority("casework-a", Some((1, &at_bound)));

        for recipient in ["contains space", "contains\t tab", "récepteur"] {
            assert!(
                !valid_completion_recipient(recipient),
                "recipient {recipient:?} cannot be represented by the callback header contract"
            );
        }

        let over_bound = "x".repeat(MAXIMUM_COMPLETION_RECIPIENT_BYTES + 1);
        let client = ReviewClient::new(
            registry_review_client::ReviewClientConfig::new_without_peer_policy(
                "https://casework.example.test/".parse().expect("URL"),
            ),
        )
        .expect("client");
        assert!(
            ReviewAuthorityClient::new(
                "casework-a".to_owned(),
                client,
                Arc::new(
                    registry_platform_httputil::StaticToken::new("outgoing-token".to_owned())
                        .expect("outgoing token"),
                ),
                "producer".to_owned(),
                "registry-producer".to_owned(),
                30,
                Some(test_completion_keys(1)),
                Some(over_bound),
            )
            .is_err(),
            "a completion recipient over the shared byte bound is refused"
        );
    }

    #[test]
    fn review_authority_accepts_the_casework_recovery_bound() {
        let configured = |recovery_days| {
            ReviewAuthorityClient::new(
                "casework-a".to_owned(),
                ReviewClient::new(
                    registry_review_client::ReviewClientConfig::new_without_peer_policy(
                        "https://casework.example.test/".parse().expect("URL"),
                    ),
                )
                .expect("client"),
                Arc::new(
                    registry_platform_httputil::StaticToken::new("outgoing-token".to_owned())
                        .expect("outgoing token"),
                ),
                "producer".to_owned(),
                "registry-producer".to_owned(),
                recovery_days,
                None,
                None,
            )
        };

        assert!(configured(91).is_ok());
        assert!(configured(MAXIMUM_REVIEW_RECOVERY_DAYS).is_ok());
        assert!(configured(0).is_err());
        assert!(configured(MAXIMUM_REVIEW_RECOVERY_DAYS + 1).is_err());
    }

    #[test]
    fn polling_only_authority_has_no_completion_sender() {
        let registry = ReviewAuthorityRegistry::new(BTreeMap::from([(
            "casework-a".to_owned(),
            authority("casework-a", None),
        )]))
        .expect("registry");

        assert!(registry.completion_bindings.is_empty());
        assert_eq!(
            registry.submission_binding("casework-a"),
            Some(("casework-a-producer", 30))
        );
    }
}
