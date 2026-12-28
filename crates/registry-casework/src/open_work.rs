//! Open work and the package that is running now.
//!
//! Work accepted under an earlier package keeps the policy it was accepted
//! under. This module reads that stored policy, says whether the work can
//! *continue* under the current configuration, and names why it is *blocked*
//! when it cannot. Activation plans, startup, every reviewer action and the
//! operator cancel ask the same question here, so they cannot disagree.
use crate::{PostgresStore, ReviewRuntimeError, StoreError};
use chrono::{DateTime, Utc};
use registry_casework_core::{
    declared_result_files, CaseworkActsAs, CaseworkProject, ClockPolicy, ContentDigest,
    PolicyBinding, ResultFileRule, ReviewContextPolicy, ReviewContextProvider, ReviewPolicyClosure,
    ReviewProgressCode, StoredClosureError,
};
use serde::Serialize;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use uuid::Uuid;

/// How many item ids one group of the report names.
const REPORTED_IDS: usize = 10;

/// The members of a stored policy that show a review without running it.
///
/// They are read from the JSON as stored, never through this release's policy
/// types, so a review stays listed, shown and cancellable when this release
/// cannot run its policy.
#[derive(Clone, Debug)]
pub(crate) struct PolicyDocument(Value);

impl PolicyDocument {
    pub(crate) fn new(document: Value) -> Self {
        Self(document)
    }

    pub(crate) fn requires_answers(&self) -> bool {
        self.0.get("requiredAnswers").is_some()
    }

    fn stage(&self, index: usize) -> Option<&Value> {
        self.0.get("stages")?.get(index)
    }

    pub(crate) fn stage_id(&self, index: u16) -> Option<&str> {
        self.stage(usize::from(index))?.get("id")?.as_str()
    }

    pub(crate) fn progress_code(&self, index: u16) -> Option<ReviewProgressCode> {
        let code = self
            .stage(usize::from(index))?
            .get("publicProgressCode")?
            .as_str()?;
        ReviewProgressCode::parse(code).ok()
    }

    pub(crate) fn deciding_profiles(&self, index: u16) -> Vec<String> {
        self.stage(usize::from(index))
            .and_then(|stage| stage.get("decidingProfiles")?.as_array())
            .into_iter()
            .flatten()
            .filter_map(|id| id.as_str().map(str::to_owned))
            .collect()
    }

    /// The index of every stage `profile` may decide.
    pub(crate) fn stages_decided_by(&self, profile: &str) -> Vec<i32> {
        let stages = self.0.get("stages").and_then(Value::as_array);
        (0..stages.map_or(0, Vec::len))
            .filter_map(|index| u16::try_from(index).ok())
            .filter(|index| {
                self.deciding_profiles(*index)
                    .iter()
                    .any(|id| id == profile)
            })
            .map(i32::from)
            .collect()
    }

    pub(crate) fn outcome_label(&self, outcome: &str) -> Option<&str> {
        self.0
            .get("outcomes")?
            .as_array()?
            .iter()
            .find(|item| item.get("id").and_then(Value::as_str) == Some(outcome))?
            .get("label")?
            .as_str()
    }

    pub(crate) fn binding(&self) -> Option<PolicyBinding> {
        let identity = self.0.get("identity")?;
        Some(PolicyBinding {
            id: identity.get("id")?.as_str()?.to_owned(),
            version: identity.get("version")?.as_str()?.to_owned(),
            digest: ContentDigest::parse(identity.get("digest")?.as_str()?).ok()?,
        })
    }

    pub(crate) fn context_provider(&self) -> Option<&str> {
        self.0.get("context")?.get("provider")?.as_str()
    }

    /// The file a result under this policy may name. A settled result keeps
    /// its file for as long as it is kept, whichever release reads it.
    pub(crate) fn result_files(&self) -> Vec<ResultFileRule> {
        declared_result_files(self.0.get("resultSchema"))
    }

    /// Whether reviews under this policy hold or show a file.
    pub(crate) fn uses_files(&self) -> bool {
        !self.result_files().is_empty()
            || !declared_result_files(self.0.get("displaySchema")).is_empty()
            || self.0["displaySchema"]["x-registry-office"]["questions"]
                .as_object()
                .is_some_and(|questions| {
                    questions
                        .values()
                        .any(|rule| rule["input"]["type"] == "file")
                })
    }

    /// Terminal and accountability retention, in days.
    pub(crate) fn retention_days(&self) -> Option<(u32, u32)> {
        let retention = self.0.get("retention")?;
        let days = |member: &str| {
            let days = u32::try_from(retention.get(member)?.as_u64()?).ok()?;
            (1..=registry_casework_core::MAXIMUM_REVIEW_RETENTION_DAYS)
                .contains(&days)
                .then_some(days)
        };
        Some((
            days("terminalRetentionDays")?,
            days("accountabilityRetentionDays")?,
        ))
    }
}

/// The policy a review was accepted under, as Casework stored it.
#[derive(Clone, Debug)]
pub(crate) struct StoredPolicy {
    /// The identity the producer was given at acceptance.
    pub(crate) binding: PolicyBinding,
    pub(crate) document: PolicyDocument,
    closure: Result<ReviewPolicyClosure, StoredClosureError>,
}

impl StoredPolicy {
    /// Read a stored policy, verifying it over the stored document. A policy
    /// this release cannot run is kept with its reason and never an error
    /// here: it blocks its own review and no other.
    pub(crate) fn read(binding: PolicyBinding, document: Value) -> Self {
        let closure = ReviewPolicyClosure::from_stored(&document).and_then(|closure| {
            if closure.binding() == binding {
                Ok(closure)
            } else {
                Err(StoredClosureError::DigestMismatch)
            }
        });
        Self {
            binding,
            document: PolicyDocument(document),
            closure,
        }
    }

    /// The policy to run, or the refusal of an action on a blocked review.
    pub(crate) fn closure(&self) -> Result<&ReviewPolicyClosure, ReviewRuntimeError> {
        self.closure
            .as_ref()
            .map_err(|error| ReviewRuntimeError::Blocked(error.to_string()))
    }

    /// The policy when this release can read it.
    pub(crate) fn readable(&self) -> Option<&ReviewPolicyClosure> {
        self.closure.as_ref().ok()
    }
}

/// The configuration open work is compared with.
#[derive(Clone)]
pub(crate) struct CurrentConfiguration<'a> {
    pub(crate) project: &'a CaseworkProject,
    pub(crate) providers: Vec<&'a dyn ReviewContextProvider>,
}

/// The stored facts that decide whether an open review can continue.
pub(crate) struct OpenReview<'a> {
    pub(crate) policy: &'a StoredPolicy,
    pub(crate) producer_id: &'a str,
    pub(crate) source_namespace: &'a str,
    pub(crate) active_stage: usize,
    pub(crate) names_initiator: bool,
}

/// Why an open review cannot continue.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) enum BlockReason {
    /// The stored policy itself. No package change can help.
    Policy(String),
    Queue(String),
    NoDecidingProfile(String),
    /// The people of this profile would be named by another claim than the one
    /// earlier decisions and the initiator were recorded under, so nobody
    /// could be shown to be a different person.
    ReviewerClaim(String),
    InitiatorClaim,
    InitiatorIssuer(String),
    /// The producer is gone or signs in as somebody else, so it could not
    /// read a result either.
    ProducerIdentity(String),
    Producer(String),
    ContextProvider(String),
    /// The package still declares the provider the review was accepted with,
    /// but the runtime configuration binds no deployment for it. The process
    /// that serves may bind it, so this says nothing about the review itself.
    ContextProviderUnbound {
        provider: String,
        deployment_ref: String,
    },
}

impl BlockReason {
    /// The reason without the configuration ids, for the audit.
    pub(crate) fn code(&self) -> &'static str {
        match self {
            Self::Policy(_) => "policy-unreadable",
            Self::Queue(_) => "queue-removed",
            Self::NoDecidingProfile(_) => "no-deciding-profile",
            Self::ReviewerClaim(_) => "reviewer-claim-changed",
            Self::InitiatorClaim => "initiator-claim-changed",
            Self::InitiatorIssuer(_) => "initiator-issuer-changed",
            Self::ProducerIdentity(_) => "producer-identity-changed",
            Self::Producer(_) => "producer-changed",
            Self::ContextProvider(_) => "context-provider-changed",
            Self::ContextProviderUnbound { .. } => "context-provider-unbound",
        }
    }

    pub(crate) fn message(&self) -> String {
        match self {
            Self::Policy(message) => message.clone(),
            Self::Queue(queue) => {
                format!("queue {queue}, which its policy still needs, is not in this package")
            }
            Self::NoDecidingProfile(stage) => format!(
                "no access profile that may decide its stage {stage} is left in this package"
            ),
            Self::ReviewerClaim(profile) => format!(
                "access profile {profile} identifies people by another principal claim than when the review was accepted"
            ),
            Self::InitiatorClaim => {
                "people are identified by another principal claim than its initiator was recorded under"
                    .to_owned()
            }
            Self::InitiatorIssuer(producer) => format!(
                "producer {producer} has another trustedInitiatorIssuer, or none, than the one its initiator was recorded under"
            ),
            Self::ProducerIdentity(producer) => format!(
                "producer {producer} is not in this package or is bound to another identity than when the review was accepted"
            ),
            Self::Producer(producer) => format!(
                "producer {producer} no longer has the access profile, source namespace or review policy the review was accepted with"
            ),
            Self::ContextProvider(provider) => format!(
                "context provider {provider}, or the contract it is read under, is not the one the review was accepted with"
            ),
            Self::ContextProviderUnbound {
                provider,
                deployment_ref,
            } => format!(
                "the runtime configuration has no contextProviders.{deployment_ref} entry for context provider {provider}"
            ),
        }
    }

    fn restore(&self) -> Option<String> {
        match self {
            Self::Policy(_) => None,
            Self::Queue(queue) => Some(format!("queue {queue}")),
            Self::NoDecidingProfile(stage) => {
                Some(format!("an access profile that decides stage {stage}"))
            }
            Self::ReviewerClaim(profile) => {
                Some(format!("the principal claim of access profile {profile}"))
            }
            Self::InitiatorClaim => Some("the principal claim people are identified by".to_owned()),
            Self::InitiatorIssuer(producer) => {
                Some(format!("the trustedInitiatorIssuer of producer {producer}"))
            }
            Self::ProducerIdentity(producer) | Self::Producer(producer) => {
                Some(format!("producer {producer} as it was"))
            }
            Self::ContextProvider(provider) => {
                Some(format!("context provider {provider} and its contract"))
            }
            Self::ContextProviderUnbound { deployment_ref, .. } => {
                Some(format!("contextProviders.{deployment_ref}"))
            }
        }
    }
}

/// The command that ends one blocked review.
const CANCEL_REVIEW: &str = "caseworkctl review-recovery cancel-review --runtime-config FILE --request-id REQUEST_ID --operator-reference REFERENCE";

/// The `contextProviders` entries whose absence is the only reason in
/// `reasons`, or none when the package itself blocks the review.
pub(crate) fn missing_bindings(reasons: &BTreeSet<BlockReason>) -> Option<String> {
    let entries: Option<Vec<_>> = reasons
        .iter()
        .map(|reason| match reason {
            BlockReason::ContextProviderUnbound { deployment_ref, .. } => {
                Some(format!("contextProviders.{deployment_ref}"))
            }
            _ => None,
        })
        .collect();
    entries
        .filter(|entries| !entries.is_empty())
        .map(|entries| entries.join(", "))
}

fn review_exit(reasons: &BTreeSet<BlockReason>) -> String {
    if let Some(entries) = missing_bindings(reasons) {
        return format!(
            "the package blocks none of them; add {entries} to the runtime configuration, then run the command or start the service again"
        );
    }
    let restore: Option<Vec<String>> = reasons.iter().map(BlockReason::restore).collect();
    let exit = match restore {
        Some(items) => format!(
            "put back {} and apply the package again, or cancel each review with `{CANCEL_REVIEW}`",
            items.join(", ")
        ),
        None => format!(
            "finish the reviews on the release that stored them, or cancel each one with `{CANCEL_REVIEW}`"
        ),
    };
    let unreadable_for = reasons.iter().find_map(|reason| match reason {
        BlockReason::ProducerIdentity(producer) => Some(producer),
        _ => None,
    });
    match unreadable_for {
        Some(producer) => format!(
            "{exit}. Producer {producer} cannot read the cancelled result under a new identity: put the old identity back until it has read it, or the applicant files again there"
        ),
        None => exit,
    }
}

pub(crate) fn describe_reasons(reasons: &BTreeSet<BlockReason>) -> String {
    reasons
        .iter()
        .map(BlockReason::message)
        .collect::<Vec<_>>()
        .join("; ")
}

impl CurrentConfiguration<'_> {
    /// Why `review` cannot continue. Empty when it can.
    pub(crate) fn block_reasons(&self, review: &OpenReview<'_>) -> BTreeSet<BlockReason> {
        let policy = match &review.policy.closure {
            Ok(policy) => policy,
            Err(error) => return BTreeSet::from([BlockReason::Policy(error.to_string())]),
        };
        let mut reasons = BTreeSet::new();
        let queue_exists = |id: &str| self.project.queues.iter().any(|queue| queue.id == id);
        for stage in policy.stages.iter().skip(review.active_stage) {
            if !queue_exists(&stage.queue) {
                reasons.insert(BlockReason::Queue(stage.queue.clone()));
            }
            if !stage
                .deciding_profiles
                .iter()
                .any(|id| self.membership_kind(id).is_some())
            {
                reasons.insert(BlockReason::NoDecidingProfile(stage.id.clone()));
            }
        }
        for rule in &policy.routing {
            if !queue_exists(&rule.queue) {
                reasons.insert(BlockReason::Queue(rule.queue.clone()));
            }
        }
        for clock in &policy.dependencies.clocks {
            if let ClockPolicy::Stage { steps, .. } = clock {
                for step in steps {
                    if !queue_exists(&step.action.reassign.queue) {
                        reasons.insert(BlockReason::Queue(step.action.reassign.queue.clone()));
                    }
                }
            }
        }
        // Every stage counts, not only the ones still to come: an earlier
        // reviewer is excluded from later stages by the identity recorded then.
        for id in policy
            .stages
            .iter()
            .flat_map(|stage| &stage.deciding_profiles)
        {
            let current = self.profile(id).map(|profile| &profile.principal_claim);
            let frozen = policy
                .dependencies
                .access_profiles
                .iter()
                .find(|profile| profile.id == *id)
                .map(|profile| &profile.principal_claim);
            if current.is_some() && current != frozen {
                reasons.insert(BlockReason::ReviewerClaim(id.clone()));
            }
        }
        let frozen_producer = policy
            .dependencies
            .trusted_producers
            .iter()
            .find(|producer| producer.id == review.producer_id);
        let current_producer = self
            .project
            .trusted_producers
            .iter()
            .find(|producer| producer.id == review.producer_id);
        match (current_producer, frozen_producer) {
            (Some(current), Some(frozen))
                if current.issuer == frozen.issuer && current.subject == frozen.subject =>
            {
                let same = current.profile == frozen.profile
                    && self.producer_profile_unchanged(policy, &frozen.profile)
                    && current
                        .source_namespaces
                        .iter()
                        .any(|namespace| namespace == review.source_namespace)
                    && current.review_policies.contains(&policy.identity.id);
                if !same {
                    reasons.insert(BlockReason::Producer(review.producer_id.to_owned()));
                }
            }
            _ => {
                reasons.insert(BlockReason::ProducerIdentity(review.producer_id.to_owned()));
            }
        }
        if review.names_initiator
            && !self.initiator_claim_unchanged(review.policy, review.producer_id)
        {
            reasons.insert(BlockReason::InitiatorClaim);
        }
        // An excluded initiator is compared by address and claim. A producer that
        // is gone is already a reason of its own.
        let excludes_initiator = review.names_initiator
            && policy
                .stages
                .iter()
                .skip(review.active_stage)
                .any(|stage| stage.exclude_initiator);
        if let (true, Some(current), Some(frozen)) =
            (excludes_initiator, current_producer, frozen_producer)
        {
            if current.trusted_initiator_issuer != frozen.trusted_initiator_issuer {
                reasons.insert(BlockReason::InitiatorIssuer(review.producer_id.to_owned()));
            }
        }
        if let ReviewContextPolicy::CurrentSource { provider, .. } = &policy.context {
            reasons.extend(self.context_provider_block(policy, provider));
        }
        reasons
    }

    /// The deciding profiles that a remaining stage names and that ask more of
    /// a person than when the review was accepted, or are gone. Another
    /// profile can still decide, so the review continues, but the people of
    /// these profiles cannot act on it.
    fn stalled_profiles(&self, review: &OpenReview<'_>) -> BTreeSet<String> {
        let Some(policy) = review.policy.readable() else {
            return BTreeSet::new();
        };
        policy
            .stages
            .iter()
            .skip(review.active_stage)
            .flat_map(|stage| &stage.deciding_profiles)
            .filter(|id| {
                let frozen = policy
                    .dependencies
                    .access_profiles
                    .iter()
                    .find(|profile| profile.id == **id);
                match (self.profile(id), frozen) {
                    (Some(current), Some(frozen)) => {
                        self.membership_kind(id).is_none()
                            || current
                                .required_scopes
                                .iter()
                                .any(|scope| !frozen.required_scopes.contains(scope))
                    }
                    _ => true,
                }
            })
            .cloned()
            .collect()
    }

    fn profile(&self, id: &str) -> Option<&registry_casework_core::AccessProfile> {
        self.project
            .access_profiles
            .iter()
            .find(|profile| profile.id == id)
    }

    /// The Directory membership a person needs to decide under profile `id`
    /// today, or none when the profile is gone or decides nothing.
    fn membership_kind(&self, id: &str) -> Option<&'static str> {
        match self.profile(id)?.acts_as {
            CaseworkActsAs::Staff => Some("staff"),
            CaseworkActsAs::Supervisor => Some("supervisor"),
            CaseworkActsAs::Administrator
            | CaseworkActsAs::Requester
            | CaseworkActsAs::Operator
            | CaseworkActsAs::Recovery => None,
        }
    }

    /// Every access profile a person decides under today, beside the
    /// Directory membership it needs.
    pub(crate) fn reviewer_profiles(&self) -> (Vec<&str>, Vec<&'static str>) {
        self.project
            .access_profiles
            .iter()
            .filter_map(|profile| Some((profile.id.as_str(), self.membership_kind(&profile.id)?)))
            .unzip()
    }

    /// How long one source read may take.
    pub(crate) fn page_deadline(&self) -> std::time::Duration {
        std::time::Duration::from_millis(self.project.inbox.page_deadline_milliseconds)
    }

    /// The Directory memberships that let a person decide under any of
    /// `profiles` today.
    pub(crate) fn membership_kinds(&self, profiles: &[String]) -> Vec<String> {
        profiles
            .iter()
            .filter_map(|id| self.membership_kind(id))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .map(str::to_owned)
            .collect()
    }

    /// The claim every person is identified by, when there is exactly one.
    fn human_principal_claim(&self) -> Option<&str> {
        let claims: BTreeSet<_> = self
            .project
            .access_profiles
            .iter()
            .filter(|profile| {
                !self
                    .project
                    .trusted_producers
                    .iter()
                    .any(|producer| producer.profile == profile.id)
            })
            .map(|profile| profile.principal_claim.as_str())
            .collect();
        (claims.len() == 1).then(|| *claims.first().expect("one human principal claim"))
    }

    /// People are still identified by the claim the initiator of a review from
    /// `producer_id` was recorded under. Under another claim the same value may
    /// name somebody else. False as well when the stored policy cannot be read,
    /// because the claim is then unknown.
    pub(crate) fn initiator_claim_unchanged(
        &self,
        policy: &StoredPolicy,
        producer_id: &str,
    ) -> bool {
        let recorded = policy.readable().and_then(|policy| {
            policy
                .dependencies
                .trusted_producers
                .iter()
                .find(|producer| producer.id == producer_id)?
                .trusted_initiator_principal_claim
                .as_deref()
        });
        recorded.is_some() && recorded == self.human_principal_claim()
    }

    fn producer_profile_unchanged(&self, policy: &ReviewPolicyClosure, id: &str) -> bool {
        let frozen = policy
            .dependencies
            .access_profiles
            .iter()
            .find(|profile| profile.id == id);
        matches!((self.profile(id), frozen), (Some(current), Some(frozen))
            if current.acts_as == frozen.acts_as
                && current.principal_claim == frozen.principal_claim)
    }

    pub(crate) fn context_provider_unchanged(
        &self,
        policy: &ReviewPolicyClosure,
        provider: &str,
    ) -> bool {
        self.context_provider_block(policy, provider).is_none()
    }

    /// None while the policy still reads the same contract from the same
    /// deployment, and the provider still offers every capability the policy
    /// was frozen with. Capabilities added since may serve new work.
    fn context_provider_block(
        &self,
        policy: &ReviewPolicyClosure,
        provider: &str,
    ) -> Option<BlockReason> {
        let same_contract =
            self.project.review_policies.iter().any(|current| {
                current.id == policy.identity.id && current.context == policy.context
            });
        let loaded = self
            .providers
            .iter()
            .find(|loaded| loaded.provider_id() == provider);
        let frozen = policy.dependencies.context_provider.as_ref();
        let current = self
            .project
            .context_providers
            .iter()
            .find(|current| current.id == provider);
        let changed = || BlockReason::ContextProvider(provider.to_owned());
        let (Some(frozen), Some(current)) = (frozen, current) else {
            return Some(changed());
        };
        let declared_unchanged = same_contract
            && current.source_namespace == frozen.source_namespace
            && current.deployment_ref == frozen.deployment_ref
            && frozen
                .capabilities
                .iter()
                .all(|capability| current.capabilities.contains(capability))
            && frozen.service_profiles.iter().all(|(capability, profile)| {
                current.service_profiles.get(capability) == Some(profile)
            });
        if !declared_unchanged {
            return Some(changed());
        }
        let Some(loaded) = loaded else {
            return Some(BlockReason::ContextProviderUnbound {
                provider: provider.to_owned(),
                deployment_ref: current.deployment_ref.clone(),
            });
        };
        let served = frozen
            .capabilities
            .iter()
            .all(|capability| loaded.capabilities().contains(capability));
        (!served).then(changed)
    }
}

/// What one package does to the open work in the database.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(extend("additionalProperties" = false)))]
#[serde(rename_all = "camelCase")]
pub struct OpenWork {
    pub reviews: OpenReviews,
    pub completion_deliveries: OpenCompletionDeliveries,
}

impl OpenWork {
    /// Every blocked item. `apply` compares it with `--accept-blocked`.
    pub fn blocked(&self) -> u64 {
        self.reviews.blocked + self.completion_deliveries.blocked
    }

    /// Each group of blocked work, for a person to read.
    pub fn blocked_groups(&self) -> Vec<BlockedGroup> {
        let reviews = self.reviews.blocked_by.iter().map(|group| BlockedGroup {
            blocked: format!(
                "{} open review(s) of policy {} version {} blocked: {}",
                group.reviews,
                group.policy,
                group.version,
                group.reasons.join("; ")
            ),
            exit: group.exit.clone(),
            missing_binding: group.missing_binding,
        });
        let deliveries = self
            .completion_deliveries
            .blocked_by
            .iter()
            .map(|group| BlockedGroup {
                blocked: format!(
                    "{} completion delivery(s) to destination {} blocked: {}",
                    group.deliveries, group.destination, group.reason
                ),
                exit: group.exit.clone(),
                missing_binding: false,
            });
        reviews.chain(deliveries).collect()
    }
}

/// One group of blocked work as a warning says it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BlockedGroup {
    /// How many items, and why.
    pub blocked: String,
    /// What to do about them.
    pub exit: String,
    /// The package blocks none of them. Only this runtime configuration does,
    /// because it binds no deployment for a provider the package declares.
    pub missing_binding: bool,
}

/// Open reviews. `continues` and `blocked` add up to all of them.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(extend("additionalProperties" = false)))]
#[serde(rename_all = "camelCase")]
pub struct OpenReviews {
    pub continues: u64,
    pub blocked: u64,
    /// When the oldest blocked review was accepted.
    pub oldest_blocked_at: Option<DateTime<Utc>>,
    pub blocked_by: Vec<BlockedReviews>,
    /// Reviews counted in `continues` that some of their reviewers can no
    /// longer act on.
    pub stalled_by: Vec<StalledReviews>,
}

/// Blocked reviews of one policy version that share their reasons.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(extend("additionalProperties" = false)))]
#[serde(rename_all = "camelCase")]
pub struct BlockedReviews {
    pub policy: String,
    pub version: String,
    pub reviews: u64,
    pub oldest_at: DateTime<Utc>,
    pub reasons: Vec<String>,
    /// What to do about them.
    pub exit: String,
    /// The oldest request ids, at most ten.
    pub request_ids: Vec<Uuid>,
    /// See [`BlockedGroup::missing_binding`]. The report says it as a warning
    /// of its own.
    #[serde(skip)]
    pub missing_binding: bool,
}

/// Reviews of one policy version that a deciding profile no longer reaches.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(extend("additionalProperties" = false)))]
#[serde(rename_all = "camelCase")]
pub struct StalledReviews {
    pub policy: String,
    pub version: String,
    pub reviews: u64,
    pub access_profile: String,
}

/// Completion deliveries still to be sent. `continues` and `blocked` add up to
/// all of them.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(extend("additionalProperties" = false)))]
#[serde(rename_all = "camelCase")]
pub struct OpenCompletionDeliveries {
    pub continues: u64,
    pub blocked: u64,
    /// When the oldest blocked delivery's review settled.
    pub oldest_blocked_at: Option<DateTime<Utc>>,
    pub blocked_by: Vec<BlockedCompletionDeliveries>,
}

/// Blocked deliveries to one destination.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(extend("additionalProperties" = false)))]
#[serde(rename_all = "camelCase")]
pub struct BlockedCompletionDeliveries {
    pub destination: String,
    pub deliveries: u64,
    pub oldest_at: DateTime<Utc>,
    pub reason: String,
    pub exit: String,
}

/// Read what `configuration` does to the open work `transaction` sees.
pub(crate) async fn open_work_in(
    transaction: &tokio_postgres::Transaction<'_>,
    configuration: &CurrentConfiguration<'_>,
    completion_destinations: &[String],
) -> Result<OpenWork, StoreError> {
    Ok(OpenWork {
        reviews: open_reviews(transaction, configuration).await?,
        completion_deliveries: open_deliveries(transaction, completion_destinations).await?,
    })
}

fn count(value: i64) -> Result<u64, StoreError> {
    u64::try_from(value).map_err(|_| StoreError::Corrupt)
}

/// Blocked reviews with the same policy and reasons, and when the oldest of
/// each counted row were received.
struct GroupedReviews {
    reviews: BlockedReviews,
    oldest: Vec<(DateTime<Utc>, Uuid)>,
}

async fn open_reviews(
    transaction: &tokio_postgres::Transaction<'_>,
    configuration: &CurrentConfiguration<'_>,
) -> Result<OpenReviews, StoreError> {
    let rows = transaction
        .query(
            &format!(
                "SELECT policy_id,policy_version,policy_digest,policy_snapshot,producer_id,
                        source_namespace,active_stage_index,
                        initiator_issuer IS NOT NULL AND initiator_subject IS NOT NULL,
                        count(*),min(created_at),
                        (array_agg(request_id ORDER BY created_at,request_id))[1:{REPORTED_IDS}],
                        (array_agg(created_at ORDER BY created_at,request_id))[1:{REPORTED_IDS}]
                   FROM casework_review_requests
                  WHERE lifecycle='reviewing'
                  GROUP BY 1,2,3,4,5,6,7,8
                  ORDER BY 10,1,2,3"
            ),
            &[],
        )
        .await?;
    let mut report = OpenReviews::default();
    let mut blocked: BTreeMap<(String, String, BTreeSet<BlockReason>), GroupedReviews> =
        BTreeMap::new();
    let mut stalled: BTreeMap<(String, String, String), u64> = BTreeMap::new();
    for row in rows {
        let policy = StoredPolicy::read(
            PolicyBinding {
                id: row.get(0),
                version: row.get(1),
                digest: ContentDigest::parse(&row.get::<_, String>(2))
                    .map_err(|_| StoreError::Corrupt)?,
            },
            row.get(3),
        );
        let producer_id: String = row.get(4);
        let source_namespace: String = row.get(5);
        let review = OpenReview {
            policy: &policy,
            producer_id: &producer_id,
            source_namespace: &source_namespace,
            active_stage: row
                .get::<_, Option<i32>>(6)
                .and_then(|index| usize::try_from(index).ok())
                .ok_or(StoreError::Corrupt)?,
            names_initiator: row.get(7),
        };
        let reviews = count(row.get(8))?;
        let oldest_at: DateTime<Utc> = row.get(9);
        let request_ids: Vec<Uuid> = row.get(10);
        let created_at: Vec<DateTime<Utc>> = row.get(11);
        let PolicyBinding { id, version, .. } = &policy.binding;
        let reasons = configuration.block_reasons(&review);
        if reasons.is_empty() {
            report.continues += reviews;
            for profile in configuration.stalled_profiles(&review) {
                *stalled
                    .entry((id.clone(), version.clone(), profile))
                    .or_default() += reviews;
            }
            continue;
        }
        report.blocked += reviews;
        report.oldest_blocked_at = report.oldest_blocked_at.or(Some(oldest_at));
        // Rows come by their oldest review, so a group keeps its first row's
        // age. The reviews behind it can be of any age.
        let group = blocked
            .entry((id.clone(), version.clone(), reasons.clone()))
            .or_insert_with(|| GroupedReviews {
                reviews: BlockedReviews {
                    policy: id.clone(),
                    version: version.clone(),
                    reviews: 0,
                    oldest_at,
                    reasons: reasons.iter().map(BlockReason::message).collect(),
                    exit: review_exit(&reasons),
                    request_ids: Vec::new(),
                    missing_binding: missing_bindings(&reasons).is_some(),
                },
                oldest: Vec::new(),
            });
        group.reviews.reviews += reviews;
        group.oldest.extend(created_at.into_iter().zip(request_ids));
    }
    report.blocked_by = blocked
        .into_values()
        .map(|group| BlockedReviews {
            request_ids: oldest_ids(group.oldest),
            ..group.reviews
        })
        .collect();
    report.stalled_by = stalled
        .into_iter()
        .map(
            |((policy, version, access_profile), reviews)| StalledReviews {
                policy,
                version,
                reviews,
                access_profile,
            },
        )
        .collect();
    Ok(report)
}

/// The request ids of the oldest `reviews`, at most [`REPORTED_IDS`].
fn oldest_ids(mut reviews: Vec<(DateTime<Utc>, Uuid)>) -> Vec<Uuid> {
    reviews.sort_unstable();
    reviews
        .into_iter()
        .take(REPORTED_IDS)
        .map(|(_, request_id)| request_id)
        .collect()
}

async fn open_deliveries(
    transaction: &tokio_postgres::Transaction<'_>,
    configured: &[String],
) -> Result<OpenCompletionDeliveries, StoreError> {
    let rows = transaction
        .query(
            "SELECT o.destination_id,o.destination_id=ANY($1),count(*),min(e.completed_at)
               FROM casework_review_completion_outbox o
               JOIN casework_review_terminal_events e USING(event_id)
              WHERE o.state IN ('pending','leased')
                AND o.retained_until>transaction_timestamp()
              GROUP BY 1,2 ORDER BY 4,1",
            &[&configured],
        )
        .await?;
    let mut report = OpenCompletionDeliveries::default();
    for row in rows {
        let destination: String = row.get(0);
        let deliveries = count(row.get(2))?;
        if row.get(1) {
            report.continues += deliveries;
            continue;
        }
        let oldest_at: DateTime<Utc> = row.get(3);
        report.blocked += deliveries;
        report.oldest_blocked_at = report.oldest_blocked_at.or(Some(oldest_at));
        report.blocked_by.push(BlockedCompletionDeliveries {
            deliveries,
            oldest_at,
            reason: format!("destinations.hooks has no destination {destination}"),
            exit: format!(
                "configure destinations.hooks.{destination} again, or leave them: the producer still finds each result in its result feed, and a delivery ends with its review's result window"
            ),
            destination,
        });
    }
    Ok(report)
}

impl PostgresStore {
    /// What `project` does to the open work in this database, read from one
    /// snapshot.
    pub async fn open_work(
        &self,
        project: &CaseworkProject,
        providers: &[&dyn ReviewContextProvider],
        completion_destinations: &[String],
    ) -> Result<OpenWork, StoreError> {
        let mut client = self.client().await?;
        let transaction = client
            .build_transaction()
            .read_only(true)
            .isolation_level(tokio_postgres::IsolationLevel::RepeatableRead)
            .start()
            .await?;
        let report = open_work_in(
            &transaction,
            &CurrentConfiguration {
                project,
                providers: providers.to_vec(),
            },
            completion_destinations,
        )
        .await?;
        transaction.commit().await?;
        Ok(report)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_oldest_ids_are_picked_across_groups() {
        let review = |minute: u32| {
            (
                DateTime::from_timestamp(i64::from(minute) * 60, 0).unwrap(),
                Uuid::from_u128(u128::from(minute)),
            )
        };
        // Two groups of ten, each oldest first, whose ages alternate.
        let even = (0..20).step_by(2).map(review);
        let odd = (1..20).step_by(2).map(review);
        assert_eq!(
            oldest_ids(even.chain(odd).collect()),
            (0..10).map(Uuid::from_u128).collect::<Vec<_>>()
        );
    }
}
