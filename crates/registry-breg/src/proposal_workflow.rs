// SPDX-License-Identifier: Apache-2.0

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use registry_platform_canonical_json::canonicalize_json;
use registry_platform_yaml::{DisplayText, LocalId};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::contract::{
    Operation, MAXIMUM_SUBMIT_ATTESTATION_LABEL_BYTES, MAXIMUM_SUBMIT_IDENTITY_GUARDS,
};
/// Maximum Unicode characters in a source-supplied application reason.
pub const MAX_APPLICATION_REASON_CHARS: usize = 4096;

pub fn valid_application_reason(reason: &str) -> bool {
    !reason.contains('\0') && reason.chars().count() <= MAX_APPLICATION_REASON_CHARS
}

pub const MAX_PROPOSAL_TARGETS: usize = 16;
pub const MAX_PROPOSAL_FIELD_MUTATIONS: usize = 128;
/// Internal proposal and target snapshots retain unchanged encrypted members
/// as tagged base64 envelopes. Keep the authored/plaintext admission ceiling
/// at 2 MiB, but give the stored packet the same deterministic expansion
/// headroom as revision snapshots.
pub const MAX_PROPOSAL_SNAPSHOT_BYTES: usize = crate::history_schema::MAX_HISTORY_SNAPSHOT_BYTES;

const MAX_IDENTIFIER_BYTES: usize = 512;

#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ProposalWorkflow {
    key: ProposalKey,
    owner: TrustedActorRef,
    state: ProposalState,
    current_version: SubmissionVersion,
    workflow_revision: StateRevision,
    proposals: BTreeMap<SubmissionVersion, ProposalSnapshot>,
    application: Option<ApplicationReceipt>,
}

impl ProposalWorkflow {
    pub fn new_draft(
        key: ProposalKey,
        owner: TrustedActorRef,
        workflow_revision: StateRevision,
    ) -> Self {
        Self {
            key,
            owner,
            state: ProposalState::Draft,
            current_version: SubmissionVersion::first(),
            workflow_revision,
            proposals: BTreeMap::new(),
            application: None,
        }
    }

    pub fn state(&self) -> ProposalState {
        self.state
    }

    pub fn key(&self) -> &ProposalKey {
        &self.key
    }

    pub fn owner(&self) -> &TrustedActorRef {
        &self.owner
    }

    pub fn current_version(&self) -> SubmissionVersion {
        self.current_version
    }

    pub fn workflow_revision(&self) -> StateRevision {
        self.workflow_revision
    }

    pub fn proposal(&self, version: SubmissionVersion) -> Option<&ProposalSnapshot> {
        self.proposals.get(&version)
    }

    pub fn current_proposal(&self) -> Option<&ProposalSnapshot> {
        self.proposal(self.current_version)
    }

    pub fn application(&self) -> Option<&ApplicationReceipt> {
        self.application.as_ref()
    }

    pub fn validate_restored(self) -> Result<Self, WorkflowError> {
        self.validate_restored_invariants()?;
        Ok(self)
    }

    #[cfg(feature = "runtime")]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn restore(
        key: ProposalKey,
        owner: TrustedActorRef,
        state: ProposalState,
        current_version: SubmissionVersion,
        workflow_revision: StateRevision,
        proposals: BTreeMap<SubmissionVersion, ProposalSnapshot>,
        application: Option<ApplicationReceipt>,
    ) -> Result<Self, WorkflowError> {
        Self {
            key,
            owner,
            state,
            current_version,
            workflow_revision,
            proposals,
            application,
        }
        .validate_restored()
    }

    pub fn submit(
        mut self,
        context: TrustedTransitionContext,
        proposal: PreparedProposal,
    ) -> Result<WorkflowTransition, WorkflowError> {
        self.refuse_rejected()?;
        if self.state != ProposalState::Draft {
            return Err(WorkflowError::InvalidTransition);
        }
        if self.proposals.contains_key(&self.current_version) {
            return Err(WorkflowError::InvalidTransition);
        }
        let version = self.current_version;
        let proposal = proposal.freeze(&self.key, version, context)?;
        let effect_digest = proposal.effect_digest.clone();
        let review_requirement = proposal.review_requirement().clone();
        self.proposals.insert(version, proposal);
        self.state = ProposalState::Submitted;
        self.workflow_revision = self.workflow_revision.next()?;
        Ok(WorkflowTransition {
            workflow: self,
            effect: TransitionEffect::Submitted {
                version,
                effect_digest,
                review_requirement,
            },
        })
    }

    pub fn revise(
        mut self,
        _context: TrustedTransitionContext,
    ) -> Result<WorkflowTransition, WorkflowError> {
        self.refuse_rejected()?;
        if self.state != ProposalState::Submitted {
            return Err(WorkflowError::InvalidTransition);
        }
        self.state = ProposalState::Draft;
        let version = self.current_version.next()?;
        self.current_version = version;
        self.workflow_revision = self.workflow_revision.next()?;
        Ok(WorkflowTransition {
            workflow: self,
            effect: TransitionEffect::DraftVersionStarted {
                version,
                reason: DraftStartReason::Revision,
            },
        })
    }

    pub fn rebase(
        mut self,
        _context: TrustedTransitionContext,
    ) -> Result<WorkflowTransition, WorkflowError> {
        self.refuse_rejected()?;
        if !matches!(self.state, ProposalState::Draft | ProposalState::Submitted) {
            return Err(WorkflowError::InvalidTransition);
        }
        let version = if self.state == ProposalState::Submitted {
            self.current_version.next()?
        } else {
            self.current_version
        };
        self.state = ProposalState::Draft;
        self.current_version = version;
        self.workflow_revision = self.workflow_revision.next()?;
        Ok(WorkflowTransition {
            workflow: self,
            effect: TransitionEffect::DraftVersionStarted {
                version,
                reason: DraftStartReason::Rebase,
            },
        })
    }

    pub fn cancel(
        mut self,
        _context: TrustedTransitionContext,
    ) -> Result<WorkflowTransition, WorkflowError> {
        // Operation-specific ownership is checked by the Proposal controller;
        // a separately granted operator may cancel another author's work.
        self.refuse_rejected()?;
        if matches!(
            self.state,
            ProposalState::Applied | ProposalState::Cancelled
        ) {
            return Err(WorkflowError::InvalidTransition);
        }
        self.state = ProposalState::Cancelled;
        self.workflow_revision = self.workflow_revision.next()?;
        Ok(WorkflowTransition {
            workflow: self,
            effect: TransitionEffect::Cancelled,
        })
    }

    pub fn edit_draft(
        mut self,
        _context: TrustedTransitionContext,
    ) -> Result<WorkflowTransition, WorkflowError> {
        self.refuse_rejected()?;
        if self.state != ProposalState::Draft {
            return Err(WorkflowError::InvalidTransition);
        }
        self.workflow_revision = self.workflow_revision.next()?;
        let version = self.current_version;
        Ok(WorkflowTransition {
            workflow: self,
            effect: TransitionEffect::DraftVersionStarted {
                version,
                reason: DraftStartReason::Edit,
            },
        })
    }

    pub fn retry(
        mut self,
        _context: TrustedTransitionContext,
    ) -> Result<WorkflowTransition, WorkflowError> {
        self.refuse_rejected()?;
        if self.state != ProposalState::Submitted {
            return Err(WorkflowError::InvalidTransition);
        }
        self.workflow_revision = self.workflow_revision.next()?;
        Ok(WorkflowTransition {
            workflow: self,
            effect: TransitionEffect::RetryScheduled,
        })
    }

    /// Record supporting information without changing the frozen submission.
    pub fn record_addition(
        mut self,
        _context: TrustedTransitionContext,
    ) -> Result<WorkflowTransition, WorkflowError> {
        self.refuse_rejected()?;
        if self.state != ProposalState::Submitted {
            return Err(WorkflowError::InvalidTransition);
        }
        self.workflow_revision = self.workflow_revision.next()?;
        Ok(WorkflowTransition {
            workflow: self,
            effect: TransitionEffect::Added,
        })
    }

    /// Record an arriving review ask without changing the submission.
    pub fn record_ask(
        self,
        context: TrustedTransitionContext,
    ) -> Result<WorkflowTransition, WorkflowError> {
        let mut transition = self.record_addition(context)?;
        transition.effect = TransitionEffect::Asked;
        Ok(transition)
    }

    /// Record a mirrored ask's state change without changing the submission.
    pub fn record_ask_change(
        self,
        context: TrustedTransitionContext,
    ) -> Result<WorkflowTransition, WorkflowError> {
        let mut transition = self.record_addition(context)?;
        transition.effect = TransitionEffect::AskChanged;
        Ok(transition)
    }

    /// Record that the review request ended refused, without changing the
    /// submission.
    pub fn record_review_request_refused(
        self,
        context: TrustedTransitionContext,
    ) -> Result<WorkflowTransition, WorkflowError> {
        let mut transition = self.record_addition(context)?;
        transition.effect = TransitionEffect::ReviewRequestRefused;
        Ok(transition)
    }

    /// Record the applicant's answer without changing the submission.
    pub fn record_answer(
        self,
        context: TrustedTransitionContext,
    ) -> Result<WorkflowTransition, WorkflowError> {
        let mut transition = self.record_addition(context)?;
        transition.effect = TransitionEffect::Answered;
        Ok(transition)
    }

    /// Record a message on the thread, or one side reading it, without
    /// changing the submission. The thread is open while the Proposal is.
    pub fn record_message(
        mut self,
        _context: TrustedTransitionContext,
    ) -> Result<WorkflowTransition, WorkflowError> {
        self.refuse_rejected()?;
        if !matches!(self.state, ProposalState::Draft | ProposalState::Submitted) {
            return Err(WorkflowError::InvalidTransition);
        }
        self.workflow_revision = self.workflow_revision.next()?;
        Ok(WorkflowTransition {
            workflow: self,
            effect: TransitionEffect::Messaged,
        })
    }

    /// Records the review authority's rejection of the current submission.
    /// A rejection is terminal: the review policy's changes-requested outcome,
    /// not this state, is how a reviewer allows another attempt.
    pub fn reject(
        mut self,
        _context: TrustedTransitionContext,
    ) -> Result<WorkflowTransition, WorkflowError> {
        self.refuse_rejected()?;
        if self.state != ProposalState::Submitted {
            return Err(WorkflowError::InvalidTransition);
        }
        self.state = ProposalState::Rejected;
        self.workflow_revision = self.workflow_revision.next()?;
        Ok(WorkflowTransition {
            workflow: self,
            effect: TransitionEffect::Rejected,
        })
    }

    fn refuse_rejected(&self) -> Result<(), WorkflowError> {
        if self.state == ProposalState::Rejected {
            return Err(WorkflowError::Rejected);
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn apply(
        mut self,
        context: TrustedTransitionContext,
        version: SubmissionVersion,
        displayed_digest: &ProposalDigest,
        contract_fingerprint: &ContractFingerprint,
        review_evidence: Option<&crate::review_integration::AcceptedReviewEvidence>,
        observed_targets: Vec<ObservedTarget>,
        application: PreparedApplication,
        reason: Option<String>,
    ) -> Result<WorkflowTransition, WorkflowError> {
        if reason
            .as_deref()
            .is_some_and(|reason| !valid_application_reason(reason))
        {
            return Err(WorkflowError::InvalidApplicationReason);
        }
        self.refuse_rejected()?;
        if self.state != ProposalState::Submitted {
            return Err(WorkflowError::InvalidTransition);
        }
        if version != self.current_version {
            return Err(WorkflowError::StaleSubmissionVersion);
        }
        if self.application.is_some() {
            return Err(WorkflowError::AlreadyApplied);
        }
        let proposal = self
            .proposals
            .get(&version)
            .ok_or(WorkflowError::ProposalUnavailable)?;
        proposal.verify_digest(&self.key)?;
        if !proposal.effect_digest.matches(displayed_digest) {
            return Err(WorkflowError::DigestMismatch);
        }
        if &proposal.contract_fingerprint != contract_fingerprint {
            return Err(WorkflowError::ContractFingerprintMismatch);
        }
        match proposal.review_requirement() {
            crate::model::CompiledProposalReview::None if review_evidence.is_none() => {}
            crate::model::CompiledProposalReview::Required {
                authority,
                source,
                policy,
            } if review_evidence.is_some_and(|evidence| {
                evidence.matches_proposal(
                    authority,
                    source,
                    policy,
                    self.key.proposal_id().as_str(),
                    version.get(),
                    proposal.effect_digest().as_str(),
                    context.now.as_str(),
                )
            }) => {}
            _ => return Err(WorkflowError::ReviewEvidenceMismatch),
        }
        proposal.verify_observed_targets(&observed_targets)?;
        proposal.verify_application_links(&application.result_links)?;

        let receipt = ApplicationReceipt {
            application_id: application.application_id,
            version,
            effect_digest: proposal.effect_digest.clone(),
            applied_by: context.actor,
            applied_at: context.now,
            result_links: application.result_links,
            reason_present: reason.is_some(),
            reason,
        };
        self.state = ProposalState::Applied;
        self.workflow_revision = self.workflow_revision.next()?;
        self.application = Some(receipt.clone());
        Ok(WorkflowTransition {
            workflow: self,
            effect: TransitionEffect::Applied(receipt),
        })
    }

    fn validate_restored_invariants(&self) -> Result<(), WorkflowError> {
        self.key.validate()?;
        self.owner.validate()?;
        self.current_version.validate()?;
        self.workflow_revision.validate()?;

        for (version, proposal) in &self.proposals {
            version.validate()?;
            if *version != proposal.version {
                return Err(WorkflowError::InvalidRestoredState);
            }
            if *version > self.current_version {
                return Err(WorkflowError::InvalidRestoredState);
            }
            proposal.validate_restored(&self.key)?;
        }

        self.validate_restored_application()?;
        self.validate_restored_state()
    }

    fn validate_restored_application(&self) -> Result<(), WorkflowError> {
        let Some(application) = &self.application else {
            return Ok(());
        };
        application.validate()?;
        if application.version != self.current_version {
            return Err(WorkflowError::InvalidRestoredState);
        }
        let proposal = self
            .proposals
            .get(&application.version)
            .ok_or(WorkflowError::InvalidRestoredState)?;
        if !proposal.effect_digest.matches(&application.effect_digest) {
            return Err(WorkflowError::DigestMismatch);
        }
        proposal.verify_restored_application_links(&application.result_links)
    }

    fn validate_restored_state(&self) -> Result<(), WorkflowError> {
        let current_proposal = self.proposals.get(&self.current_version);
        match self.state {
            ProposalState::Draft => {
                if current_proposal.is_some() || self.application.is_some() {
                    return Err(WorkflowError::InvalidRestoredState);
                }
            }
            ProposalState::Submitted => {
                if current_proposal.is_none() || self.application.is_some() {
                    return Err(WorkflowError::InvalidRestoredState);
                }
            }
            ProposalState::Cancelled => {
                if self.application.is_some() {
                    return Err(WorkflowError::InvalidRestoredState);
                }
            }
            ProposalState::Applied => {
                if current_proposal.is_none() || self.application.is_none() {
                    return Err(WorkflowError::InvalidRestoredState);
                }
            }
            ProposalState::Rejected => {
                if current_proposal.is_none() || self.application.is_some() {
                    return Err(WorkflowError::InvalidRestoredState);
                }
            }
        }
        Ok(())
    }
}

/// Exact review binding copied into the immutable proposal snapshot.
pub type FrozenReviewRequirement = crate::model::CompiledProposalReview;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct FrozenInputTarget {
    pub record_type: String,
    pub record_id: RecordId,
}

fn validate_input_targets(targets: &[FrozenInputTarget]) -> Result<(), WorkflowError> {
    if targets.len() > MAX_PROPOSAL_TARGETS {
        return Err(WorkflowError::TooManyTargets);
    }
    let mut seen = BTreeSet::new();
    for target in targets {
        EntityId::new(&target.record_type)?.validate()?;
        target.record_id.validate()?;
        if !seen.insert((&target.record_type, &target.record_id)) {
            return Err(WorkflowError::InvalidRestoredState);
        }
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FrozenPlannerKind {
    Declarative,
    Rhai,
}

#[derive(Clone, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct FrozenPlanningBinding {
    kind: FrozenPlannerKind,
    abi_identifier: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    script_digest: Option<ProposalDigest>,
}

impl FrozenPlanningBinding {
    pub fn new(
        kind: FrozenPlannerKind,
        abi_identifier: impl Into<String>,
        script_digest: Option<ProposalDigest>,
    ) -> Result<Self, WorkflowError> {
        let binding = Self {
            kind,
            abi_identifier: abi_identifier.into(),
            script_digest,
        };
        binding.validate()?;
        Ok(binding)
    }

    pub fn kind(&self) -> FrozenPlannerKind {
        self.kind
    }

    pub fn abi_identifier(&self) -> &str {
        &self.abi_identifier
    }

    pub fn script_digest(&self) -> Option<&ProposalDigest> {
        self.script_digest.as_ref()
    }

    fn validate(&self) -> Result<(), WorkflowError> {
        if self.abi_identifier != "registry.action-plan/v1"
            || matches!(self.kind, FrozenPlannerKind::Rhai) != self.script_digest.is_some()
        {
            return Err(WorkflowError::InvalidPlanningBinding);
        }
        if let Some(digest) = &self.script_digest {
            digest.validate()?;
        }
        Ok(())
    }
}

/// Immutable value-free attachment binding retained in a proposal digest.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct AttachmentManifestEntry {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verification_policy: Option<String>,
    pub sha256: String,
    pub content_type: String,
    pub byte_size: u64,
    /// The document the applicant stated this file is. Absent members keep the
    /// digest of every submission without document types.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub document_type: Option<String>,
}

fn validate_attachment_manifest(
    manifest: &BTreeMap<String, AttachmentManifestEntry>,
) -> Result<(), WorkflowError> {
    if manifest.len() > crate::contract::MAX_ATTACHMENT_SLOTS {
        return Err(WorkflowError::InvalidRestoredState);
    }
    for (slot, entry) in manifest {
        if slot.is_empty()
            || slot.len() > 128
            || slot.chars().any(char::is_control)
            || entry.sha256.len() != 64
            || !entry
                .sha256
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            || entry.content_type.is_empty()
            || entry.content_type.len() > 255
            || entry.content_type.chars().any(char::is_control)
            || entry.byte_size > u64::from(crate::contract::MAX_ATTACHMENT_BYTES)
            || entry
                .document_type
                .as_deref()
                .is_some_and(|id| registry_platform_yaml::LocalId::new(id).is_err())
            || entry.verification_policy.as_ref().is_some_and(|policy| {
                policy.is_empty()
                    || policy == "disabled"
                    || policy.len() > 1024
                    || policy.chars().any(char::is_control)
            })
        {
            return Err(WorkflowError::InvalidRestoredState);
        }
    }
    Ok(())
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct FrozenApplicationPreconditions {
    pub contract: Vec<crate::model::CompiledCommitGuard>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence: Vec<crate::model::CompiledCommitEvidence>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub input_values: BTreeMap<String, serde_json::Value>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub targets: Vec<FrozenGuardTargetSnapshot>,
    /// The inputs an Evidence requirement reads that the Action declared as
    /// timestamps at Submit. Absent in a snapshot frozen before Submit
    /// recorded it, which keeps that snapshot's bytes and digest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence_timestamp_inputs: Option<BTreeSet<String>>,
}

impl FrozenApplicationPreconditions {
    pub fn validate(&self) -> Result<(), WorkflowError> {
        if (self.contract.is_empty() && self.evidence.is_empty())
            || self.targets.len() > MAX_PROPOSAL_TARGETS
        {
            return Err(WorkflowError::InvalidRestoredState);
        }
        let expected_inputs = self
            .contract
            .iter()
            .map(|guard| guard.input.as_str())
            .chain(
                self.evidence
                    .iter()
                    .flat_map(|guard| guard.subjects.values())
                    .flat_map(|subject| subject.selectors.values())
                    .filter_map(|selector| match selector {
                        crate::model::CompiledCommitEvidenceSelector::TargetField {
                            input, ..
                        } => Some(input.as_str()),
                        _ => None,
                    }),
            )
            .collect::<BTreeSet<_>>();
        let actual_inputs = self
            .targets
            .iter()
            .map(|target| target.id.as_str())
            .collect::<BTreeSet<_>>();
        if expected_inputs != actual_inputs || actual_inputs.len() != self.targets.len() {
            return Err(WorkflowError::InvalidRestoredState);
        }
        for guard in &self.contract {
            let target = self
                .targets
                .iter()
                .find(|target| target.id == guard.input)
                .ok_or(WorkflowError::InvalidRestoredState)?;
            target.validate()?;
            if target.entity_id != guard.entity_id
                || self.input_values.get(&guard.input).and_then(Value::as_str)
                    != Some(target.record_id.as_str())
                || guard
                    .referenced_fields()
                    .iter()
                    .any(|field| !target.values.contains_key(field))
                || guard
                    .referenced_inputs()
                    .iter()
                    .any(|input| !self.input_values.contains_key(input))
            {
                return Err(WorkflowError::InvalidRestoredState);
            }
        }
        for target in &self.targets {
            target.validate()?;
        }
        if self
            .evidence_timestamp_inputs
            .as_ref()
            .is_some_and(|timestamps| {
                let read = crate::model::CompiledCommitEvidence::requirement_inputs(&self.evidence);
                timestamps
                    .iter()
                    .any(|input| !read.contains(input.as_str()))
            })
        {
            return Err(WorkflowError::InvalidRestoredState);
        }
        for guard in &self.evidence {
            for selector in guard
                .subjects
                .values()
                .flat_map(|subject| subject.selectors.values())
            {
                let present = match selector {
                    crate::model::CompiledCommitEvidenceSelector::Input { input } => {
                        self.input_values.contains_key(input)
                    }
                    crate::model::CompiledCommitEvidenceSelector::TargetField { input, field } => {
                        self.targets
                            .iter()
                            .find(|target| target.id == *input)
                            .is_some_and(|target| {
                                target.values.contains_key(field)
                                    && self.input_values.get(input).and_then(Value::as_str)
                                        == Some(target.record_id.as_str())
                            })
                    }
                };
                if !present {
                    return Err(WorkflowError::InvalidRestoredState);
                }
            }
        }
        Ok(())
    }
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct FrozenGuardTargetSnapshot {
    pub id: String,
    pub entity_id: String,
    pub record_id: RecordId,
    pub expected_revision: i64,
    pub values: BTreeMap<String, serde_json::Value>,
}

impl FrozenGuardTargetSnapshot {
    fn validate(&self) -> Result<(), WorkflowError> {
        if self.id.is_empty() || self.entity_id.is_empty() || self.expected_revision <= 0 {
            return Err(WorkflowError::InvalidRestoredState);
        }
        self.record_id.validate()?;
        Ok(())
    }
}

/// An authored filing attestation frozen with the version that was accepted.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct FrozenSubmitGuard {
    id: LocalId,
    kind: SubmitGuardKind,
    basis: SubmitGuardBasis,
    label: DisplayText,
    source_label: DisplayText,
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum SubmitGuardKind {
    Identity,
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum SubmitGuardBasis {
    Attested,
}

impl FrozenSubmitGuard {
    #[cfg(any(feature = "runtime", test))]
    pub(crate) fn attested(
        id: &str,
        label: &str,
        source_label: &str,
    ) -> Result<Self, WorkflowError> {
        let guard = Self {
            id: LocalId::new(id).map_err(|_| WorkflowError::InvalidRestoredState)?,
            kind: SubmitGuardKind::Identity,
            basis: SubmitGuardBasis::Attested,
            label: DisplayText::new(label).map_err(|_| WorkflowError::InvalidRestoredState)?,
            source_label: DisplayText::new(source_label)
                .map_err(|_| WorkflowError::InvalidRestoredState)?,
        };
        guard.validate()?;
        Ok(guard)
    }

    fn validate(&self) -> Result<(), WorkflowError> {
        if [&self.label, &self.source_label].iter().any(|label| {
            label.as_str().trim().is_empty()
                || label.as_str().len() > MAXIMUM_SUBMIT_ATTESTATION_LABEL_BYTES
        }) {
            return Err(WorkflowError::InvalidRestoredState);
        }
        Ok(())
    }
}

pub(crate) fn validate_frozen_submit_guards(
    guards: &[FrozenSubmitGuard],
) -> Result<(), WorkflowError> {
    if guards.len() > MAXIMUM_SUBMIT_IDENTITY_GUARDS {
        return Err(WorkflowError::InvalidRestoredState);
    }
    let mut ids = BTreeSet::new();
    for guard in guards {
        guard.validate()?;
        if !ids.insert(guard.id.as_str()) {
            return Err(WorkflowError::InvalidRestoredState);
        }
    }
    Ok(())
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct PreparedProposal {
    inputs: serde_json::Map<String, Value>,
    input_targets: Vec<FrozenInputTarget>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    attachments: BTreeMap<String, AttachmentManifestEntry>,
    input_revision: RecordRevision,
    contract_fingerprint: ContractFingerprint,
    originating_package: PackageFingerprint,
    effects: Vec<PreparedEffect>,
    combined_snapshot_bytes: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    planning_binding: Option<FrozenPlanningBinding>,
    review_requirement: FrozenReviewRequirement,
    #[serde(default)]
    application_policy: crate::model::CompiledProposalApplication,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    system_grant_revision: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    application_preconditions: Option<FrozenApplicationPreconditions>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    context_schema_revision: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    submit_guards: Vec<FrozenSubmitGuard>,
}

impl PreparedProposal {
    pub fn new_with_binding(
        input_revision: RecordRevision,
        contract_fingerprint: ContractFingerprint,
        originating_package: PackageFingerprint,
        review_requirement: FrozenReviewRequirement,
        planning_binding: FrozenPlanningBinding,
        effects: Vec<PreparedEffect>,
        combined_snapshot_bytes: usize,
    ) -> Result<Self, WorkflowError> {
        planning_binding.validate()?;
        validate_effects(&effects, combined_snapshot_bytes)?;
        Ok(Self {
            inputs: serde_json::Map::new(),
            input_targets: Vec::new(),
            input_revision,
            contract_fingerprint,
            originating_package,
            effects,
            combined_snapshot_bytes,
            planning_binding: Some(planning_binding),
            review_requirement,
            application_policy: crate::model::CompiledProposalApplication::Manual,
            system_grant_revision: None,
            attachments: BTreeMap::new(),
            application_preconditions: None,
            context_schema_revision: None,
            submit_guards: Vec::new(),
        })
    }

    pub fn with_application_preconditions(
        mut self,
        preconditions: FrozenApplicationPreconditions,
    ) -> Result<Self, WorkflowError> {
        preconditions.validate()?;
        let canonical = canonicalize_json(
            &serde_json::to_value(&preconditions).map_err(|_| WorkflowError::Canonicalization)?,
        )
        .map_err(|_| WorkflowError::Canonicalization)?;
        self.combined_snapshot_bytes = self
            .combined_snapshot_bytes
            .checked_add(canonical.len())
            .filter(|bytes| *bytes <= MAX_PROPOSAL_SNAPSHOT_BYTES)
            .ok_or(WorkflowError::SnapshotTooLarge)?;
        self.application_preconditions = Some(preconditions);
        Ok(self)
    }

    pub fn with_application_policy(
        mut self,
        application_policy: crate::model::CompiledProposalApplication,
    ) -> Result<Self, WorkflowError> {
        crate::review_integration::validate_application_binding(&application_policy)
            .map_err(|_| WorkflowError::InvalidRestoredState)?;
        self.application_policy = application_policy;
        Ok(self)
    }

    pub fn with_system_grant_revision(mut self, revision: &str) -> Result<Self, WorkflowError> {
        ProposalDigest::new(revision)?.validate()?;
        self.system_grant_revision = Some(revision.to_owned());
        Ok(self)
    }

    /// Records the revision of the review context schema the Action
    /// publishes at Submit.
    pub fn with_context_schema_revision(mut self, revision: &str) -> Result<Self, WorkflowError> {
        ProposalDigest::new(revision)?.validate()?;
        self.context_schema_revision = Some(revision.to_owned());
        Ok(self)
    }

    pub fn with_input_binding(
        mut self,
        inputs: serde_json::Map<String, Value>,
        targets: Vec<FrozenInputTarget>,
    ) -> Result<Self, WorkflowError> {
        validate_input_targets(&targets)?;
        self.inputs = inputs;
        self.input_targets = targets;
        Ok(self)
    }

    /// Binds exact evidence bytes and media interpretation to this proposal.
    pub fn with_attachments(
        mut self,
        attachments: BTreeMap<String, AttachmentManifestEntry>,
    ) -> Result<Self, WorkflowError> {
        validate_attachment_manifest(&attachments)?;
        self.attachments = attachments;
        Ok(self)
    }

    #[cfg(any(feature = "runtime", test))]
    pub(crate) fn with_submit_guards(
        mut self,
        guards: Vec<FrozenSubmitGuard>,
    ) -> Result<Self, WorkflowError> {
        validate_frozen_submit_guards(&guards)?;
        self.submit_guards = guards;
        Ok(self)
    }

    pub fn input_revision(&self) -> RecordRevision {
        self.input_revision
    }

    pub fn contract_fingerprint(&self) -> &ContractFingerprint {
        &self.contract_fingerprint
    }

    pub fn originating_package(&self) -> &PackageFingerprint {
        &self.originating_package
    }

    pub fn effects(&self) -> &[PreparedEffect] {
        &self.effects
    }

    pub fn combined_snapshot_bytes(&self) -> usize {
        self.combined_snapshot_bytes
    }

    pub fn planning_binding(&self) -> Option<&FrozenPlanningBinding> {
        self.planning_binding.as_ref()
    }

    pub fn review_requirement(&self) -> &FrozenReviewRequirement {
        &self.review_requirement
    }

    pub fn application_policy(&self) -> &crate::model::CompiledProposalApplication {
        &self.application_policy
    }

    pub fn application_preconditions(&self) -> Option<&FrozenApplicationPreconditions> {
        self.application_preconditions.as_ref()
    }

    fn freeze(
        self,
        request: &ProposalKey,
        version: SubmissionVersion,
        context: TrustedTransitionContext,
    ) -> Result<ProposalSnapshot, WorkflowError> {
        validate_attachment_manifest(&self.attachments)?;
        validate_frozen_submit_guards(&self.submit_guards)?;
        let application_preconditions = self
            .application_preconditions
            .map(StoredPreconditions::Frozen);
        let effect_digest = proposal_digest(ProposalDigestInput {
            inputs: &self.inputs,
            input_targets: &self.input_targets,
            request,
            version,
            input_revision: self.input_revision,
            contract_fingerprint: &self.contract_fingerprint,
            originating_package: &self.originating_package,
            effects: &self.effects,
            planning_binding: self.planning_binding.as_ref(),
            review_requirement: &self.review_requirement,
            application_policy: &self.application_policy,
            system_grant_revision: self.system_grant_revision.as_deref(),
            attachments: &self.attachments,
            application_preconditions: application_preconditions.as_ref(),
            evaluation_contract: Some(CURRENT_EVALUATION_CONTRACT),
        })?;
        Ok(ProposalSnapshot {
            inputs: self.inputs,
            input_targets: self.input_targets,
            version,
            input_revision: self.input_revision,
            contract_fingerprint: self.contract_fingerprint,
            originating_package: self.originating_package,
            effects: self.effects,
            combined_snapshot_bytes: self.combined_snapshot_bytes,
            planning_binding: self.planning_binding,
            review_requirement: self.review_requirement,
            application_policy: self.application_policy,
            system_grant_revision: self.system_grant_revision,
            application_preconditions,
            effect_digest,
            attachments: self.attachments,
            submitted_by: context.actor,
            submitted_at: context.now,
            submitted_profile: context.access_profile,
            context_schema_revision: self.context_schema_revision,
            submit_guards: self.submit_guards,
            evaluation_contract: Some(CURRENT_EVALUATION_CONTRACT),
        })
    }
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ProposalSnapshot {
    inputs: serde_json::Map<String, Value>,
    input_targets: Vec<FrozenInputTarget>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    attachments: BTreeMap<String, AttachmentManifestEntry>,
    #[serde(rename = "submissionVersion")]
    version: SubmissionVersion,
    input_revision: RecordRevision,
    contract_fingerprint: ContractFingerprint,
    originating_package: PackageFingerprint,
    effects: Vec<PreparedEffect>,
    combined_snapshot_bytes: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    planning_binding: Option<FrozenPlanningBinding>,
    review_requirement: FrozenReviewRequirement,
    #[serde(default)]
    application_policy: crate::model::CompiledProposalApplication,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    system_grant_revision: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    application_preconditions: Option<StoredPreconditions>,
    effect_digest: ProposalDigest,
    submitted_by: TrustedActorRef,
    submitted_at: TrustedTimestamp,
    /// The access profile that submitted this version. Like `submitted_by`
    /// it is outside the effect digest. A version frozen without one has none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    submitted_profile: Option<String>,
    /// The revision of the review context schema this version was submitted
    /// under, outside the effect digest. A version frozen without one was
    /// submitted before Submit recorded it, or on an Action that published
    /// no review context.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    context_schema_revision: Option<String>,
    /// The institution's attestation for the filing channel, outside the effect digest.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    submit_guards: Vec<FrozenSubmitGuard>,
    /// The guard and Evidence evaluation contract this version was frozen
    /// under, inside the effect digest when present. Absent is the baseline.
    /// A release that changes how a frozen guard or Evidence rule is evaluated
    /// raises it and says so in its notes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    evaluation_contract: Option<u32>,
}

/// Current guard and Evidence evaluation contract recorded inside newly frozen
/// Proposal snapshots (#3522 D10). Submissions frozen under any other contract
/// (including baseline `None`) are refused with `410 proposal.evaluation-contract-retired`.
pub const CURRENT_EVALUATION_CONTRACT: u32 = 1;

/// The commit rules a stored submission was frozen with.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged, from = "FrozenApplicationPreconditions")]
enum StoredPreconditions {
    Frozen(FrozenApplicationPreconditions),
    /// Rules frozen under another evaluation contract, exactly as stored. The
    /// effect digest binds them, a later save compares them with the stored
    /// submission, and nothing may evaluate them.
    Retired(Value),
}

impl From<FrozenApplicationPreconditions> for StoredPreconditions {
    fn from(preconditions: FrozenApplicationPreconditions) -> Self {
        Self::Frozen(preconditions)
    }
}

/// The submission was frozen under an evaluation contract this release does
/// not evaluate.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RetiredEvaluationContract;

/// The evaluation contracts whose frozen guards and Evidence rules this
/// release still decides as they were decided at Submit. Activation blocks
/// open submissions under any other. Add an earlier contract here only with a
/// fixture of frozen guards and outcomes from it that passes on this engine.
pub const ACCEPTED_EVALUATION_CONTRACTS: &[u32] = &[CURRENT_EVALUATION_CONTRACT];

impl ProposalSnapshot {
    /// Read a stored submission. Commit rules frozen under an evaluation
    /// contract outside [`ACCEPTED_EVALUATION_CONTRACTS`] are kept unread, so
    /// the submission can be shown and cancelled while
    /// [`Self::application_preconditions`] refuses to evaluate it.
    pub fn from_stored(mut stored: Value) -> Result<Self, WorkflowError> {
        let accepted = stored
            .get("evaluationContract")
            .and_then(Value::as_u64)
            .and_then(|contract| u32::try_from(contract).ok())
            .is_some_and(|contract| ACCEPTED_EVALUATION_CONTRACTS.contains(&contract));
        let retired = if accepted {
            None
        } else {
            stored
                .as_object_mut()
                .and_then(|snapshot| snapshot.remove("applicationPreconditions"))
        };
        let mut snapshot: Self =
            serde_json::from_value(stored).map_err(|_| WorkflowError::InvalidRestoredState)?;
        if let Some(retired) = retired {
            snapshot.application_preconditions = Some(StoredPreconditions::Retired(retired));
        }
        Ok(snapshot)
    }

    pub fn evaluation_contract(&self) -> Option<u32> {
        self.evaluation_contract
    }

    /// Whether this release may evaluate the submission: it was frozen under
    /// an accepted evaluation contract and its commit rules are readable.
    /// Everything that applies a submission, or offers or schedules that, asks
    /// here, directly or through [`Self::application_preconditions`].
    pub fn evaluable(&self) -> Result<(), RetiredEvaluationContract> {
        if !self
            .evaluation_contract
            .is_some_and(|contract| ACCEPTED_EVALUATION_CONTRACTS.contains(&contract))
            || matches!(
                self.application_preconditions,
                Some(StoredPreconditions::Retired(_))
            )
        {
            return Err(RetiredEvaluationContract);
        }
        Ok(())
    }

    #[cfg(feature = "postgres-test")]
    #[doc(hidden)]
    pub fn with_evaluation_contract_for_test(
        &mut self,
        request: &ProposalKey,
        evaluation_contract: Option<u32>,
    ) -> Result<(), WorkflowError> {
        self.evaluation_contract = evaluation_contract;
        self.effect_digest = proposal_digest(ProposalDigestInput {
            inputs: &self.inputs,
            input_targets: &self.input_targets,
            request,
            version: self.version,
            input_revision: self.input_revision,
            contract_fingerprint: &self.contract_fingerprint,
            originating_package: &self.originating_package,
            effects: &self.effects,
            planning_binding: self.planning_binding.as_ref(),
            review_requirement: &self.review_requirement,
            application_policy: &self.application_policy,
            system_grant_revision: self.system_grant_revision.as_deref(),
            attachments: &self.attachments,
            application_preconditions: self.application_preconditions.as_ref(),
            evaluation_contract: self.evaluation_contract,
        })?;
        Ok(())
    }

    pub fn inputs(&self) -> &serde_json::Map<String, Value> {
        &self.inputs
    }
    pub fn input_targets(&self) -> &[FrozenInputTarget] {
        &self.input_targets
    }
    pub fn attachments(&self) -> &BTreeMap<String, AttachmentManifestEntry> {
        &self.attachments
    }

    pub fn version(&self) -> SubmissionVersion {
        self.version
    }

    pub fn input_revision(&self) -> RecordRevision {
        self.input_revision
    }

    pub fn effect_digest(&self) -> &ProposalDigest {
        &self.effect_digest
    }

    pub fn effects(&self) -> &[PreparedEffect] {
        &self.effects
    }

    pub fn contract_fingerprint(&self) -> &ContractFingerprint {
        &self.contract_fingerprint
    }

    pub fn originating_package(&self) -> &PackageFingerprint {
        &self.originating_package
    }

    pub fn combined_snapshot_bytes(&self) -> usize {
        self.combined_snapshot_bytes
    }

    pub fn planning_binding(&self) -> Option<&FrozenPlanningBinding> {
        self.planning_binding.as_ref()
    }

    pub fn review_requirement(&self) -> &FrozenReviewRequirement {
        &self.review_requirement
    }

    pub fn application_policy(&self) -> &crate::model::CompiledProposalApplication {
        &self.application_policy
    }

    pub fn system_grant_revision(&self) -> Option<&str> {
        self.system_grant_revision.as_deref()
    }

    /// The commit rules Apply evaluates, or `None` when the submission froze
    /// none. A submission that is not [`Self::evaluable`] answers an error, so
    /// no caller can take it for one without rules.
    pub fn application_preconditions(
        &self,
    ) -> Result<Option<&FrozenApplicationPreconditions>, RetiredEvaluationContract> {
        self.evaluable()?;
        match &self.application_preconditions {
            None => Ok(None),
            Some(StoredPreconditions::Frozen(preconditions)) => Ok(Some(preconditions)),
            Some(StoredPreconditions::Retired(_)) => Err(RetiredEvaluationContract),
        }
    }

    pub fn submitted_by(&self) -> &TrustedActorRef {
        &self.submitted_by
    }

    pub fn submitted_at(&self) -> &TrustedTimestamp {
        &self.submitted_at
    }

    pub fn submitted_profile(&self) -> Option<&str> {
        self.submitted_profile.as_deref()
    }

    pub fn context_schema_revision(&self) -> Option<&str> {
        self.context_schema_revision.as_deref()
    }

    pub fn verify_digest(&self, request: &ProposalKey) -> Result<(), WorkflowError> {
        let actual = proposal_digest(ProposalDigestInput {
            inputs: &self.inputs,
            input_targets: &self.input_targets,
            request,
            version: self.version,
            input_revision: self.input_revision,
            contract_fingerprint: &self.contract_fingerprint,
            originating_package: &self.originating_package,
            effects: &self.effects,
            planning_binding: self.planning_binding.as_ref(),
            review_requirement: &self.review_requirement,
            application_policy: &self.application_policy,
            system_grant_revision: self.system_grant_revision.as_deref(),
            attachments: &self.attachments,
            application_preconditions: self.application_preconditions.as_ref(),
            evaluation_contract: self.evaluation_contract,
        })?;
        if actual.matches(&self.effect_digest) {
            Ok(())
        } else {
            Err(WorkflowError::DigestMismatch)
        }
    }

    fn validate_restored(&self, request: &ProposalKey) -> Result<(), WorkflowError> {
        validate_input_targets(&self.input_targets)?;
        self.version.validate()?;
        validate_attachment_manifest(&self.attachments)?;
        self.input_revision.validate()?;
        self.contract_fingerprint.validate()?;
        self.originating_package.validate()?;
        self.planning_binding
            .as_ref()
            .ok_or(WorkflowError::InvalidRestoredState)?
            .validate()?;
        if self.application_policy.is_automatic() != self.system_grant_revision.is_some() {
            return Err(WorkflowError::InvalidRestoredState);
        }
        if let Some(preconditions) = &self.application_preconditions {
            if self.planning_binding.is_none() {
                return Err(WorkflowError::InvalidRestoredState);
            }
            if let StoredPreconditions::Frozen(preconditions) = preconditions {
                preconditions.validate()?;
            }
        }
        validate_effects(&self.effects, self.combined_snapshot_bytes)?;
        self.effect_digest.validate()?;
        self.submitted_by.validate()?;
        self.submitted_at.validate()?;
        validate_frozen_submit_guards(&self.submit_guards)?;
        if let Some(profile) = &self.submitted_profile {
            ValidatedToken::new(profile.clone(), TokenKind::Profile)?;
        }
        if let Some(revision) = &self.context_schema_revision {
            ProposalDigest::new(revision)?.validate()?;
        }
        self.verify_digest(request)
    }

    fn expected_targets(&self) -> BTreeMap<TargetIdentity, ExpectedTargetState> {
        let mut targets = BTreeMap::new();
        for effect in &self.effects {
            let (identity, expected) = effect.target.expected_state();
            targets.insert(identity, expected);
        }
        targets
    }

    fn verify_observed_targets(&self, observed: &[ObservedTarget]) -> Result<(), WorkflowError> {
        let expected = self.expected_targets();
        if observed.len() != expected.len() {
            return Err(WorkflowError::TargetBindingMismatch);
        }
        let mut seen = BTreeSet::new();
        for target in observed {
            let identity = target.identity();
            if !seen.insert(identity.clone()) {
                return Err(WorkflowError::TargetBindingMismatch);
            }
            let Some(expected_state) = expected.get(&identity) else {
                return Err(WorkflowError::TargetBindingMismatch);
            };
            match (expected_state, target) {
                (
                    ExpectedTargetState::Existing { base_revision },
                    ObservedTarget::Existing {
                        current_revision, ..
                    },
                ) if base_revision == current_revision => {}
                (ExpectedTargetState::Existing { .. }, ObservedTarget::Existing { .. }) => {
                    return Err(WorkflowError::StaleTargetRevision);
                }
                (ExpectedTargetState::ReservedCreate, ObservedTarget::ReservedCreate { .. }) => {}
                _ => return Err(WorkflowError::TargetBindingMismatch),
            }
        }
        Ok(())
    }

    fn verify_application_links(
        &self,
        result_links: &[ApplicationResultLink],
    ) -> Result<(), WorkflowError> {
        let expected = self
            .expected_targets()
            .keys()
            .map(TargetIdentity::record_key)
            .collect::<BTreeSet<_>>();
        let actual = result_links
            .iter()
            .map(|link| (link.entity_id.clone(), link.record_id.clone()))
            .collect::<BTreeSet<_>>();
        if expected != actual || result_links.len() != actual.len() {
            return Err(WorkflowError::ApplicationReceiptMismatch);
        }
        Ok(())
    }

    /// An application links every target it wrote. History erasure removes
    /// the link to a revision it erases, so a stored receipt links a subset
    /// of the targets, possibly none.
    fn verify_restored_application_links(
        &self,
        result_links: &[ApplicationResultLink],
    ) -> Result<(), WorkflowError> {
        let expected = self
            .expected_targets()
            .keys()
            .map(TargetIdentity::record_key)
            .collect::<BTreeSet<_>>();
        if result_links
            .iter()
            .all(|link| expected.contains(&(link.entity_id.clone(), link.record_id.clone())))
        {
            Ok(())
        } else {
            Err(WorkflowError::ApplicationReceiptMismatch)
        }
    }
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct PreparedEffect {
    id: EffectId,
    operation: Operation,
    target: PreparedTarget,
    field_changes: Vec<PreparedFieldChange>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    depends_on: BTreeSet<String>,
}

impl PreparedEffect {
    pub fn new(
        id: EffectId,
        operation: Operation,
        target: PreparedTarget,
        field_changes: Vec<PreparedFieldChange>,
    ) -> Result<Self, WorkflowError> {
        if !matches!(operation, Operation::Create | Operation::Patch) {
            return Err(WorkflowError::UnsupportedOperation);
        }
        match (&target, operation) {
            (PreparedTarget::ReservedCreate { .. }, Operation::Create)
            | (PreparedTarget::Existing { .. }, Operation::Patch) => {}
            _ => return Err(WorkflowError::TargetOperationMismatch),
        }
        if field_changes.is_empty() {
            return Err(WorkflowError::EmptyEffect);
        }
        let mut fields = BTreeSet::new();
        for change in &field_changes {
            if !fields.insert(change.field.clone()) {
                return Err(WorkflowError::OverlappingFieldWrite);
            }
            if !change.valid_for(operation) {
                return Err(WorkflowError::TargetOperationMismatch);
            }
        }
        Ok(Self {
            id,
            operation,
            target,
            field_changes,
            depends_on: BTreeSet::new(),
        })
    }

    pub fn with_dependencies(mut self, depends_on: BTreeSet<String>) -> Self {
        self.depends_on = depends_on;
        self
    }

    pub fn depends_on(&self) -> &BTreeSet<String> {
        &self.depends_on
    }

    pub fn id(&self) -> &EffectId {
        &self.id
    }

    pub fn operation(&self) -> Operation {
        self.operation
    }

    pub fn target(&self) -> &PreparedTarget {
        &self.target
    }

    pub fn field_changes(&self) -> &[PreparedFieldChange] {
        &self.field_changes
    }

    fn validate_restored(&self) -> Result<(), WorkflowError> {
        self.id.validate()?;
        if !matches!(self.operation, Operation::Create | Operation::Patch) {
            return Err(WorkflowError::UnsupportedOperation);
        }
        self.target.validate()?;
        match (&self.target, self.operation) {
            (PreparedTarget::ReservedCreate { .. }, Operation::Create)
            | (PreparedTarget::Existing { .. }, Operation::Patch) => {}
            _ => return Err(WorkflowError::TargetOperationMismatch),
        }
        if self.field_changes.is_empty() {
            return Err(WorkflowError::EmptyEffect);
        }
        let mut fields = BTreeSet::new();
        for change in &self.field_changes {
            change.validate()?;
            if !fields.insert(change.field.clone()) {
                return Err(WorkflowError::OverlappingFieldWrite);
            }
            if !change.valid_for(self.operation) {
                return Err(WorkflowError::TargetOperationMismatch);
            }
        }
        Ok(())
    }
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase", tag = "kind")]
pub enum PreparedTarget {
    Existing {
        entity_id: EntityId,
        record_id: RecordId,
        base_revision: RecordRevision,
    },
    ReservedCreate {
        entity_id: EntityId,
        reserved_record_id: RecordId,
    },
}

impl PreparedTarget {
    pub fn existing(
        entity_id: EntityId,
        record_id: RecordId,
        base_revision: RecordRevision,
    ) -> Self {
        Self::Existing {
            entity_id,
            record_id,
            base_revision,
        }
    }

    pub fn reserved_create(entity_id: EntityId, reserved_record_id: RecordId) -> Self {
        Self::ReservedCreate {
            entity_id,
            reserved_record_id,
        }
    }

    pub fn entity_id(&self) -> &EntityId {
        match self {
            Self::Existing { entity_id, .. } | Self::ReservedCreate { entity_id, .. } => entity_id,
        }
    }

    pub fn existing_record_id(&self) -> Option<&RecordId> {
        match self {
            Self::Existing { record_id, .. } => Some(record_id),
            Self::ReservedCreate { .. } => None,
        }
    }

    pub fn reserved_record_id(&self) -> Option<&RecordId> {
        match self {
            Self::ReservedCreate {
                reserved_record_id, ..
            } => Some(reserved_record_id),
            Self::Existing { .. } => None,
        }
    }

    pub fn base_revision(&self) -> Option<RecordRevision> {
        match self {
            Self::Existing { base_revision, .. } => Some(*base_revision),
            Self::ReservedCreate { .. } => None,
        }
    }

    fn identity(&self) -> TargetIdentity {
        match self {
            Self::Existing {
                entity_id,
                record_id,
                ..
            } => TargetIdentity::Existing {
                entity_id: entity_id.clone(),
                record_id: record_id.clone(),
            },
            Self::ReservedCreate {
                entity_id,
                reserved_record_id,
            } => TargetIdentity::ReservedCreate {
                entity_id: entity_id.clone(),
                reserved_record_id: reserved_record_id.clone(),
            },
        }
    }

    fn expected_state(&self) -> (TargetIdentity, ExpectedTargetState) {
        match self {
            Self::Existing {
                entity_id,
                record_id,
                base_revision,
            } => (
                TargetIdentity::Existing {
                    entity_id: entity_id.clone(),
                    record_id: record_id.clone(),
                },
                ExpectedTargetState::Existing {
                    base_revision: *base_revision,
                },
            ),
            Self::ReservedCreate {
                entity_id,
                reserved_record_id,
            } => (
                TargetIdentity::ReservedCreate {
                    entity_id: entity_id.clone(),
                    reserved_record_id: reserved_record_id.clone(),
                },
                ExpectedTargetState::ReservedCreate,
            ),
        }
    }

    fn validate(&self) -> Result<(), WorkflowError> {
        match self {
            Self::Existing {
                entity_id,
                record_id,
                base_revision,
            } => {
                entity_id.validate()?;
                record_id.validate()?;
                base_revision.validate()
            }
            Self::ReservedCreate {
                entity_id,
                reserved_record_id,
            } => {
                entity_id.validate()?;
                reserved_record_id.validate()
            }
        }
    }
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct PreparedFieldChange {
    field: FieldId,
    before: FieldValue,
    after: FieldValue,
}

impl PreparedFieldChange {
    #[cfg(feature = "runtime")]
    pub(crate) fn generate_at_apply(field: FieldId) -> Self {
        Self {
            field,
            before: FieldValue::Missing,
            after: FieldValue::GenerateAtApply,
        }
    }

    fn valid_for(&self, operation: Operation) -> bool {
        if operation == Operation::Create {
            self.before == FieldValue::Missing
        } else {
            self.before != FieldValue::GenerateAtApply && self.after != FieldValue::GenerateAtApply
        }
    }

    pub fn set(field: FieldId, before: FieldValue, after: Value) -> Result<Self, WorkflowError> {
        if after == Value::Null {
            return Err(WorkflowError::NullSetValue);
        }
        Ok(Self {
            field,
            before,
            after: FieldValue::Present { value: after },
        })
    }

    pub fn clear(field: FieldId, before: FieldValue) -> Self {
        Self {
            field,
            before,
            after: FieldValue::Missing,
        }
    }

    pub fn field(&self) -> &FieldId {
        &self.field
    }

    pub fn before(&self) -> &FieldValue {
        &self.before
    }

    pub fn after(&self) -> &FieldValue {
        &self.after
    }

    fn validate(&self) -> Result<(), WorkflowError> {
        self.field.validate()?;
        self.before.validate(false)?;
        self.after.validate(true)
    }
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase", tag = "kind")]
pub enum FieldValue {
    Missing,
    GenerateAtApply,
    Present { value: Value },
}

impl FieldValue {
    pub fn present(value: Value) -> Self {
        Self::Present { value }
    }

    fn validate(&self, reject_null: bool) -> Result<(), WorkflowError> {
        match self {
            Self::Missing | Self::GenerateAtApply => Ok(()),
            Self::Present { value } if reject_null && value == &Value::Null => {
                Err(WorkflowError::NullSetValue)
            }
            Self::Present { value } => canonicalize_json(value)
                .map(|_| ())
                .map_err(|_| WorkflowError::Canonicalization),
        }
    }
}

#[derive(Clone, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct TrustedTransitionContext {
    actor: TrustedActorRef,
    now: TrustedTimestamp,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    access_profile: Option<String>,
}

impl TrustedTransitionContext {
    pub fn from_verified_context(actor: TrustedActorRef, now: TrustedTimestamp) -> Self {
        Self {
            actor,
            now,
            access_profile: None,
        }
    }

    /// Carry the verified access profile of the transition. A submit freezes
    /// it into the submitted version.
    pub fn with_access_profile(
        mut self,
        profile: impl Into<String>,
    ) -> Result<Self, WorkflowError> {
        self.access_profile = Some(ValidatedToken::new(profile, TokenKind::Profile)?.0);
        Ok(self)
    }

    pub fn actor(&self) -> &TrustedActorRef {
        &self.actor
    }

    pub fn now(&self) -> &TrustedTimestamp {
        &self.now
    }

    pub fn access_profile(&self) -> Option<&str> {
        self.access_profile.as_deref()
    }
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase", tag = "kind")]
pub enum ObservedTarget {
    Existing {
        entity_id: EntityId,
        record_id: RecordId,
        current_revision: RecordRevision,
    },
    ReservedCreate {
        entity_id: EntityId,
        reserved_record_id: RecordId,
    },
}

impl ObservedTarget {
    pub fn existing(
        entity_id: EntityId,
        record_id: RecordId,
        current_revision: RecordRevision,
    ) -> Self {
        Self::Existing {
            entity_id,
            record_id,
            current_revision,
        }
    }

    pub fn reserved_create(entity_id: EntityId, reserved_record_id: RecordId) -> Self {
        Self::ReservedCreate {
            entity_id,
            reserved_record_id,
        }
    }

    fn identity(&self) -> TargetIdentity {
        match self {
            Self::Existing {
                entity_id,
                record_id,
                ..
            } => TargetIdentity::Existing {
                entity_id: entity_id.clone(),
                record_id: record_id.clone(),
            },
            Self::ReservedCreate {
                entity_id,
                reserved_record_id,
            } => TargetIdentity::ReservedCreate {
                entity_id: entity_id.clone(),
                reserved_record_id: reserved_record_id.clone(),
            },
        }
    }
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct PreparedApplication {
    application_id: ApplicationId,
    result_links: Vec<ApplicationResultLink>,
}

impl PreparedApplication {
    pub fn new(
        application_id: ApplicationId,
        result_links: Vec<ApplicationResultLink>,
    ) -> Result<Self, WorkflowError> {
        if result_links.is_empty() {
            return Err(WorkflowError::ApplicationReceiptMismatch);
        }
        let mut unique = BTreeSet::new();
        for link in &result_links {
            if !unique.insert((link.entity_id.clone(), link.record_id.clone())) {
                return Err(WorkflowError::ApplicationReceiptMismatch);
            }
        }
        Ok(Self {
            application_id,
            result_links,
        })
    }

    pub fn application_id(&self) -> &ApplicationId {
        &self.application_id
    }

    pub fn result_links(&self) -> &[ApplicationResultLink] {
        &self.result_links
    }
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ApplicationReceipt {
    application_id: ApplicationId,
    #[serde(rename = "submissionVersion")]
    version: SubmissionVersion,
    effect_digest: ProposalDigest,
    applied_by: TrustedActorRef,
    applied_at: TrustedTimestamp,
    result_links: Vec<ApplicationResultLink>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
    #[serde(default)]
    reason_present: bool,
}

impl ApplicationReceipt {
    #[cfg(feature = "runtime")]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn restore(
        application_id: ApplicationId,
        version: SubmissionVersion,
        effect_digest: ProposalDigest,
        applied_by: TrustedActorRef,
        applied_at: TrustedTimestamp,
        result_links: Vec<ApplicationResultLink>,
        reason: Option<String>,
        reason_present: bool,
    ) -> Result<Self, WorkflowError> {
        let receipt = Self {
            application_id,
            version,
            effect_digest,
            applied_by,
            applied_at,
            result_links,
            reason,
            reason_present,
        };
        receipt.validate()?;
        Ok(receipt)
    }

    pub fn application_id(&self) -> &ApplicationId {
        &self.application_id
    }

    pub fn version(&self) -> SubmissionVersion {
        self.version
    }

    pub fn effect_digest(&self) -> &ProposalDigest {
        &self.effect_digest
    }

    pub fn result_links(&self) -> &[ApplicationResultLink] {
        &self.result_links
    }

    pub fn applied_by(&self) -> &TrustedActorRef {
        &self.applied_by
    }

    pub fn applied_at(&self) -> &TrustedTimestamp {
        &self.applied_at
    }

    pub fn reason(&self) -> Option<&str> {
        self.reason.as_deref()
    }

    pub fn reason_present(&self) -> bool {
        self.reason_present
    }

    fn validate(&self) -> Result<(), WorkflowError> {
        if self
            .reason
            .as_deref()
            .is_some_and(|reason| !valid_application_reason(reason))
            || (self.reason.is_some() && !self.reason_present)
        {
            return Err(WorkflowError::InvalidApplicationReason);
        }
        self.application_id.validate()?;
        self.version.validate()?;
        self.effect_digest.validate()?;
        self.applied_by.validate()?;
        self.applied_at.validate()?;
        // An empty list is a receipt whose links history erasure removed.
        // The apply itself requires a link for every target.
        let mut unique = BTreeSet::new();
        for link in &self.result_links {
            link.validate()?;
            if !unique.insert((link.entity_id.clone(), link.record_id.clone())) {
                return Err(WorkflowError::ApplicationReceiptMismatch);
            }
        }
        Ok(())
    }
}

#[derive(Clone, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ApplicationResultLink {
    #[serde(rename = "recordType")]
    entity_id: EntityId,
    record_id: RecordId,
    #[serde(rename = "revision")]
    record_revision: RecordRevision,
}

impl ApplicationResultLink {
    pub fn new(entity_id: EntityId, record_id: RecordId, record_revision: RecordRevision) -> Self {
        Self {
            entity_id,
            record_id,
            record_revision,
        }
    }

    pub fn entity_id(&self) -> &EntityId {
        &self.entity_id
    }

    pub fn record_id(&self) -> &RecordId {
        &self.record_id
    }

    pub fn record_revision(&self) -> RecordRevision {
        self.record_revision
    }

    fn validate(&self) -> Result<(), WorkflowError> {
        self.entity_id.validate()?;
        self.record_id.validate()?;
        self.record_revision.validate()
    }
}

#[derive(Clone, PartialEq)]
pub struct WorkflowTransition {
    workflow: ProposalWorkflow,
    effect: TransitionEffect,
}

impl WorkflowTransition {
    pub fn into_workflow(self) -> ProposalWorkflow {
        self.workflow
    }

    pub fn workflow(&self) -> &ProposalWorkflow {
        &self.workflow
    }

    pub fn effect(&self) -> &TransitionEffect {
        &self.effect
    }
}

#[derive(Clone, PartialEq)]
pub enum TransitionEffect {
    Added,
    Asked,
    AskChanged,
    ReviewRequestRefused,
    Answered,
    Messaged,
    RetryScheduled,
    Submitted {
        version: SubmissionVersion,
        effect_digest: ProposalDigest,
        review_requirement: FrozenReviewRequirement,
    },
    DraftVersionStarted {
        version: SubmissionVersion,
        reason: DraftStartReason,
    },
    Cancelled,
    Rejected,
    Applied(ApplicationReceipt),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DraftStartReason {
    Edit,
    Revision,
    Rebase,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProposalState {
    Draft,
    Submitted,
    Cancelled,
    Applied,
    Rejected,
}

#[cfg(feature = "runtime")]
impl ProposalState {
    pub(crate) fn from_storage(value: &str) -> Result<Self, WorkflowError> {
        match value {
            "draft" => Ok(Self::Draft),
            "submitted" => Ok(Self::Submitted),
            "cancelled" => Ok(Self::Cancelled),
            "applied" => Ok(Self::Applied),
            "rejected" => Ok(Self::Rejected),
            _ => Err(WorkflowError::InvalidRestoredState),
        }
    }

    pub(crate) fn as_storage(self) -> &'static str {
        match self {
            Self::Draft => "draft",
            Self::Submitted => "submitted",
            Self::Cancelled => "cancelled",
            Self::Applied => "applied",
            Self::Rejected => "rejected",
        }
    }
}

#[derive(Clone, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ProposalKey {
    action_id: EntityId,
    proposal_id: RecordId,
}

impl ProposalKey {
    pub fn new(action_id: EntityId, proposal_id: RecordId) -> Self {
        Self {
            action_id,
            proposal_id,
        }
    }

    pub fn action_id(&self) -> &EntityId {
        &self.action_id
    }

    pub fn proposal_id(&self) -> &RecordId {
        &self.proposal_id
    }

    fn validate(&self) -> Result<(), WorkflowError> {
        self.action_id.validate()?;
        self.proposal_id.validate()
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SubmissionVersion(u32);

impl SubmissionVersion {
    pub fn new(value: u32) -> Result<Self, WorkflowError> {
        if value == 0 {
            return Err(WorkflowError::InvalidIdentifier);
        }
        Ok(Self(value))
    }

    pub fn first() -> Self {
        Self(1)
    }

    pub fn get(self) -> u32 {
        self.0
    }

    fn next(self) -> Result<Self, WorkflowError> {
        self.0
            .checked_add(1)
            .map(Self)
            .ok_or(WorkflowError::VersionOverflow)
    }

    fn validate(self) -> Result<(), WorkflowError> {
        if self.0 == 0 {
            return Err(WorkflowError::InvalidIdentifier);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(transparent)]
pub struct StateRevision(u64);

impl StateRevision {
    pub fn new(value: u64) -> Result<Self, WorkflowError> {
        if value == 0 {
            return Err(WorkflowError::InvalidIdentifier);
        }
        Ok(Self(value))
    }

    pub fn get(self) -> u64 {
        self.0
    }

    fn next(self) -> Result<Self, WorkflowError> {
        self.0
            .checked_add(1)
            .map(Self)
            .ok_or(WorkflowError::StateRevisionOverflow)
    }

    fn validate(self) -> Result<(), WorkflowError> {
        if self.0 == 0 {
            return Err(WorkflowError::InvalidIdentifier);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(transparent)]
pub struct RecordRevision(i64);

impl RecordRevision {
    pub fn new(value: i64) -> Result<Self, WorkflowError> {
        if value <= 0 {
            return Err(WorkflowError::InvalidIdentifier);
        }
        Ok(Self(value))
    }

    pub fn get(self) -> i64 {
        self.0
    }

    fn validate(self) -> Result<(), WorkflowError> {
        if self.0 <= 0 {
            return Err(WorkflowError::InvalidIdentifier);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(transparent)]
pub struct EntityId(String);

impl EntityId {
    pub fn new(value: impl Into<String>) -> Result<Self, WorkflowError> {
        Ok(Self(ValidatedToken::new(value, TokenKind::Entity)?.0))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    fn validate(&self) -> Result<(), WorkflowError> {
        ValidatedToken::new(self.0.clone(), TokenKind::Entity).map(|_| ())
    }
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(transparent)]
pub struct FieldId(String);

impl FieldId {
    pub fn new(value: impl Into<String>) -> Result<Self, WorkflowError> {
        Ok(Self(ValidatedToken::new(value, TokenKind::Field)?.0))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    fn validate(&self) -> Result<(), WorkflowError> {
        ValidatedToken::new(self.0.clone(), TokenKind::Field).map(|_| ())
    }
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(transparent)]
pub struct EffectId(String);

impl EffectId {
    pub fn new(value: impl Into<String>) -> Result<Self, WorkflowError> {
        Ok(Self(ValidatedToken::new(value, TokenKind::Effect)?.0))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    fn validate(&self) -> Result<(), WorkflowError> {
        ValidatedToken::new(self.0.clone(), TokenKind::Effect).map(|_| ())
    }
}

#[derive(Clone, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(transparent)]
pub struct RecordId(String);

impl RecordId {
    pub fn new(value: impl Into<String>) -> Result<Self, WorkflowError> {
        Ok(Self(ValidatedToken::new(value, TokenKind::Record)?.0))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    fn validate(&self) -> Result<(), WorkflowError> {
        ValidatedToken::new(self.0.clone(), TokenKind::Record).map(|_| ())
    }
}

#[derive(Clone, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(transparent)]
pub struct TrustedActorRef(String);

impl TrustedActorRef {
    pub fn from_verified_context(value: impl Into<String>) -> Result<Self, WorkflowError> {
        Ok(Self(ValidatedToken::new(value, TokenKind::Actor)?.0))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    fn validate(&self) -> Result<(), WorkflowError> {
        ValidatedToken::new(self.0.clone(), TokenKind::Actor).map(|_| ())
    }
}

#[derive(Clone, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(transparent)]
pub struct TrustedTimestamp(String);

impl TrustedTimestamp {
    pub fn from_server_clock(value: impl Into<String>) -> Result<Self, WorkflowError> {
        Ok(Self(ValidatedToken::new(value, TokenKind::Timestamp)?.0))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    fn validate(&self) -> Result<(), WorkflowError> {
        ValidatedToken::new(self.0.clone(), TokenKind::Timestamp).map(|_| ())
    }
}

#[derive(Clone, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ContractFingerprint(String);

impl ContractFingerprint {
    pub fn new(value: impl Into<String>) -> Result<Self, WorkflowError> {
        Ok(Self(ValidatedToken::new(value, TokenKind::Digest)?.0))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    fn validate(&self) -> Result<(), WorkflowError> {
        ValidatedToken::new(self.0.clone(), TokenKind::Digest).map(|_| ())
    }
}

/// The canonical non-nil activation id a proposal was prepared under.
#[derive(Clone, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(transparent)]
pub struct PackageFingerprint(String);

impl PackageFingerprint {
    pub fn new(value: impl Into<String>) -> Result<Self, WorkflowError> {
        let value = value.into();
        Self::check(&value)?;
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    fn validate(&self) -> Result<(), WorkflowError> {
        Self::check(&self.0)
    }

    fn check(value: &str) -> Result<(), WorkflowError> {
        if is_activation_id(value) {
            Ok(())
        } else {
            Err(WorkflowError::InvalidDigest)
        }
    }
}

/// An activation id is a UUID in its lowercase hyphenated form, the form the
/// database renders `activation_id::text` in.
fn is_activation_id(value: &str) -> bool {
    uuid::Uuid::try_parse(value)
        .is_ok_and(|parsed| !parsed.is_nil() && parsed.hyphenated().to_string() == value)
}

#[derive(Clone, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ProposalDigest(String);

impl ProposalDigest {
    pub fn new(value: impl Into<String>) -> Result<Self, WorkflowError> {
        Ok(Self(ValidatedToken::new(value, TokenKind::Digest)?.0))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    fn matches(&self, other: &Self) -> bool {
        self.0.as_bytes().ct_eq(other.0.as_bytes()).into()
    }

    fn validate(&self) -> Result<(), WorkflowError> {
        ValidatedToken::new(self.0.clone(), TokenKind::Digest).map(|_| ())
    }
}

#[derive(Clone, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ApplicationId(String);

impl ApplicationId {
    pub fn new(value: impl Into<String>) -> Result<Self, WorkflowError> {
        Ok(Self(ValidatedToken::new(value, TokenKind::Application)?.0))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    fn validate(&self) -> Result<(), WorkflowError> {
        ValidatedToken::new(self.0.clone(), TokenKind::Application).map(|_| ())
    }
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct ValidatedToken(String);

impl ValidatedToken {
    fn new(value: impl Into<String>, kind: TokenKind) -> Result<Self, WorkflowError> {
        let value = value.into();
        if value.is_empty()
            || value.len() > MAX_IDENTIFIER_BYTES
            || value.chars().any(|character| character.is_control())
        {
            return Err(match kind {
                TokenKind::Digest => WorkflowError::InvalidDigest,
                _ => WorkflowError::InvalidIdentifier,
            });
        }
        if kind == TokenKind::Digest && !value.starts_with("sha256:") {
            return Err(WorkflowError::InvalidDigest);
        }
        Ok(Self(value))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum TokenKind {
    Actor,
    Application,
    Digest,
    Effect,
    Entity,
    Field,
    Profile,
    Record,
    Timestamp,
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase", tag = "kind")]
enum TargetIdentity {
    Existing {
        entity_id: EntityId,
        record_id: RecordId,
    },
    ReservedCreate {
        entity_id: EntityId,
        reserved_record_id: RecordId,
    },
}

impl TargetIdentity {
    fn record_key(&self) -> (EntityId, RecordId) {
        match self {
            Self::Existing {
                entity_id,
                record_id,
            } => (entity_id.clone(), record_id.clone()),
            Self::ReservedCreate {
                entity_id,
                reserved_record_id,
            } => (entity_id.clone(), reserved_record_id.clone()),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ExpectedTargetState {
    Existing { base_revision: RecordRevision },
    ReservedCreate,
}

struct Redacted;

impl fmt::Debug for Redacted {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("<redacted>")
    }
}

impl fmt::Debug for ProposalWorkflow {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ProposalWorkflow")
            .field("request", &self.key)
            .field("owner", &Redacted)
            .field("state", &self.state)
            .field("current_version", &self.current_version)
            .field("workflow_revision", &self.workflow_revision)
            .field("proposal_count", &self.proposals.len())
            .field("has_application", &self.application.is_some())
            .finish()
    }
}

impl fmt::Debug for PreparedProposal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PreparedProposal")
            .field("input_revision", &Redacted)
            .field("contract_fingerprint", &Redacted)
            .field("originating_package", &Redacted)
            .field("effect_count", &self.effects.len())
            .field("combined_snapshot_bytes", &self.combined_snapshot_bytes)
            .finish()
    }
}

impl fmt::Debug for ProposalSnapshot {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ProposalSnapshot")
            .field("version", &self.version)
            .field("input_revision", &Redacted)
            .field("contract_fingerprint", &Redacted)
            .field("originating_package", &Redacted)
            .field("effect_count", &self.effects.len())
            .field("combined_snapshot_bytes", &self.combined_snapshot_bytes)
            .field("effect_digest", &Redacted)
            .field("submitted_by", &Redacted)
            .field("submitted_at", &Redacted)
            .field("submitted_profile", &self.submitted_profile)
            .finish()
    }
}

impl fmt::Debug for PreparedEffect {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PreparedEffect")
            .field("id", &self.id)
            .field("operation", &self.operation)
            .field("target", &self.target)
            .field("field_count", &self.field_changes.len())
            .finish()
    }
}

impl fmt::Debug for PreparedTarget {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Existing { entity_id, .. } => formatter
                .debug_struct("Existing")
                .field("entity_id", entity_id)
                .field("record_id", &Redacted)
                .field("base_revision", &Redacted)
                .finish(),
            Self::ReservedCreate { entity_id, .. } => formatter
                .debug_struct("ReservedCreate")
                .field("entity_id", entity_id)
                .field("reserved_record_id", &Redacted)
                .finish(),
        }
    }
}

impl fmt::Debug for PreparedFieldChange {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PreparedFieldChange")
            .field("field", &self.field)
            .field("before", &self.before)
            .field("after", &self.after)
            .finish()
    }
}

impl fmt::Debug for FieldValue {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Missing => formatter.write_str("Missing"),
            Self::GenerateAtApply => formatter.write_str("GenerateAtApply"),
            Self::Present { .. } => formatter
                .debug_struct("Present")
                .field("value", &Redacted)
                .finish(),
        }
    }
}

impl fmt::Debug for TrustedTransitionContext {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TrustedTransitionContext")
            .field("actor", &Redacted)
            .field("now", &Redacted)
            .field("access_profile", &self.access_profile)
            .finish()
    }
}

impl fmt::Debug for ObservedTarget {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Existing { entity_id, .. } => formatter
                .debug_struct("Existing")
                .field("entity_id", entity_id)
                .field("record_id", &Redacted)
                .field("current_revision", &Redacted)
                .finish(),
            Self::ReservedCreate { entity_id, .. } => formatter
                .debug_struct("ReservedCreate")
                .field("entity_id", entity_id)
                .field("reserved_record_id", &Redacted)
                .finish(),
        }
    }
}

impl fmt::Debug for PreparedApplication {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PreparedApplication")
            .field("application_id", &Redacted)
            .field("result_count", &self.result_links.len())
            .finish()
    }
}

impl fmt::Debug for ApplicationReceipt {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ApplicationReceipt")
            .field("application_id", &Redacted)
            .field("version", &self.version)
            .field("effect_digest", &Redacted)
            .field("applied_by", &Redacted)
            .field("applied_at", &Redacted)
            .field("result_count", &self.result_links.len())
            .finish()
    }
}

impl fmt::Debug for ApplicationResultLink {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ApplicationResultLink")
            .field("entity_id", &self.entity_id)
            .field("record_id", &Redacted)
            .field("record_revision", &Redacted)
            .finish()
    }
}

impl fmt::Debug for WorkflowTransition {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("WorkflowTransition")
            .field("workflow", &self.workflow)
            .field("effect", &self.effect)
            .finish()
    }
}

impl fmt::Debug for TransitionEffect {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Added => formatter.write_str("Added"),
            Self::Asked => formatter.write_str("Asked"),
            Self::AskChanged => formatter.write_str("AskChanged"),
            Self::ReviewRequestRefused => formatter.write_str("ReviewRequestRefused"),
            Self::Answered => formatter.write_str("Answered"),
            Self::Messaged => formatter.write_str("Messaged"),
            Self::RetryScheduled => formatter.write_str("RetryScheduled"),
            Self::Submitted { version, .. } => formatter
                .debug_struct("Submitted")
                .field("version", version)
                .field("effect_digest", &Redacted)
                .finish(),
            Self::DraftVersionStarted { version, reason } => formatter
                .debug_struct("DraftVersionStarted")
                .field("version", version)
                .field("reason", reason)
                .finish(),
            Self::Cancelled => formatter.write_str("Cancelled"),
            Self::Rejected => formatter.write_str("Rejected"),
            Self::Applied(receipt) => formatter.debug_tuple("Applied").field(receipt).finish(),
        }
    }
}

impl fmt::Debug for ProposalKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ProposalKey")
            .field("action_id", &self.action_id)
            .field("proposal_id", &Redacted)
            .finish()
    }
}

impl fmt::Debug for RecordId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("RecordId(<redacted>)")
    }
}

impl fmt::Debug for TrustedActorRef {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("TrustedActorRef(<redacted>)")
    }
}

impl fmt::Debug for TrustedTimestamp {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("TrustedTimestamp(<redacted>)")
    }
}

impl fmt::Debug for ContractFingerprint {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ContractFingerprint(<redacted>)")
    }
}

impl fmt::Debug for PackageFingerprint {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("PackageFingerprint(<redacted>)")
    }
}

impl fmt::Debug for ProposalDigest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ProposalDigest(<redacted>)")
    }
}

impl fmt::Debug for ApplicationId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ApplicationId(<redacted>)")
    }
}

#[derive(thiserror::Error, Clone, Debug, Eq, PartialEq)]
pub enum WorkflowError {
    #[error("request workflow transition is not valid from the current state")]
    InvalidTransition,
    #[error("the review rejected this Proposal and a rejection is terminal")]
    Rejected,
    #[error("application reason is invalid or exceeds its bounds")]
    InvalidApplicationReason,
    #[error("proposal version is stale")]
    StaleSubmissionVersion,
    #[error("proposal digest does not match the frozen version")]
    DigestMismatch,
    #[error("proposal is unavailable")]
    ProposalUnavailable,
    #[error("only the request owner can take this transition")]
    NotOwner,
    #[error("proposal version overflow")]
    VersionOverflow,
    #[error("request workflow revision overflow")]
    StateRevisionOverflow,
    #[error("identifier is invalid")]
    InvalidIdentifier,
    #[error("digest is invalid")]
    InvalidDigest,
    #[error("proposal has no effects")]
    EmptyProposal,
    #[error("effect has no field changes")]
    EmptyEffect,
    #[error("effect operation is unsupported")]
    UnsupportedOperation,
    #[error("effect operation does not match its target binding")]
    TargetOperationMismatch,
    #[error("proposal writes the same target field more than once")]
    OverlappingFieldWrite,
    #[error("proposal exceeds the target bound")]
    TooManyTargets,
    #[error("proposal exceeds the field mutation bound")]
    TooManyFieldMutations,
    #[error("proposal exceeds the snapshot byte bound")]
    SnapshotTooLarge,
    #[error("proposal canonicalization failed")]
    Canonicalization,
    #[error("proposal planning binding is invalid")]
    InvalidPlanningBinding,
    #[error("set values cannot be JSON null")]
    NullSetValue,
    #[error("target binding does not match the frozen proposal")]
    TargetBindingMismatch,
    #[error("target revision differs from the frozen proposal base revision")]
    StaleTargetRevision,
    #[error("contract fingerprint differs from the frozen proposal")]
    ContractFingerprintMismatch,
    #[error("accepted review evidence does not match the frozen proposal")]
    ReviewEvidenceMismatch,
    #[error("application receipt does not match the frozen proposal targets")]
    ApplicationReceiptMismatch,
    #[error("request has already been applied")]
    AlreadyApplied,
    #[error("restored request workflow state is inconsistent")]
    InvalidRestoredState,
}

fn validate_effects(
    effects: &[PreparedEffect],
    combined_snapshot_bytes: usize,
) -> Result<(), WorkflowError> {
    if effects.is_empty() {
        return Err(WorkflowError::EmptyProposal);
    }
    let mut targets = BTreeSet::new();
    let mut target_states = BTreeMap::new();
    let mut field_writes = BTreeSet::new();
    let mut effect_ids = BTreeSet::new();
    for effect in effects {
        effect.validate_restored()?;
        if !effect.depends_on.is_subset(&effect_ids)
            || !effect_ids.insert(effect.id.as_str().to_owned())
        {
            return Err(WorkflowError::InvalidRestoredState);
        }
        let target = effect.target.identity();
        let (_, expected_state) = effect.target.expected_state();
        if let Some(existing) = target_states.insert(target.clone(), expected_state) {
            if existing != expected_state {
                return Err(WorkflowError::TargetBindingMismatch);
            }
        }
        targets.insert(target.clone());
        for change in &effect.field_changes {
            if !field_writes.insert((target.clone(), change.field.clone())) {
                return Err(WorkflowError::OverlappingFieldWrite);
            }
        }
    }
    if targets.len() > MAX_PROPOSAL_TARGETS {
        return Err(WorkflowError::TooManyTargets);
    }
    if field_writes.len() > MAX_PROPOSAL_FIELD_MUTATIONS {
        return Err(WorkflowError::TooManyFieldMutations);
    }
    let canonical_effects = canonicalize_json(
        &serde_json::to_value(effects).map_err(|_| WorkflowError::Canonicalization)?,
    )
    .map_err(|_| WorkflowError::Canonicalization)?;
    if combined_snapshot_bytes > MAX_PROPOSAL_SNAPSHOT_BYTES
        || canonical_effects.len() > combined_snapshot_bytes
    {
        return Err(WorkflowError::SnapshotTooLarge);
    }
    Ok(())
}

struct ProposalDigestInput<'a> {
    inputs: &'a serde_json::Map<String, Value>,
    input_targets: &'a [FrozenInputTarget],
    attachments: &'a BTreeMap<String, AttachmentManifestEntry>,
    request: &'a ProposalKey,
    version: SubmissionVersion,
    input_revision: RecordRevision,
    contract_fingerprint: &'a ContractFingerprint,
    originating_package: &'a PackageFingerprint,
    effects: &'a [PreparedEffect],
    planning_binding: Option<&'a FrozenPlanningBinding>,
    review_requirement: &'a FrozenReviewRequirement,
    application_policy: &'a crate::model::CompiledProposalApplication,
    system_grant_revision: Option<&'a str>,
    application_preconditions: Option<&'a StoredPreconditions>,
    evaluation_contract: Option<u32>,
}

fn proposal_digest(input: ProposalDigestInput<'_>) -> Result<ProposalDigest, WorkflowError> {
    let ProposalDigestInput {
        inputs,
        input_targets,
        attachments,
        request,
        version,
        input_revision,
        contract_fingerprint,
        originating_package,
        effects,
        planning_binding,
        review_requirement,
        application_policy,
        system_grant_revision,
        application_preconditions,
        evaluation_contract,
    } = input;
    let planning_binding = planning_binding.ok_or(WorkflowError::InvalidPlanningBinding)?;
    let mut value = match application_preconditions {
        None => json!({
            "schema": "breg.proposal/v1",
            "inputs":inputs,"inputTargets":input_targets,
            "proposal": request,
            "submissionVersion": version,
            "inputRevision": input_revision,
            "contractFingerprint": contract_fingerprint,
            "originatingPackage": originating_package,
            "review": review_requirement,
            "application": application_policy,
            "systemGrantRevision": system_grant_revision,
            "planningBinding": planning_binding,
            "effects": effects,
        }),
        Some(application_preconditions) => json!({
            "schema": "breg.proposal/v1",
            "inputs":inputs,"inputTargets":input_targets,
            "proposal": request,
            "submissionVersion": version,
            "inputRevision": input_revision,
            "contractFingerprint": contract_fingerprint,
            "originatingPackage": originating_package,
            "review": review_requirement,
            "application": application_policy,
            "systemGrantRevision": system_grant_revision,
            "planningBinding": planning_binding,
            "effects": effects,
            "applicationPreconditions": application_preconditions,
        }),
    };
    if !attachments.is_empty() {
        value["attachments"] =
            serde_json::to_value(attachments).map_err(|_| WorkflowError::Canonicalization)?;
    }
    if let Some(contract) = evaluation_contract {
        value["evaluationContract"] = json!(contract);
    }
    let canonical = canonicalize_json(&value).map_err(|_| WorkflowError::Canonicalization)?;
    ProposalDigest::new(format!("sha256:{}", hex_lower(&Sha256::digest(canonical))))
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut encoded = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        encoded.push(HEX[(byte >> 4) as usize] as char);
        encoded.push(HEX[(byte & 0x0f) as usize] as char);
    }
    encoded
}

#[cfg(test)]
mod source_owned_review_tests {
    use super::*;
    use crate::review_integration::{
        AcceptedReviewBinding, AcceptedReviewEvidence, ReviewPolicyBinding, ReviewResultEnvelope,
        ReviewSubjectBinding, TerminalReviewStatus,
    };
    use uuid::Uuid;

    fn entity(value: &str) -> EntityId {
        EntityId::new(value).expect("entity id")
    }

    fn record(value: &str) -> RecordId {
        RecordId::new(value).expect("record id")
    }

    fn revision(value: i64) -> RecordRevision {
        RecordRevision::new(value).expect("record revision")
    }

    fn context(actor: &str, timestamp: &str) -> TrustedTransitionContext {
        TrustedTransitionContext::from_verified_context(
            TrustedActorRef::from_verified_context(actor).expect("actor"),
            TrustedTimestamp::from_server_clock(timestamp).expect("timestamp"),
        )
    }

    fn workflow() -> ProposalWorkflow {
        ProposalWorkflow::new_draft(
            ProposalKey::new(entity("placement-correction-request"), record("request-1")),
            TrustedActorRef::from_verified_context("submitter").expect("owner"),
            StateRevision::new(1).expect("state revision"),
        )
    }

    fn proposal(review: FrozenReviewRequirement) -> PreparedProposal {
        let effect = PreparedEffect::new(
            EffectId::new("patch-placement").expect("effect id"),
            Operation::Patch,
            PreparedTarget::existing(
                entity("asset-placement"),
                record("placement-1"),
                revision(3),
            ),
            vec![PreparedFieldChange::set(
                FieldId::new("site").expect("field id"),
                FieldValue::present(json!("site-a")),
                json!("site-b"),
            )
            .expect("field change")],
        )
        .expect("effect");
        let snapshot_bytes = canonicalize_json(
            &serde_json::to_value(std::slice::from_ref(&effect)).expect("effect serializes"),
        )
        .expect("effect canonicalizes")
        .len();
        PreparedProposal::new_with_binding(
            revision(7),
            ContractFingerprint::new("sha256:contract").expect("contract fingerprint"),
            PackageFingerprint::new("3b0c7a52-5d1e-4f6a-8b9c-0d1e2f3a4b01")
                .expect("package fingerprint"),
            review,
            FrozenPlanningBinding::new(
                FrozenPlannerKind::Declarative,
                "registry.action-plan/v1",
                None,
            )
            .expect("planning binding"),
            vec![effect],
            snapshot_bytes,
        )
        .expect("proposal")
    }

    fn no_review() -> FrozenReviewRequirement {
        FrozenReviewRequirement::None
    }

    fn required_review() -> FrozenReviewRequirement {
        FrozenReviewRequirement::Required {
            authority: "casework-main".to_owned(),
            source: "breg".to_owned(),
            policy: serde_json::from_value(json!({"id":"request-review","version":"7",
                "digest":format!("sha256:{}","b".repeat(64))}))
            .unwrap(),
        }
    }

    fn application() -> PreparedApplication {
        PreparedApplication::new(
            ApplicationId::new("application-1").expect("application id"),
            vec![ApplicationResultLink::new(
                entity("asset-placement"),
                record("placement-1"),
                revision(4),
            )],
        )
        .expect("application")
    }

    fn observed_targets() -> Vec<ObservedTarget> {
        vec![ObservedTarget::existing(
            entity("asset-placement"),
            record("placement-1"),
            revision(3),
        )]
    }

    fn accepted_evidence(proposal: &ProposalSnapshot) -> AcceptedReviewEvidence {
        let subject = ReviewSubjectBinding {
            source: "breg".to_owned(),
            subject_type: "proposal".to_owned(),
            id: "request-1".to_owned(),
            version: proposal.version().get().to_string(),
            digest: proposal.effect_digest().as_str().to_owned(),
        };
        let policy = ReviewPolicyBinding {
            id: "request-review".to_owned(),
            version: "7".to_owned(),
            digest: format!("sha256:{}", "b".repeat(64)),
        };
        let accepted = AcceptedReviewBinding {
            authority: "casework-main".to_owned(),
            request_id: Uuid::from_u128(1),
            subject: subject.clone(),
            policy: policy.clone(),
            submission_digest: format!("sha256:{}", "c".repeat(64)),
        };
        let result = ReviewResultEnvelope {
            result_id: Uuid::from_u128(2),
            request_id: accepted.request_id,
            subject,
            policy,
            submission_digest: accepted.submission_digest.clone(),
            status: TerminalReviewStatus::Approved,
            completed_at: "2026-09-19T00:01:00Z".to_owned(),
            available_until: "2026-09-20T00:01:00Z".to_owned(),
        };
        AcceptedReviewEvidence::from_approved("casework-main", &accepted, &result)
            .expect("accepted evidence")
            .with_observed_at_for_test("2026-09-19T00:01:50Z")
    }

    #[test]
    fn originating_package_requires_a_canonical_non_nil_activation_id() {
        PackageFingerprint::new("3b0c7a52-5d1e-4f6a-8b9c-0d1e2f3a4b01")
            .expect("activation id is an originating package");
        assert!(PackageFingerprint::new(format!("sha256:{}", "a".repeat(64))).is_err());
        for refused in [
            "",
            "package-1",
            "00000000-0000-0000-0000-000000000000",
            "3B0C7A52-5D1E-4F6A-8B9C-0D1E2F3A4B01",
            "3b0c7a525d1e4f6a8b9c0d1e2f3a4b01",
        ] {
            assert!(matches!(
                PackageFingerprint::new(refused),
                Err(WorkflowError::InvalidDigest)
            ));
        }
    }

    #[test]
    fn explicit_no_review_applies_directly_and_refuses_unsolicited_evidence() {
        let submitted = workflow()
            .submit(
                context("submitter", "2026-09-19T00:00:00Z"),
                proposal(no_review()),
            )
            .expect("submit")
            .into_workflow();
        let frozen = submitted.current_proposal().expect("frozen proposal");
        let digest = frozen.effect_digest().clone();
        let contract = frozen.contract_fingerprint().clone();

        let evidence = accepted_evidence(frozen);
        let refused = submitted.clone().apply(
            context("applier", "2026-09-19T00:02:00Z"),
            SubmissionVersion::first(),
            &digest,
            &contract,
            Some(&evidence),
            observed_targets(),
            application(),
            None,
        );
        assert_eq!(
            refused.expect_err("unsolicited review evidence must be refused"),
            WorkflowError::ReviewEvidenceMismatch
        );

        let applied = submitted
            .apply(
                context("applier", "2026-09-19T00:02:00Z"),
                SubmissionVersion::first(),
                &digest,
                &contract,
                None,
                observed_targets(),
                application(),
                None,
            )
            .expect("direct application")
            .into_workflow();
        assert_eq!(applied.state(), ProposalState::Applied);
    }

    #[test]
    fn an_apply_links_every_target_and_a_stored_receipt_links_no_other_record() {
        let submitted = workflow()
            .submit(
                context("submitter", "2026-09-19T00:00:00Z"),
                proposal(no_review()),
            )
            .expect("submit")
            .into_workflow();
        let frozen = submitted.current_proposal().expect("frozen proposal");
        let digest = frozen.effect_digest().clone();
        let contract = frozen.contract_fingerprint().clone();
        let elsewhere = || {
            vec![ApplicationResultLink::new(
                entity("asset-placement"),
                record("placement-2"),
                revision(4),
            )]
        };
        let refused = submitted.clone().apply(
            context("applier", "2026-09-19T00:02:00Z"),
            SubmissionVersion::first(),
            &digest,
            &contract,
            None,
            observed_targets(),
            PreparedApplication::new(ApplicationId::new("application-1").unwrap(), elsewhere())
                .unwrap(),
            None,
        );
        assert_eq!(
            refused.expect_err("an apply links exactly the frozen targets"),
            WorkflowError::ApplicationReceiptMismatch
        );
        let applied = submitted
            .apply(
                context("applier", "2026-09-19T00:02:00Z"),
                SubmissionVersion::first(),
                &digest,
                &contract,
                None,
                observed_targets(),
                application(),
                None,
            )
            .expect("direct application")
            .into_workflow();

        let mut erased = applied.clone();
        erased.application.as_mut().unwrap().result_links.clear();
        erased
            .validate_restored()
            .expect("history erasure may remove every link");
        let mut foreign = applied;
        foreign.application.as_mut().unwrap().result_links = elsewhere();
        assert!(
            matches!(
                foreign.validate_restored(),
                Err(WorkflowError::ApplicationReceiptMismatch)
            ),
            "a stored link names only a frozen target"
        );
    }

    #[test]
    fn each_submit_freezes_the_access_profile_that_submitted_it() {
        let as_profile = |timestamp: &str, profile: &str| {
            context("submitter", timestamp)
                .with_access_profile(profile)
                .expect("access profile")
        };
        let submitted = workflow()
            .submit(
                as_profile("2026-09-19T00:00:00Z", "protection-officer"),
                proposal(no_review()),
            )
            .expect("submit")
            .into_workflow();
        let first = submitted.current_proposal().expect("frozen proposal");
        assert_eq!(first.submitted_profile(), Some("protection-officer"));

        let resubmitted = submitted
            .clone()
            .revise(context("submitter", "2026-09-19T00:01:00Z"))
            .expect("revise")
            .into_workflow()
            .submit(
                as_profile("2026-09-19T00:02:00Z", "registrar"),
                proposal(no_review()),
            )
            .expect("resubmit")
            .into_workflow();
        assert_eq!(
            resubmitted
                .proposal(SubmissionVersion::first())
                .expect("first version")
                .submitted_profile(),
            Some("protection-officer")
        );
        assert_eq!(
            resubmitted
                .current_proposal()
                .expect("second version")
                .submitted_profile(),
            Some("registrar")
        );

        // The profile is outside the effect digest.
        let unprofiled = workflow()
            .submit(
                context("submitter", "2026-09-19T00:00:00Z"),
                proposal(no_review()),
            )
            .expect("submit")
            .into_workflow();
        let unprofiled = unprofiled.current_proposal().expect("frozen proposal");
        assert_eq!(unprofiled.submitted_profile(), None);
        assert_eq!(
            unprofiled.effect_digest().as_str(),
            first.effect_digest().as_str()
        );

        for refused in ["", "bad\nprofile"] {
            assert_eq!(
                context("submitter", "2026-09-19T00:00:00Z")
                    .with_access_profile(refused)
                    .expect_err("an invalid profile is refused"),
                WorkflowError::InvalidIdentifier
            );
        }
    }

    #[test]
    fn frozen_submit_guards_round_trip_outside_the_effect_digest() {
        let at = || context("submitter", "2026-09-19T00:00:00Z");
        let submit = |prepared| {
            workflow()
                .submit(at(), prepared)
                .expect("submit")
                .into_workflow()
        };
        let unguarded = submit(proposal(no_review()));
        let guarded = submit(
            proposal(no_review())
                .with_submit_guards(vec![FrozenSubmitGuard::attested(
                    "applicant-identity",
                    "Applicant identity",
                    "Institutional intake",
                )
                .expect("valid attestation")])
                .expect("valid submit guards"),
        );
        assert_eq!(
            unguarded.current_proposal().unwrap().effect_digest(),
            guarded.current_proposal().unwrap().effect_digest()
        );
        let stored = serde_json::to_value(&guarded).unwrap();
        assert_eq!(
            stored["proposals"]["1"]["submitGuards"],
            json!([{
                "id":"applicant-identity","kind":"identity","basis":"attested",
                "label":"Applicant identity","sourceLabel":"Institutional intake"
            }])
        );
        let restored: ProposalWorkflow = serde_json::from_value(stored).unwrap();
        let restored = restored.validate_restored().unwrap();
        assert!(restored == guarded);
        let old = serde_json::to_value(unguarded).unwrap();
        assert!(old["proposals"]["1"].get("submitGuards").is_none());
    }

    #[test]
    fn a_v052_submission_snapshot_restores_with_its_original_digest() {
        // Produced by the Proposal workflow at tag v0.52.0.
        let fixture: Value = serde_json::from_str(include_str!(
            "../tests/fixtures/proposal-snapshot-v052.json"
        ))
        .unwrap();
        let stored = fixture["snapshot"].clone();
        let key = ProposalKey::new(
            entity(fixture["actionId"].as_str().unwrap()),
            record(fixture["proposalId"].as_str().unwrap()),
        );
        let snapshot: ProposalSnapshot = serde_json::from_value(stored).unwrap();
        snapshot
            .validate_restored(&key)
            .expect("v0.52 snapshot restores");
        assert_eq!(
            snapshot.effect_digest().as_str(),
            fixture["effectDigest"].as_str().unwrap()
        );
        assert!(snapshot.submit_guards.is_empty());
        assert!(serde_json::to_value(snapshot)
            .unwrap()
            .get("submitGuards")
            .is_none());
    }

    /// Submissions stored by v0.60.0 keep their commit rules in a form this
    /// release does not evaluate. They restore whole under their own digest,
    /// and the rules answer an error, never "no rules".
    #[test]
    fn v060_submissions_restore_whole_with_their_rules_unread() {
        for (fixture, count) in [
            (
                include_str!("../tests/fixtures/v0.60.0-proposal-submissions/guarded.json"),
                3,
            ),
            (
                include_str!("../tests/fixtures/v0.60.0-proposal-submissions/rejected.json"),
                1,
            ),
            (
                include_str!(
                    "../tests/fixtures/v0.60.0-proposal-submissions/automatic-evidence.json"
                ),
                1,
            ),
        ] {
            let fixture: Value = serde_json::from_str(fixture).unwrap();
            let rows = fixture["proposals"]["registry_proposal_submissions"]
                .as_array()
                .unwrap();
            assert_eq!(rows.len(), count);
            for row in rows {
                let stored = &row["snapshot"];
                assert!(stored.get("evaluationContract").is_none());
                let key = ProposalKey::new(
                    entity(row["action_id"].as_str().unwrap()),
                    record(row["proposal_id"].as_str().unwrap()),
                );
                let mut snapshot = ProposalSnapshot::from_stored(stored.clone()).unwrap();
                snapshot.validate_restored(&key).unwrap();
                assert_eq!(
                    snapshot.effect_digest().as_str(),
                    row["effect_digest"].as_str().unwrap()
                );
                assert_eq!(&serde_json::to_value(&snapshot).unwrap(), stored);
                assert_eq!(
                    snapshot.application_preconditions().err(),
                    Some(RetiredEvaluationContract)
                );
                // The rules refuse on their own, whatever the number says.
                snapshot.evaluation_contract = Some(CURRENT_EVALUATION_CONTRACT);
                assert!(snapshot.application_preconditions().is_err());
            }
        }
    }

    /// Rules this release cannot read are left unread only for another
    /// evaluation contract. Under the current one they are damage.
    #[test]
    fn a_current_submission_with_unreadable_rules_does_not_restore() {
        let fixture: Value = serde_json::from_str(include_str!(
            "../tests/fixtures/v0.60.0-proposal-submissions/guarded.json"
        ))
        .unwrap();
        let mut stored =
            fixture["proposals"]["registry_proposal_submissions"][0]["snapshot"].clone();
        stored["evaluationContract"] = json!(CURRENT_EVALUATION_CONTRACT);
        assert!(ProposalSnapshot::from_stored(stored).is_err());
    }

    /// The evaluation contract is bound by the effect digest. Submit freezes
    /// the current contract (`evaluationContract: 1`), and snapshots written
    /// without it or with another value are retired at Apply.
    #[test]
    fn an_evaluation_contract_is_bound_by_the_digest_and_required_at_apply() {
        let submitted = workflow()
            .submit(
                context("submitter", "2026-12-18T00:00:00Z"),
                proposal(no_review()),
            )
            .expect("submit")
            .into_workflow();
        let baseline = submitted.current_proposal().expect("frozen proposal");
        let key = ProposalKey::new(entity("placement-correction-request"), record("request-1"));
        assert_eq!(
            baseline.evaluation_contract(),
            Some(CURRENT_EVALUATION_CONTRACT)
        );
        assert!(baseline.evaluable().is_ok());
        let stored = serde_json::to_value(baseline).unwrap();
        assert_eq!(
            stored["evaluationContract"],
            json!(CURRENT_EVALUATION_CONTRACT)
        );

        let mut retired_absent: ProposalSnapshot = serde_json::from_value(stored.clone()).unwrap();
        retired_absent.evaluation_contract = None;
        assert!(retired_absent.evaluable().is_err());
        assert_eq!(
            retired_absent.verify_digest(&key),
            Err(WorkflowError::DigestMismatch),
            "the contract cannot be removed after the fact"
        );

        let mut retired_other: ProposalSnapshot = serde_json::from_value(stored).unwrap();
        retired_other.evaluation_contract = Some(CURRENT_EVALUATION_CONTRACT + 1);
        assert!(retired_other.evaluable().is_err());
        assert_eq!(
            retired_other.verify_digest(&key),
            Err(WorkflowError::DigestMismatch),
            "the contract cannot be changed after the fact"
        );
    }

    #[test]
    fn a_snapshot_keeps_its_context_schema_revision_outside_the_digest() {
        let revision = format!("sha256:{}", "c".repeat(64));
        let submit = |prepared| {
            workflow()
                .submit(context("submitter", "2026-09-19T00:00:00Z"), prepared)
                .expect("submit")
                .into_workflow()
        };
        let recorded = submit(
            proposal(no_review())
                .with_context_schema_revision(&revision)
                .expect("context schema revision"),
        );
        let unrecorded = submit(proposal(no_review()));
        let frozen = |workflow: &ProposalWorkflow| {
            workflow
                .current_proposal()
                .expect("frozen proposal")
                .clone()
        };
        assert_eq!(
            frozen(&recorded).effect_digest().as_str(),
            frozen(&unrecorded).effect_digest().as_str()
        );
        let stored = serde_json::to_value(&recorded).expect("workflow serializes");
        assert_eq!(stored["proposals"]["1"]["contextSchemaRevision"], revision);
        let restore = |stored: &Value| {
            serde_json::from_value::<ProposalWorkflow>(stored.clone())
                .expect("workflow deserializes")
                .validate_restored()
        };
        assert_eq!(
            frozen(&restore(&stored).expect("restores")).context_schema_revision(),
            Some(revision.as_str())
        );
        let mut earlier = stored.clone();
        earlier["proposals"]["1"]
            .as_object_mut()
            .expect("snapshot object")
            .remove("contextSchemaRevision");
        assert_eq!(
            frozen(&restore(&earlier).expect("an earlier snapshot restores"))
                .context_schema_revision(),
            None
        );
        let mut invalid = stored;
        invalid["proposals"]["1"]["contextSchemaRevision"] = json!("not-a-digest");
        assert!(restore(&invalid).is_err(), "an invalid revision is refused");
    }

    #[test]
    fn a_snapshot_without_a_submitted_profile_restores() {
        let submitted = workflow()
            .submit(
                context("submitter", "2026-09-19T00:00:00Z")
                    .with_access_profile("registrar")
                    .expect("access profile"),
                proposal(no_review()),
            )
            .expect("submit")
            .into_workflow();
        let stored = serde_json::to_value(&submitted).expect("workflow serializes");
        assert_eq!(
            stored["proposals"]["1"]["submittedProfile"], "registrar",
            "{stored}"
        );
        let restore = |stored: &Value| {
            serde_json::from_value::<ProposalWorkflow>(stored.clone())
                .expect("workflow deserializes")
                .validate_restored()
        };
        assert_eq!(
            restore(&stored)
                .expect("restores")
                .current_proposal()
                .expect("frozen proposal")
                .submitted_profile(),
            Some("registrar")
        );

        let mut earlier = stored.clone();
        earlier["proposals"]["1"]
            .as_object_mut()
            .expect("snapshot object")
            .remove("submittedProfile");
        assert_eq!(
            restore(&earlier)
                .expect("an earlier snapshot restores")
                .current_proposal()
                .expect("frozen proposal")
                .submitted_profile(),
            None
        );

        let mut invalid = stored;
        invalid["proposals"]["1"]["submittedProfile"] = json!("");
        assert_eq!(
            restore(&invalid).expect_err("an invalid profile is refused"),
            WorkflowError::InvalidIdentifier
        );
    }

    #[test]
    fn required_review_applies_only_with_exact_approved_result_binding() {
        let submitted = workflow()
            .submit(
                context("submitter", "2026-09-19T00:00:00Z"),
                proposal(required_review()),
            )
            .expect("submit")
            .into_workflow();
        let frozen = submitted.current_proposal().expect("frozen proposal");
        let digest = frozen.effect_digest().clone();
        let contract = frozen.contract_fingerprint().clone();

        let refused = submitted.clone().apply(
            context("applier", "2026-09-19T00:02:00Z"),
            SubmissionVersion::first(),
            &digest,
            &contract,
            None,
            observed_targets(),
            application(),
            None,
        );
        assert_eq!(
            refused.expect_err("missing review evidence must be refused"),
            WorkflowError::ReviewEvidenceMismatch
        );

        let evidence = accepted_evidence(frozen);
        let applied = submitted
            .apply(
                context("applier", "2026-09-19T00:02:00Z"),
                SubmissionVersion::first(),
                &digest,
                &contract,
                Some(&evidence),
                observed_targets(),
                application(),
                Some("casework approval received".to_owned()),
            )
            .expect("review-backed application")
            .into_workflow();
        assert_eq!(applied.state(), ProposalState::Applied);
    }

    #[test]
    fn proposal_digest_binds_exact_review_authority_and_policy() {
        let first = workflow()
            .submit(
                context("submitter", "2026-09-19T00:00:00Z"),
                proposal(required_review()),
            )
            .expect("submit")
            .into_workflow();
        let second = workflow()
            .submit(
                context("submitter", "2026-09-19T00:00:00Z"),
                proposal(FrozenReviewRequirement::Required {
                    authority: "casework-secondary".to_owned(),
                    source: "breg".to_owned(),
                    policy: serde_json::from_value(json!({"id":"request-review-v2","version":"8",
                        "digest":format!("sha256:{}","d".repeat(64))}))
                    .unwrap(),
                }),
            )
            .expect("submit")
            .into_workflow();
        assert_ne!(
            first.current_proposal().expect("proposal").effect_digest(),
            second.current_proposal().expect("proposal").effect_digest()
        );
    }

    #[test]
    fn proposal_v3_digest_binds_frozen_application_contract_and_values() {
        let preconditions = FrozenApplicationPreconditions {
            evidence_timestamp_inputs: None,
            evidence: vec![],
            contract: vec![crate::model::CompiledCommitGuard {
                reason: None,
                input: "guard".to_owned(),
                entity_id: "asset-placement".to_owned(),
                revision_unchanged: true,
                when: Some(
                    serde_json::from_value(json!({
                        "field": "valid-through",
                        "atLeast": { "today": {} }
                    }))
                    .expect("guard predicate parses"),
                ),
                field_types: BTreeMap::from([(
                    "valid-through".to_owned(),
                    crate::contract::FieldTypeSource::Date,
                )]),
                label: None,
            }],
            input_values: BTreeMap::from([
                ("guard".to_owned(), json!("guard-1")),
                ("valid-through".to_owned(), json!("2026-09-12")),
            ]),
            targets: vec![FrozenGuardTargetSnapshot {
                id: "guard".to_owned(),
                entity_id: "asset-placement".to_owned(),
                record_id: record("guard-1"),
                expected_revision: 3,
                values: BTreeMap::from([("valid-through".to_owned(), json!("2026-09-12"))]),
            }],
        };
        let submitted = workflow()
            .submit(
                context("submitter", "2026-09-19T00:00:00Z"),
                proposal(required_review())
                    .with_application_preconditions(preconditions)
                    .expect("preconditions freeze"),
            )
            .expect("submit")
            .into_workflow();
        let snapshot = submitted.current_proposal().expect("proposal");
        snapshot
            .verify_digest(submitted.key())
            .expect("digest verifies");
        let mut tampered = snapshot.clone();
        let Some(StoredPreconditions::Frozen(preconditions)) =
            tampered.application_preconditions.as_mut()
        else {
            panic!("preconditions");
        };
        preconditions
            .input_values
            .insert("valid-through".to_owned(), json!("2099-01-01"));
        assert_eq!(
            tampered.verify_digest(submitted.key()),
            Err(WorkflowError::DigestMismatch)
        );
    }

    /// A submission frozen with the Evidence timestamp inputs binds them in
    /// its digest, and the set names only inputs its Evidence reads.
    #[test]
    fn frozen_evidence_timestamp_inputs_are_digest_bound() {
        let guarded = |timestamps: Option<BTreeSet<String>>| FrozenApplicationPreconditions {
            evidence_timestamp_inputs: timestamps,
            evidence: vec![],
            contract: vec![crate::model::CompiledCommitGuard {
                reason: None,
                input: "guard".to_owned(),
                entity_id: "asset-placement".to_owned(),
                revision_unchanged: true,
                when: None,
                field_types: BTreeMap::new(),
                label: None,
            }],
            input_values: BTreeMap::from([("guard".to_owned(), json!("guard-1"))]),
            targets: vec![FrozenGuardTargetSnapshot {
                id: "guard".to_owned(),
                entity_id: "asset-placement".to_owned(),
                record_id: record("guard-1"),
                expected_revision: 3,
                values: BTreeMap::new(),
            }],
        };
        let submitted = workflow()
            .submit(
                context("submitter", "2026-09-19T00:00:00Z"),
                proposal(required_review())
                    .with_application_preconditions(guarded(Some(BTreeSet::new())))
                    .expect("preconditions freeze"),
            )
            .expect("submit")
            .into_workflow();
        let snapshot = submitted.current_proposal().expect("proposal");
        assert_eq!(
            serde_json::to_value(snapshot).unwrap()["applicationPreconditions"]
                ["evidenceTimestampInputs"],
            json!([])
        );
        snapshot
            .verify_digest(submitted.key())
            .expect("digest verifies");
        let mut stripped = snapshot.clone();
        let Some(StoredPreconditions::Frozen(preconditions)) =
            stripped.application_preconditions.as_mut()
        else {
            panic!("preconditions");
        };
        preconditions.evidence_timestamp_inputs = None;
        assert_eq!(
            stripped.verify_digest(submitted.key()),
            Err(WorkflowError::DigestMismatch)
        );
        assert!(guarded(Some(BTreeSet::from(["unread".to_owned()])))
            .validate()
            .is_err());
    }

    #[test]
    fn addition_changes_only_the_submitted_workflow_revision() {
        let now = context("submitter", "2026-09-19T00:00:00Z");
        assert_eq!(
            workflow().record_addition(now.clone()).err(),
            Some(WorkflowError::InvalidTransition)
        );
        let submitted = workflow()
            .submit(now.clone(), proposal(required_review()))
            .unwrap()
            .into_workflow();
        let before = submitted.clone();
        let added = submitted
            .record_addition(now.clone())
            .unwrap()
            .into_workflow();
        assert_eq!(added.state(), ProposalState::Submitted);
        assert_eq!(added.current_version(), before.current_version());
        assert_eq!(added.current_proposal(), before.current_proposal());
        assert_eq!(
            added.workflow_revision(),
            before.workflow_revision().next().unwrap()
        );
        let revised = before.clone().revise(now.clone()).unwrap().into_workflow();
        assert_eq!(
            revised.record_addition(now.clone()).err(),
            Some(WorkflowError::InvalidTransition)
        );
        let rejected = before.clone().reject(now.clone()).unwrap().into_workflow();
        assert_eq!(
            rejected.record_addition(now.clone()).err(),
            Some(WorkflowError::Rejected)
        );
        let cancelled = before.cancel(now.clone()).unwrap().into_workflow();
        assert_eq!(
            cancelled.record_addition(now).err(),
            Some(WorkflowError::InvalidTransition)
        );
    }

    fn assert_ask_transition(answer: bool) {
        let now = context("submitter", "2026-09-19T00:00:00Z");
        let run = |state: ProposalWorkflow| {
            if answer {
                state.record_answer(now.clone())
            } else {
                state.record_ask(now.clone())
            }
        };
        assert_eq!(
            run(workflow()).err(),
            Some(WorkflowError::InvalidTransition)
        );
        let before = workflow()
            .submit(now.clone(), proposal(required_review()))
            .unwrap()
            .into_workflow();
        let transition = run(before.clone()).unwrap();
        assert_eq!(
            format!("{:?}", transition.effect()),
            if answer { "Answered" } else { "Asked" }
        );
        let after = transition.into_workflow();
        assert_eq!(after.state(), ProposalState::Submitted);
        assert_eq!(after.current_version(), before.current_version());
        assert_eq!(after.current_proposal(), before.current_proposal());
        assert_eq!(
            after.workflow_revision(),
            before.workflow_revision().next().unwrap()
        );
        assert_eq!(
            run(before.clone().cancel(now.clone()).unwrap().into_workflow()).err(),
            Some(WorkflowError::InvalidTransition)
        );
        assert_eq!(
            run(before.reject(now.clone()).unwrap().into_workflow()).err(),
            Some(WorkflowError::Rejected)
        );
    }

    #[test]
    fn ask_changes_only_the_submitted_workflow_revision() {
        assert_ask_transition(false);
    }

    #[test]
    fn answer_changes_only_the_submitted_workflow_revision() {
        assert_ask_transition(true);
    }

    #[test]
    fn an_ask_state_change_advances_only_the_submitted_revision() {
        let now = context("authority", "2026-09-19T00:00:00Z");
        assert_eq!(
            workflow().record_ask_change(now.clone()).err(),
            Some(WorkflowError::InvalidTransition)
        );
        let before = workflow()
            .submit(now.clone(), proposal(required_review()))
            .unwrap()
            .into_workflow();
        let transition = before.clone().record_ask_change(now).unwrap();
        assert!(matches!(transition.effect(), TransitionEffect::AskChanged));
        let after = transition.into_workflow();
        assert_eq!(after.state(), before.state());
        assert_eq!(after.current_version(), before.current_version());
        assert_eq!(after.current_proposal(), before.current_proposal());
        assert_eq!(
            after.workflow_revision(),
            before.workflow_revision().next().unwrap()
        );
    }

    #[test]
    fn proposal_digest_binds_attachment_hash_type_size_and_slot() {
        let manifest = BTreeMap::from([(
            "evidence".to_owned(),
            AttachmentManifestEntry {
                verification_policy: None,
                sha256: "a".repeat(64),
                content_type: "application/pdf".to_owned(),
                byte_size: 10,
                document_type: None,
            },
        )]);
        // A file without a stated type freezes the members it always froze, so
        // submissions made before document types existed keep their digest.
        assert_eq!(
            serde_json::to_value(&manifest).expect("manifest serializes"),
            serde_json::json!({"evidence": {
                "sha256": "a".repeat(64), "contentType": "application/pdf", "byteSize": 10,
            }})
        );
        let prepared = proposal(required_review());
        let frozen = workflow()
            .submit(
                context("submitter", "2026-09-19T00:00:00Z"),
                prepared
                    .clone()
                    .with_attachments(manifest.clone())
                    .expect("attachments freeze"),
            )
            .expect("submit")
            .into_workflow();
        let snapshot = frozen.current_proposal().expect("proposal");
        snapshot
            .verify_digest(frozen.key())
            .expect("digest verifies");
        assert_eq!(snapshot.attachments(), &manifest);
        let original = snapshot.effect_digest().clone();
        for mutation in 0..6 {
            let mut changed = manifest.clone();
            match mutation {
                0 => changed.get_mut("evidence").expect("slot").sha256 = "b".repeat(64),
                1 => {
                    changed.get_mut("evidence").expect("slot").content_type =
                        "image/png".to_owned();
                }
                2 => changed.get_mut("evidence").expect("slot").byte_size = 11,
                3 => {
                    changed
                        .get_mut("evidence")
                        .expect("slot")
                        .verification_policy = Some("policy-a".to_owned());
                }
                4 => {
                    changed.get_mut("evidence").expect("slot").document_type =
                        Some("passport".to_owned());
                }
                _ => {
                    let entry = changed.remove("evidence").expect("slot");
                    changed.insert("other".to_owned(), entry);
                }
            }
            let result = workflow()
                .submit(
                    context("submitter", "2026-09-19T00:00:00Z"),
                    prepared
                        .clone()
                        .with_attachments(changed)
                        .expect("attachments freeze"),
                )
                .expect("submit")
                .into_workflow();
            assert_ne!(
                result.current_proposal().expect("proposal").effect_digest(),
                &original
            );
        }
        let mut tampered = snapshot.clone();
        tampered
            .attachments
            .get_mut("evidence")
            .expect("slot")
            .sha256 = "c".repeat(64);
        assert_eq!(
            tampered.verify_digest(frozen.key()),
            Err(WorkflowError::DigestMismatch)
        );
    }

    #[test]
    fn a_rejection_is_terminal_and_refuses_every_later_transition() {
        let submitted = workflow()
            .submit(
                context("submitter", "2026-09-19T00:00:00Z"),
                proposal(required_review()),
            )
            .expect("submit")
            .into_workflow();
        let revision = submitted.workflow_revision();
        let transition = submitted
            .reject(context("review-authority", "2026-09-19T00:01:00Z"))
            .expect("a submitted Proposal is rejected");
        assert!(matches!(transition.effect(), TransitionEffect::Rejected));
        let rejected = transition.into_workflow();
        assert_eq!(rejected.state(), ProposalState::Rejected);
        assert_eq!(rejected.workflow_revision(), revision.next().unwrap());
        let later = context("submitter", "2026-09-19T00:02:00Z");
        assert_eq!(
            rejected.clone().revise(later.clone()).err(),
            Some(WorkflowError::Rejected)
        );
        assert_eq!(
            rejected.clone().rebase(later.clone()).err(),
            Some(WorkflowError::Rejected)
        );
        assert_eq!(
            rejected.clone().cancel(later.clone()).err(),
            Some(WorkflowError::Rejected)
        );
        assert_eq!(
            rejected.clone().retry(later.clone()).err(),
            Some(WorkflowError::Rejected)
        );
        assert_eq!(
            rejected.clone().edit_draft(later.clone()).err(),
            Some(WorkflowError::Rejected)
        );
        assert_eq!(
            rejected
                .clone()
                .submit(later.clone(), proposal(required_review()))
                .err(),
            Some(WorkflowError::Rejected)
        );
        assert_eq!(
            rejected.clone().reject(later).err(),
            Some(WorkflowError::Rejected)
        );
        assert_eq!(
            workflow()
                .reject(context("review-authority", "2026-09-19T00:01:00Z"))
                .err(),
            Some(WorkflowError::InvalidTransition)
        );
    }

    #[cfg(feature = "runtime")]
    #[test]
    fn rejected_round_trips_through_storage() {
        assert_eq!(
            ProposalState::from_storage("rejected"),
            Ok(ProposalState::Rejected)
        );
        assert_eq!(ProposalState::Rejected.as_storage(), "rejected");
    }

    #[cfg(feature = "runtime")]
    #[test]
    fn unknown_stored_request_states_are_invalid() {
        for state in ["approved", "needs_changes", "canceled", ""] {
            assert_eq!(
                ProposalState::from_storage(state),
                Err(WorkflowError::InvalidRestoredState)
            );
        }
    }
}
