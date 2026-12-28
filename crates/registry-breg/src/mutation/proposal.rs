// SPDX-License-Identifier: Apache-2.0

//! Revision-fenced durable Proposal transitions over one frozen neutral plan.
use super::*;
use crate::acting_for::{check_party_scope, PartyScope};
use crate::action_handler::{ActionHandlerDiagnostic, ActionHandlerError};
mod additions;
mod asks;
mod forms;
pub(crate) use asks::ProposalReadDisclosure;
pub(crate) use forms::digest as additional_form_digest;
mod context_projection;
mod messages;
mod observation;
mod receipts;
use crate::api::proposals::ProposalMutationInput;
use crate::lifecycle::{
    proposal_status_and_turn, ProposalApplicationProgress, ProposalAvailability,
    ProposalLinkRecovery as LinkRecovery, ProposalLinkRefusal as LinkRefusal,
    ProposalReviewProgress, ProposalStatus, ProposalTurn, ProposalTurnContext,
};
use crate::model::{
    CompiledActionExecution, CompiledProposalReview, ProposalOperation, ProposalParty,
};
use crate::postgres::{
    begin_proposal_transaction, ActionClaimContext, ProposalAuthority, ProposalAuthorityOperation,
    ProposalTargetPhase,
};
use crate::proposal_messages::Side;
use crate::proposal_prepare::{self, ProposalTargetSnapshot};
use crate::proposal_store::{self, ProposalDocument};
use crate::proposal_workflow::{
    validate_frozen_submit_guards, ApplicationId, ApplicationResultLink, EntityId,
    FrozenSubmitGuard, ObservedTarget, PreparedApplication, ProposalDigest, ProposalState,
    RecordId, RecordRevision, TrustedActorRef, TrustedTimestamp, TrustedTransitionContext,
};
use messages::hold_proposal_response;
pub(crate) use messages::thread_of;

// Both branches are short-lived admission results with bounded protocol data.
#[allow(clippy::large_enum_variant)]
pub(crate) enum ProposalApplyPreflight {
    Receipt(MutationOutcome),
    Continue {
        task_authority: Option<crate::task_grant::TaskGrantBinding>,
        review: Option<(
            String,
            registry_review_client::ReviewRequestAccepted,
            Option<Uuid>,
        )>,
        /// The frozen guards' Evidence requests, or why they cannot be made.
        /// The caller decides whether that failure ends the Apply or is a
        /// refusal the Apply transaction records.
        evidence: Result<
            Vec<(
                crate::action_evidence_contracts::CompiledEvidenceCapability,
                crate::action_evidence_client::EvidenceSubjects,
            )>,
            MutationError,
        >,
    },
}

/// The retained submission authority observed outside the effect transaction.
///
/// Apply reloads this exact binding under PostgreSQL before releasing effects.
/// The remote authority cannot share that transaction, so the local deadline
/// is also checked at effect admission and again immediately before commit.
pub(crate) struct CheckedProposalTaskAuthority {
    retained: Option<crate::task_grant::TaskGrantBinding>,
}

impl CheckedProposalTaskAuthority {
    pub(crate) fn new(retained: Option<crate::task_grant::TaskGrantBinding>) -> Self {
        Self { retained }
    }

    fn verify_binding(
        &self,
        retained: Option<&crate::task_grant::TaskGrantBinding>,
    ) -> Result<(), MutationError> {
        if retained != self.retained.as_ref() {
            return Err(MutationError::PreconditionFailed);
        }
        self.verify_current()
    }

    pub(crate) fn verify_current(&self) -> Result<(), MutationError> {
        if self
            .retained
            .as_ref()
            .is_some_and(|binding| !binding.is_current())
        {
            return Err(MutationError::PreconditionFailed);
        }
        Ok(())
    }
}

fn check_current_proposal_grant(authority: &ProposalAuthority) -> Result<(), MutationError> {
    if authority
        .task_grant
        .as_ref()
        .is_some_and(|binding| !binding.is_current())
    {
        return Err(MutationError::PreconditionFailed);
    }
    Ok(())
}

fn submit_guard_results(
    action: &CompiledAction,
    authority: &ProposalAuthority,
) -> Result<Vec<FrozenSubmitGuard>, MutationError> {
    use crate::contract::ActorKindSource;
    use registry_platform_authcommon::FailedCheck;

    let CompiledActionExecution::Proposal { proposal } = &action.execution else {
        return Err(MutationError::InvalidRequest);
    };
    let Some(guards) = &proposal.submit_guards else {
        return Ok(Vec::new());
    };
    let refused = || MutationError::AuthorizationRefused(FailedCheck::Operation);
    let grant = crate::api::proposals::select_proposal_grant(
        proposal,
        authority.common.access_profile(),
        ProposalOperation::Submit,
        crate::api::proposals::PartySelection::Exact(authority.party),
    )
    .ok_or_else(refused)?;
    if !matches!(
        grant.actor_kind,
        Some(ActorKindSource::Human | ActorKindSource::Service)
    ) || grant.task_grant.is_some()
        || authority.task_grant.is_some()
        || grant.required_scopes.is_empty() && grant.requester_clients.is_empty()
        || guards.identity.is_empty()
        || grant.attests.len() != guards.identity.len()
    {
        return Err(refused());
    }
    guards
        .identity
        .iter()
        .map(|guard| {
            let attestation = grant
                .attests
                .iter()
                .find(|attestation| attestation.guard == guard.id)
                .ok_or_else(refused)?;
            FrozenSubmitGuard::attested(&guard.id, &guard.label, &attestation.source_label)
                .map_err(|_| refused())
        })
        .collect()
}

async fn require_proposal_target_snapshot(
    tx: &Transaction<'_>,
    authority: &ProposalAuthority,
    entity: &CompiledEntity,
    id: Uuid,
    snapshot: &Map<String, Value>,
) -> Result<(), MutationError> {
    if !authority
        .authorizes_snapshot(entity, id, snapshot)
        .map_err(|_| MutationError::PreconditionFailed)?
    {
        return Err(MutationError::PreconditionFailed);
    }
    super::membership::probe_action_memberships(
        tx,
        authority.common.access_profile(),
        authority.target_membership(&entity.id),
        Some(id),
        snapshot,
    )
    .await
}

/// An authority derived for the same request (a Get gate, a link, a thread,
/// an Answer or Add admission) names the same party as the request's own
/// authority.
pub(crate) fn for_same_request(
    mut derived: ProposalAuthority,
    current: &ProposalAuthority,
) -> ProposalAuthority {
    derived.common = derived
        .common
        .with_party_binding(current.common.party_binding().cloned());
    derived
}

/// Only Start records a party. A header on a Proposal that records none
/// is inapplicable, but that answer must wait until the caller can see the
/// document and its targets. A different recorded party is concealed.
/// A non-system request whose authority is owner-role or bounded by
/// a membership source must name the recorded party on every request, so an
/// absent `Registry-Acting-For` header counts as a different party: without
/// it the caller's memberships, or an owner grant with no membership
/// boundary, would reach targets of a party the history attributes to someone
/// else. An entry with no `party` can govern the drafting caller too, so the
/// membership boundary decides it whatever its `party`. Only grants that are
/// neither owner-role nor membership-bounded, and system Apply, act in their
/// own right; for them only a header they do send is compared.
/// Every party check on a Proposal document goes through this function.
fn proposal_party_mismatch(
    document: &ProposalDocument,
    authority: &ProposalAuthority,
) -> Option<MutationError> {
    let Some(recorded) = document.header.acting_for_party else {
        return authority
            .common
            .acting_for()
            .map(|_| MutationError::ActingForNotApplicable);
    };
    let mismatch = match authority.common.acting_for() {
        Some(party) => party != recorded,
        None => {
            !authority.is_system()
                && (authority.party == Some(ProposalParty::Owner)
                    || !authority.target_memberships().is_empty())
        }
    };
    mismatch.then_some(MutationError::AuthorizationRefused(
        registry_platform_authcommon::FailedCheck::RowBoundary,
    ))
}

fn proposal_mutation_target_error(
    operation: ProposalAuthorityOperation,
    error: MutationError,
) -> MutationError {
    match (operation, error) {
        (
            ProposalAuthorityOperation::Lifecycle(
                ProposalOperation::Answer | ProposalOperation::Add,
            ),
            MutationError::PreconditionFailed,
        ) => MutationError::AuthorizationRefused(
            registry_platform_authcommon::FailedCheck::Visibility,
        ),
        (_, error) => error,
    }
}

/// Submit names a refused start-authority check, with one answer for a missing
/// Record, one outside the caller's row boundary or membership, and a Record
/// type the grant does not target. A Record outside the recorded party keeps
/// its own answer, given only once the caller's grant admits every target.
fn submit_start_error(error: MutationError) -> MutationError {
    match error {
        MutationError::PreconditionFailed | MutationError::MembershipPreconditionFailed => {
            MutationError::ProposalStartAuthorityRefused
        }
        error => error,
    }
}

/// The answer to a target context the database refused to install. A context
/// `install_target` rejects means the caller may not read that target. A
/// store failure means nobody knows yet, so it answers 503 instead of being
/// taken for a refusal that would silently omit what the caller may read.
fn target_install_error(error: crate::postgres::PostgresKernelError) -> MutationError {
    match error {
        crate::postgres::PostgresKernelError::Configuration(_) => MutationError::PreconditionFailed,
        _ => MutationError::Unavailable,
    }
}

struct ProposalMembershipLocks {
    document_revision: i64,
    observed: BTreeMap<(String, Uuid), Vec<Vec<Option<Uuid>>>>,
    candidate_refusal: Option<MutationError>,
    proofs: BTreeSet<super::membership::LockKey>,
    sources: BTreeSet<String>,
    audited: BTreeSet<crate::audit::AuditedMembershipRow>,
}

impl ProposalMembershipLocks {
    async fn recheck(&self, tx: &Transaction<'_>) -> Result<(), MutationError> {
        for (helper, key) in &self.proofs {
            let ok = if helper.starts_with("within_target_") {
                super::membership::probe_within_keys(tx, helper, &[*key]).await?
            } else {
                super::membership::probe(tx, helper, *key).await?
            };
            if !ok {
                return Err(MutationError::MembershipPreconditionFailed);
            }
        }
        Ok(())
    }

    fn audited_memberships(&self) -> Vec<crate::audit::AuditedMembershipRow> {
        self.audited.iter().cloned().collect()
    }
}

fn validate_attachment_authority(
    action: &CompiledAction,
    authority: &ProposalAuthority,
    attachment: &crate::attachment::AttachmentMutation,
) -> Result<(), MutationError> {
    let CompiledActionExecution::Proposal { proposal } = &action.execution else {
        return Err(MutationError::InvalidRequest);
    };
    let operation = match authority.operation {
        ProposalAuthorityOperation::Lifecycle(
            operation @ (ProposalOperation::Edit | ProposalOperation::Add),
        ) => operation,
        _ => return Err(MutationError::InvalidRequest),
    };
    let grant = proposal
        .permissions
        .iter()
        .find(|grant| {
            grant.profile_id == authority.common.access_profile()
                && grant.party == authority.party
                && grant.operations.contains(&operation)
        })
        .ok_or(MutationError::PreconditionFailed)?;
    let (maximum_bytes, content_types, typed_slot) = if operation == ProposalOperation::Add {
        let slot = proposal
            .additions
            .as_ref()
            .filter(|slot| slot.id == attachment.slot_id)
            .ok_or(MutationError::PreconditionFailed)?;
        (slot.maximum_bytes, &slot.content_types, None)
    } else {
        let slot = proposal
            .attachments
            .get(&attachment.slot_id)
            .ok_or(MutationError::PreconditionFailed)?;
        (slot.maximum_bytes, &slot.content_types, Some(slot))
    };
    if !grant.writable_attachments.contains(&attachment.slot_id) {
        return Err(MutationError::PreconditionFailed);
    }
    match (&attachment.content_type, &attachment.bytes) {
        (Some(content_type), Some(bytes))
            if !bytes.is_empty()
                && bytes.len() <= maximum_bytes as usize
                && content_types.contains(content_type)
                && typed_slot.map_or(attachment.document_type.is_none(), |slot| {
                    slot.accepts_document_type(attachment.document_type.as_deref())
                }) =>
        {
            Ok(())
        }
        (None, None)
            if operation == ProposalOperation::Edit && attachment.document_type.is_none() =>
        {
            Ok(())
        }
        _ => Err(MutationError::InvalidRequest),
    }
}

async fn ensure_additions_open(
    tx: &Transaction<'_>,
    document: &ProposalDocument,
    workflow: &crate::proposal_workflow::ProposalWorkflow,
) -> Result<(), MutationError> {
    if document.header.state != "submitted" || document.blocked_reason.is_some() {
        return Err(MutationError::PreconditionFailed);
    }
    let frozen = workflow
        .current_proposal()
        .ok_or(MutationError::PreconditionFailed)?;
    if !matches!(
        review_progress(tx, document, frozen).await?,
        ProposalReviewProgress::Pending | ProposalReviewProgress::Retrying
    ) {
        return Err(MutationError::PreconditionFailed);
    }
    Ok(())
}

async fn check_addition_count(
    tx: &Transaction<'_>,
    action: &CompiledAction,
    document: &ProposalDocument,
) -> Result<(), MutationError> {
    let CompiledActionExecution::Proposal { proposal } = &action.execution else {
        return Err(MutationError::InvalidRequest);
    };
    let slot = proposal
        .additions
        .as_ref()
        .ok_or(MutationError::PreconditionFailed)?;
    if crate::attachment_store::additions::count(
        tx,
        &action.id,
        document.proposal_id,
        document.header.submission_version,
        &slot.id,
    )
    .await?
        >= u64::from(slot.maximum_count)
    {
        return Err(MutationError::AttachmentLimitReached);
    }
    Ok(())
}

/// Refuse a value for an input outside the grant's `writableInputs`. Start
/// has no base, so any value is refused; Edit, Revise and Rebase must restate
/// each fixed input exactly as `base` holds it. A grant without
/// `writableInputs` leaves every input writable.
fn validate_input_write_authority(
    action: &CompiledAction,
    authority: &ProposalAuthority,
    values: &Map<String, Value>,
    base: Option<&Map<String, Value>>,
) -> Result<(), MutationError> {
    let CompiledActionExecution::Proposal { proposal } = &action.execution else {
        return Err(MutationError::InvalidRequest);
    };
    let Some(writable) = authority
        .permission(proposal)
        .and_then(|grant| grant.writable_inputs.as_ref())
    else {
        return Ok(());
    };
    match fixed_input_changed(action, writable, values, base) {
        Some(api_name) => Err(MutationError::InvalidRequestAt(
            crate::problem_location::RequestLocation::action_input(api_name),
        )),
        None => Ok(()),
    }
}

/// Once a subject is bound, Edit, Revise and Rebase restate its input exactly:
/// answers, files and messages on the Proposal belong to one person. To name
/// someone else, cancel and file again.
fn validate_bound_subject_input(
    action: &CompiledAction,
    document: &ProposalDocument,
    values: &Map<String, Value>,
) -> Result<(), MutationError> {
    let CompiledActionExecution::Proposal { proposal } = &action.execution else {
        return Err(MutationError::InvalidRequest);
    };
    let (Some(subject), Some(_)) = (&proposal.subject, &document.header.subject_reference) else {
        return Ok(());
    };
    let Some(declared) = action.inputs.iter().find(|input| input.id == subject.input) else {
        return Err(MutationError::InvalidRequest);
    };
    if values.get(&declared.id)
        != document
            .input
            .as_ref()
            .and_then(|prior| prior.get(&declared.id))
    {
        return Err(MutationError::InvalidRequestAt(
            crate::problem_location::RequestLocation::action_input(&declared.api_name),
        ));
    }
    Ok(())
}

/// The API name of the first declared input outside `writable` whose value
/// differs from `base`. Presence is part of the handler input ABI, so an
/// explicit null differs from an absent optional input.
fn fixed_input_changed<'a>(
    action: &'a CompiledAction,
    writable: &BTreeSet<String>,
    values: &Map<String, Value>,
    base: Option<&Map<String, Value>>,
) -> Option<&'a str> {
    action
        .inputs
        .iter()
        .filter(|declared| !writable.contains(&declared.id))
        .find(|declared| values.get(&declared.id) != base.and_then(|base| base.get(&declared.id)))
        .map(|declared| declared.api_name.as_str())
}

pub(crate) fn proposal_operation_name(operation: ProposalAuthorityOperation) -> &'static str {
    match operation {
        ProposalAuthorityOperation::Start => "start",
        ProposalAuthorityOperation::Lifecycle(ProposalOperation::Get) => "get",
        ProposalAuthorityOperation::Lifecycle(ProposalOperation::List) => "list",
        ProposalAuthorityOperation::Lifecycle(ProposalOperation::Edit) => "edit",
        ProposalAuthorityOperation::Lifecycle(ProposalOperation::Add) => "add",
        ProposalAuthorityOperation::Lifecycle(ProposalOperation::Answer) => "answer",
        ProposalAuthorityOperation::Lifecycle(ProposalOperation::Submit) => "submit",
        ProposalAuthorityOperation::Lifecycle(ProposalOperation::Revise) => "revise",
        ProposalAuthorityOperation::Lifecycle(ProposalOperation::Cancel) => "cancel",
        ProposalAuthorityOperation::Lifecycle(ProposalOperation::Apply) => "apply",
        ProposalAuthorityOperation::Lifecycle(ProposalOperation::Rebase) => "rebase",
        ProposalAuthorityOperation::Lifecycle(ProposalOperation::Retry) => "retry",
        ProposalAuthorityOperation::Lifecycle(ProposalOperation::GetReviewStatus) => {
            "get-review-status"
        }
        ProposalAuthorityOperation::Lifecycle(ProposalOperation::GetReviewContext) => {
            "get-review-context"
        }
        ProposalAuthorityOperation::Lifecycle(ProposalOperation::GetTaskGrantContext) => {
            "get-task-grant-context"
        }
        ProposalAuthorityOperation::Lifecycle(ProposalOperation::GetApplicationActor) => {
            "get-application-actor"
        }
        ProposalAuthorityOperation::Lifecycle(ProposalOperation::Message) => "message",
    }
}

pub(crate) fn proposal_http_method(input: &ProposalMutationInput<'_>) -> HttpMethod {
    if input.operation == ProposalAuthorityOperation::Lifecycle(ProposalOperation::Add) {
        return HttpMethod::Post;
    }
    match &input.attachment {
        Some(attachment) if attachment.bytes.is_some() => HttpMethod::Patch,
        Some(_) => HttpMethod::Delete,
        None => HttpMethod::Post,
    }
}

fn validate_recovery_actor(
    action: &CompiledAction,
    input: &ProposalMutationInput<'_>,
) -> Result<(), MutationError> {
    if matches!(
        input.operation,
        ProposalAuthorityOperation::Lifecycle(ProposalOperation::Apply | ProposalOperation::Retry)
    ) && !input.authority.is_system()
    {
        let CompiledActionExecution::Proposal { proposal } = &action.execution else {
            return Err(MutationError::InvalidRequest);
        };
        if !crate::api::proposals::external_recovery_actor_allowed(
            &proposal.application,
            input.claims,
        ) {
            return Err(MutationError::PreconditionFailed);
        }
    }
    Ok(())
}

impl MutationTransaction {
    /// Carry a review result, newly opened ask or refused review request for
    /// one submission into the
    /// Proposal lifecycle, in the transaction that recorded it. A rejection
    /// of the current submission ends the Proposal in `rejected`; a
    /// changes-requested result leaves it submitted and revisable and records
    /// `review-returned`. A new open ask bumps the revision and records `asked`.
    /// A refused review request bumps the revision and records
    /// `review-request-refused` under the system: no review opened to decide.
    /// A mirrored ask state change or first-mirrored terminal ask bumps the
    /// revision without a lifecycle event.
    /// A review the authority ended without a decision, which BReg did not ask
    /// for, blocks the submission and records `blocked`: the caller names no
    /// result of a round BReg withdrew.
    /// Any other result, or an observation for a submission that
    /// is no longer current, changes nothing. The caller holds the Proposal's
    /// state row lock.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn record_review_change(
        &self,
        tx: &Transaction<'_>,
        registry: &CompiledRegistry,
        authority: &str,
        action_id: &str,
        proposal_id: Uuid,
        version: i64,
        status: &str,
    ) -> Result<(), MutationError> {
        let transition = match status {
            "ask-state-changed" => "ask-state-changed",
            "asked" => "asked",
            "rejected" => "rejected",
            "changes-requested" => "review-returned",
            "review-request-refused" => "review-request-refused",
            "cancelled" | "superseded" => "blocked",
            _ => return Ok(()),
        };
        let action = proposal_action(registry, action_id)?;
        let document =
            proposal_store::load_document(tx, proposal_id, proposal_store::DocumentLock::None)
                .await?;
        if document.header.state != "submitted" || document.header.submission_version != version {
            return Ok(());
        }
        let mut workflow = proposal_store::load(tx, action_id, proposal_id, false).await?;
        if matches!(
            transition,
            "rejected" | "asked" | "ask-state-changed" | "review-request-refused"
        ) {
            let previous = i64::try_from(workflow.workflow_revision().get())
                .map_err(|_| MutationError::Unavailable)?;
            // A review authority is no token caller: it is named under the
            // issuer of writes no token verified.
            let actor = self.proposal_actor(
                self.caller_issuer(None),
                &format!("review-authority:{authority}"),
            )?;
            workflow = if transition == "ask-state-changed" {
                workflow.record_ask_change(transition_context(&actor)?)
            } else if transition == "asked" {
                workflow.record_ask(transition_context(&actor)?)
            } else if transition == "review-request-refused" {
                workflow.record_review_request_refused(transition_context(&actor)?)
            } else {
                workflow.reject(transition_context(&actor)?)
            }
            .map_err(workflow_error)?
            .into_workflow();
            proposal_store::save(tx, action_id, proposal_id, previous, &workflow).await?;
        }
        if transition == "blocked" {
            let previous = i64::try_from(workflow.workflow_revision().get())
                .map_err(|_| MutationError::Unavailable)?;
            proposal_store::block_ended_review(tx, action_id, proposal_id, previous).await?;
            workflow = proposal_store::load(tx, action_id, proposal_id, false).await?;
        }
        if transition == "ask-state-changed" {
            return Ok(());
        }
        let authority_kind = if transition == "review-request-refused" {
            "system"
        } else {
            "review"
        };
        self.record_submission_event(tx, registry, action, &workflow, transition, authority_kind)
            .await
    }

    /// Tell the hooks of an Action that the application of a submission waits
    /// for staff. The caller holds the Proposal's state row lock and has just
    /// blocked the application job in this transaction.
    pub(crate) async fn record_held_application(
        &self,
        tx: &Transaction<'_>,
        registry: &CompiledRegistry,
        action_id: &str,
        proposal_id: Uuid,
    ) -> Result<(), MutationError> {
        if !proposal_store::advance_held_submission(tx, action_id, proposal_id).await? {
            return Ok(());
        }
        let action = proposal_action(registry, action_id)?;
        let workflow = proposal_store::load(tx, action_id, proposal_id, false).await?;
        self.record_submission_event(tx, registry, action, &workflow, "blocked", "system")
            .await
    }

    /// Capture one lifecycle event of a submission from its stored state.
    async fn record_submission_event(
        &self,
        tx: &Transaction<'_>,
        registry: &CompiledRegistry,
        action: &CompiledAction,
        workflow: &crate::proposal_workflow::ProposalWorkflow,
        transition: &str,
        authority_kind: &str,
    ) -> Result<(), MutationError> {
        let proposal_id = Uuid::parse_str(workflow.key().proposal_id().as_str())
            .map_err(|_| MutationError::Unavailable)?;
        let document =
            proposal_store::load_document(tx, proposal_id, proposal_store::DocumentLock::None)
                .await?;
        let reference = format!("/v1/proposals/{proposal_id}");
        let event_source = self.event_source();
        crate::proposal_events::insert_proposal_lifecycle_event(
            tx,
            registry,
            Some(action),
            self.event_destinations.as_deref(),
            crate::proposal_events::ProposalLifecycleEvent {
                action_id: &action.id,
                action_revision: &document.action_revision,
                proposal_id,
                version: workflow.current_version().get(),
                revision: workflow.workflow_revision().get(),
                from_state: "submitted",
                state: workflow.state().as_storage(),
                transition,
                message_from: None,
                effect_digest: workflow
                    .current_proposal()
                    .map(|proposal| proposal.effect_digest().as_str()),
                from_blocked_reason: None,
                authority_kind,
                system_grant_revision: None,
                turn: current_turn(tx, &document, workflow.current_proposal()).await?,
                reference: &reference,
                package_revision: &self.expected.activation_id,
                schema_fingerprint: &self.expected.schema_fingerprint,
                source: &event_source,
            },
        )
        .await?;
        Ok(())
    }

    pub(crate) async fn read_proposal_attachment(
        &self,
        attachment: &crate::attachment_store::StoredAttachment,
    ) -> Result<Vec<u8>, MutationError> {
        if attachment.backend_id != self.attachment_storage.binding_digest() {
            return Err(MutationError::Unavailable);
        }
        match &self.attachment_storage {
            crate::attachment_storage::AttachmentStorage::Database => {
                attachment.content.clone().ok_or(MutationError::Unavailable)
            }
            crate::attachment_storage::AttachmentStorage::S3(store) => store
                .get(&attachment.metadata.sha256, attachment.metadata.byte_size)
                .await
                .map_err(|_| MutationError::Unavailable),
        }
    }

    /// Commit staging before the configured primitive writes external bytes.
    /// Admission and exact replay are rechecked in the effect transaction.
    pub(crate) async fn stage_proposal_attachment(
        &self,
        client: &mut Client,
        registry: &CompiledRegistry,
        input: &ProposalMutationInput<'_>,
        deadline: tokio::time::Instant,
    ) -> Result<(), MutationError> {
        if matches!(
            &self.attachment_storage,
            crate::attachment_storage::AttachmentStorage::Database
        ) {
            return Ok(());
        }
        let Some(attachment) = &input.attachment else {
            return Ok(());
        };
        let Some(bytes) = &attachment.bytes else {
            return Ok(());
        };
        let adding =
            input.operation == ProposalAuthorityOperation::Lifecycle(ProposalOperation::Add);
        if !adding
            && input.operation != ProposalAuthorityOperation::Lifecycle(ProposalOperation::Edit)
        {
            return Err(MutationError::InvalidRequest);
        }
        let action = proposal_action(registry, input.action_id)?;
        validate_attachment_authority(action, input.authority, attachment)?;
        let id = input.proposal_id.ok_or(MutationError::InvalidRequest)?;
        let mut guarded = self
            .begin_proposal_transaction(client, input.authority)
            .await?;
        guarded
            .set_statement_budget(deadline.saturating_duration_since(tokio::time::Instant::now()))
            .await
            .map_err(|_| MutationError::Unavailable)?;
        let document = proposal_store::load_document(
            guarded.transaction(),
            id,
            proposal_store::DocumentLock::Update,
        )
        .await?;
        self.authorize_proposal_document_guarded(
            &mut guarded,
            registry,
            &document,
            input.authority,
        )
        .await
        .map_err(|error| proposal_mutation_target_error(input.operation, error))?;
        let tx = guarded.transaction();
        let (binding, _) = self
            .proposal_document_binding(tx, registry, input, Some(&document))
            .await?;
        if lock_and_load(tx, &binding).await?.is_none() {
            // A rejection is final, so an upload answers it before any
            // precondition, as the stored-in-database path does.
            if document.header.state == "rejected" {
                return Err(MutationError::ProposalRejected);
            }
            if document.header.state != if adding { "submitted" } else { "draft" }
                || document.blocked_reason.is_some()
                || document.header.current_proposal_erased
                || document.current_action_revision() != action.definition_revision
                || input.expected_etag
                    != Some(self.proposal_etag(&document, input.authority)?.as_str())
            {
                return Err(MutationError::PreconditionFailed);
            }
            if adding {
                let workflow = proposal_store::load(tx, &action.id, id, false).await?;
                ensure_additions_open(tx, &document, &workflow).await?;
                check_addition_count(tx, action, &document).await?;
            }
            check_current_proposal_grant(input.authority)?;
            crate::attachment_store::stage_external(
                tx,
                &crate::attachment_store::content_hash(bytes),
                bytes.len() as u64,
                &self.attachment_storage.binding_digest(),
                &self.attachment_verification.binding_digest(),
            )
            .await?;
        }
        guarded
            .commit()
            .await
            .map_err(|_| MutationError::Unavailable)
    }
    pub(crate) async fn verify_proposal_attachment_binding(
        &self,
        tx: &Transaction<'_>,
    ) -> Result<(), MutationError> {
        crate::attachment_store::verify_backend_binding(
            tx,
            &self.attachment_storage.binding_digest(),
            &self.attachment_verification.binding_digest(),
        )
        .await
    }
    pub(crate) async fn begin_proposal_read_audit(
        &self,
        authority: &ProposalAuthority,
        method: HttpMethod,
        correlation: &RequestCorrelation,
    ) -> Result<AuditRequest, MutationError> {
        let operation_id = format!(
            "proposals.{}.{}",
            authority.common.action_id(),
            proposal_operation_name(authority.operation)
        );
        Ok(crate::audit::begin_proposal_pre_io_audit(
            &self.audit,
            &self.expected,
            &authority.common,
            crate::audit::PreIoAudit {
                kind: PreIoAuditKind::Attempt,
                method,
                operation_id: &operation_id,
                target_record: None,
                refusal_reason: None,
                correlation,
            },
        )
        .await?)
    }

    pub(crate) async fn finish_proposal_read_audit(
        &self,
        authority: &ProposalAuthority,
        method: HttpMethod,
        document: Option<&ProposalDocument>,
        count: usize,
        field_set_reference: Option<&'static str>,
        correlation: &RequestCorrelation,
    ) -> Result<(), MutationError> {
        self.finish_proposal_read_audit_detail(
            authority,
            method,
            document,
            count,
            ProposalReadDisclosure {
                field_set_reference,
                ..Default::default()
            },
            correlation,
        )
        .await
    }

    pub(crate) async fn finish_proposal_read_audit_detail(
        &self,
        authority: &ProposalAuthority,
        method: HttpMethod,
        document: Option<&ProposalDocument>,
        count: usize,
        disclosure: ProposalReadDisclosure,
        correlation: &RequestCorrelation,
    ) -> Result<(), MutationError> {
        let reference = document
            .map(|document| {
                record_reference(
                    self.audit.profile(),
                    &self.expected.database_id,
                    &document.proposal_id.to_string(),
                )
            })
            .transpose()?;
        let entry = crate::audit::terminal_entry(
            self.audit.profile(),
            TerminalAudit {
                context: authority.common.audit_context().cloned(),
                outcome: if count == 0 {
                    TerminalAuditOutcome::Empty
                } else {
                    TerminalAuditOutcome::Returned
                },
                method,
                operation_id: format!(
                    "proposals.{}.{}",
                    authority.common.action_id(),
                    proposal_operation_name(authority.operation)
                ),
                entity_id: None,
                action_id: Some(authority.common.action_id().to_owned()),
                package_revision: self.expected.activation_id.clone(),
                selected_access_profile: authority.common.access_profile().to_owned(),
                purpose_present: authority.common.purpose().is_some(),
                principal_reference: Some(self.proposal_actor_of(&authority.common)?),
                record_reference: reference,
                record_revision: document.map(|document| document.header.workflow_revision),
                result_count: Some(count),
                // Optional review disclosures use fixed markers; their
                // released values never reach the journal.
                field_set_reference: disclosure.field_set_reference.map(str::to_owned),
                acting_for: authority.common.acting_for(),
                memberships: Vec::new(),
                hierarchy_move: None,
                correlation: correlation.clone(),
            },
        )?;
        let entry = disclosure.annotate(entry, correlation);
        let entry = match authority.party {
            Some(party) => {
                let mut record = entry.record().clone();
                record["partyRole"] = json!(party);
                registry_platform_audit::AuditEntry::response(
                    crate::audit::AUDIT_SCHEMA,
                    correlation.request_id().to_string(),
                    record,
                )
            }
            None => entry,
        };
        self.audit
            .append(entry)
            .await
            .map_err(|_| MutationError::Unavailable)?;
        check_current_proposal_grant(authority)
    }

    pub(crate) async fn begin_proposal_audit(
        &self,
        input: &ProposalMutationInput<'_>,
    ) -> Result<AuditRequest, MutationError> {
        let operation_id = format!(
            "proposals.{}.{}",
            input.action_id,
            proposal_operation_name(input.operation)
        );
        Ok(crate::audit::begin_proposal_pre_io_audit(
            &self.audit,
            &self.expected,
            &input.authority.common,
            crate::audit::PreIoAudit {
                kind: PreIoAuditKind::Attempt,
                method: proposal_http_method(input),
                operation_id: &operation_id,
                target_record: None,
                refusal_reason: None,
                correlation: input.correlation,
            },
        )
        .await?)
    }

    pub(crate) async fn record_proposal_refusal(
        &self,
        authority: &ProposalAuthority,
        method: HttpMethod,
        correlation: &RequestCorrelation,
    ) -> Result<(), MutationError> {
        self.record_proposal_mutation_refusal(authority, method, correlation, None)
            .await
    }

    pub(crate) async fn record_proposal_mutation_refusal(
        &self,
        authority: &ProposalAuthority,
        method: HttpMethod,
        correlation: &RequestCorrelation,
        error: Option<&MutationError>,
    ) -> Result<(), MutationError> {
        let operation_id = format!(
            "proposals.{}.{}",
            authority.common.action_id(),
            proposal_operation_name(authority.operation)
        );
        crate::audit::record_proposal_pre_io_audit(
            &self.audit,
            &self.expected,
            &authority.common,
            crate::audit::PreIoAudit {
                kind: PreIoAuditKind::Refusal,
                method,
                operation_id: &operation_id,
                target_record: None,
                refusal_reason: error.and_then(MutationError::evidence_refusal_reason),
                correlation,
            },
        )
        .await?;
        Ok(())
    }

    fn proposal_binding(
        &self,
        registry: &CompiledRegistry,
        input: &ProposalMutationInput<'_>,
        stored_action_revision: Option<&str>,
    ) -> Result<crate::idempotency::ResolvedIdempotencyBinding, MutationError> {
        let action = proposal_action(registry, input.action_id)?;
        if input.authority.common.action_id() != action.id
            || input.operation != input.authority.operation
        {
            return Err(MutationError::InvalidRequest);
        }
        let mut route = match input.proposal_id {
            None => action.route.clone(),
            Some(id) => format!(
                "/v1/proposals/{id}/{}",
                proposal_operation_name(input.operation)
            ),
        };
        if let Some(answer) = &input.answer {
            route = format!(
                "/v1/proposals/{}/asks/{}/answer",
                input.proposal_id.ok_or(MutationError::InvalidRequest)?,
                answer.ask_id
            );
        }
        if input.message.is_some() {
            route = format!(
                "/v1/proposals/{}/messages",
                input.proposal_id.ok_or(MutationError::InvalidRequest)?
            );
        }
        let method = if let Some(attachment) = &input.attachment {
            route = format!(
                "/v1/proposals/{}/{}/{}",
                input.proposal_id.ok_or(MutationError::InvalidRequest)?,
                if input.operation == ProposalAuthorityOperation::Lifecycle(ProposalOperation::Add)
                {
                    "additions"
                } else {
                    "attachments"
                },
                attachment.slot_id
            );
            if input.operation == ProposalAuthorityOperation::Lifecycle(ProposalOperation::Add) {
                HttpMethod::Post
            } else if attachment.bytes.is_some() {
                HttpMethod::Patch
            } else {
                HttpMethod::Delete
            }
        } else {
            HttpMethod::Post
        };
        let CompiledActionExecution::Proposal { proposal: policy } = &action.execution else {
            return Err(MutationError::InvalidRequest);
        };
        let response_contract=input.authority.permission(policy)
            .map(|permission|{
                let mut contract=json!({"operations":permission.operations,
                    "readableAttachments":permission.readable_attachments,"writableAttachments":permission.writable_attachments});
                // Bound only when declared, so existing grants keep their request digests.
                if let Some(writable_inputs)=&permission.writable_inputs {
                    contract["writableInputs"]=json!(writable_inputs);
                }
                // A receipt holds the inputs a Get served, so narrowing them refuses the old key
                // instead of replaying a withheld value. Bound only when non-empty, as above.
                if !permission.readable_inputs.is_empty() {
                    contract["readableInputs"]=json!(permission.readable_inputs);
                }
                if input.message.is_some() && permission.operations.contains(&ProposalOperation::GetReviewContext)
                    && !permission.operations.contains(&ProposalOperation::Get)
                {
                    contract["readableContextFields"] = json!(permission.readable_context_fields);
                }
                for (key, forms) in [
                    ("readableForms", &permission.readable_forms),
                    ("writableForms", &permission.writable_forms),
                ] {
                    if !forms.is_empty() {
                        contract[key] = json!(forms.iter().filter_map(|id| {
                            policy.additional_forms.get(id).map(|form| {
                                (id, crate::artifacts::additional_form_contract(&action.id, id, &form.inputs))
                            })
                        }).collect::<BTreeMap<_, _>>());
                    }
                }
                contract
            });
        let mut canonical_request = json!({
            "proposalId":input.proposal_id,"operation":proposal_operation_name(input.operation),
            "ifMatch":input.expected_etag,"input":input.input,"submissionVersion":input.submission_version,
            "effectDigest":input.effect_digest,"reason":input.reason,
            "responseContract":response_contract,
            "attachment":input.attachment.as_ref().map(|attachment|json!({"slot":attachment.slot_id,
                "contentType":attachment.content_type,"sha256":attachment.sha256(),
                "byteSize":attachment.bytes.as_ref().map(Vec::len)})),
        });
        if let Some((digest, size)) = input.receipt.as_ref().and_then(|r| r.binary.as_ref()) {
            canonical_request["attachment"]["sha256"] = json!(digest);
            canonical_request["attachment"]["byteSize"] = json!(size);
        }
        // Bound only when stated, so every other upload keeps its request digest.
        if let Some(document_type) = input
            .attachment
            .as_ref()
            .and_then(|attachment| attachment.document_type.as_ref())
        {
            canonical_request["attachment"]["documentType"] = json!(document_type);
        }
        if let Some(form) = &input.form {
            route = format!(
                "/v1/proposals/{}/additional-forms/{}",
                input.proposal_id.ok_or(MutationError::InvalidRequest)?,
                form.id
            );
            canonical_request["form"] = json!({"id":form.id,"input":form.values});
        }
        if let Some(answer) = &input.answer {
            canonical_request["answer"] = json!(answer);
        }
        if let Some(message) = &input.message {
            canonical_request["message"] = json!(message);
        }
        let digest = Sha256::digest(
            canonicalize_json(&canonical_request).map_err(|_| MutationError::InvalidRequest)?,
        )
        .into();
        Ok(resolve_action_binding(
            self.audit.profile(),
            &self.idempotency,
            &ActionIdempotencyBinding {
                key: input.idempotency_key,
                context: &input.authority.common,
                method,
                route: &route,
                // Unrelated activations do not change this Action's exact meaning.
                package_revision: stored_action_revision.unwrap_or(&action.definition_revision),
                action_contract_fingerprint: stored_action_revision
                    .unwrap_or(&action.definition_revision),
                target_authority: &input.authority.targets,
                result_effects: input.authority.common.result_effects(),
                canonical_request_digest: digest,
                answer_digest: None,
            },
        )?)
    }

    /// The keyed, database-scoped reference audit events carry for the
    /// caller `principal` verified by `issuer`.
    pub(crate) fn proposal_actor(
        &self,
        issuer: &str,
        principal: &str,
    ) -> Result<String, MutationError> {
        let bytes = canonicalize_json(&json!({"issuer":issuer,"principal":principal}))
            .map_err(|_| MutationError::Unavailable)?;
        self.audit
            .profile()
            .key_hasher()
            .audit_reference_hash(
                "breg-proposal-actor-v1",
                &self.expected.database_id,
                std::str::from_utf8(&bytes).map_err(|_| MutationError::Unavailable)?,
            )
            .map_err(|_| MutationError::Unavailable)
    }

    /// Internal ownership admission survives audit-key rotation. Audit events
    /// continue to use the separately keyed, database-scoped actor reference.
    ///
    /// Never project this value in a response, event, export or log. It is
    /// an unkeyed hash of the database, issuer and subject, so anyone who
    /// knows the first two can confirm a subject by hashing guesses, and
    /// subject spaces such as national identifiers are small enough to
    /// enumerate. A projected owner commitment needs its own keyed derivation.
    pub(crate) fn proposal_owner_reference(&self, issuer: &str, principal: &str) -> String {
        crate::idempotency::sha256_reference(
            "breg-proposal-owner-v1",
            &[&self.expected.database_id, issuer, principal],
        )
    }

    /// The internal reference a bound subject is stored and matched under.
    ///
    /// Never project this value in a response, event, export or log. Like
    /// the owner reference it is an unkeyed hash, and person identifiers are
    /// often a small enough space to enumerate. No issuer takes part: the
    /// stored value comes from the register, not from a token.
    pub(crate) fn proposal_subject_reference(&self, value: &str) -> String {
        crate::idempotency::sha256_reference(
            "breg-proposal-subject-reference-v1",
            &[&self.expected.database_id, value],
        )
    }

    /// The keyed, database-scoped pseudonym audit records for a bound subject.
    pub(crate) fn proposal_subject_pseudonym(&self, value: &str) -> Result<String, MutationError> {
        self.audit
            .profile()
            .key_hasher()
            .audit_reference_hash(
                "breg-proposal-subject-v1",
                &self.expected.database_id,
                value,
            )
            .map_err(|_| MutationError::Unavailable)
    }

    /// Whether `principal` is the subject bound as `subject_reference`. Only
    /// a person acting for themselves is ever matched: `person` carries the
    /// admission's human test.
    pub(crate) fn proposal_subject_matches(
        &self,
        subject_reference: Option<&str>,
        principal: &str,
        person: bool,
    ) -> bool {
        person
            && subject_reference
                .is_some_and(|stored| stored == self.proposal_subject_reference(principal))
    }

    /// The entry of the caller's profile that governs them on `document`.
    pub(crate) fn party_selection(
        &self,
        document: &ProposalDocument,
        authority: &ProposalAuthority,
    ) -> crate::api::proposals::PartySelection {
        crate::api::proposals::PartySelection::Proposal {
            owner: document.header.owner_reference == self.proposal_owner_of(&authority.common),
            subject: self.proposal_subject_matches(
                document.header.subject_reference.as_deref(),
                authority.common.principal(),
                authority.person,
            ),
        }
    }

    /// The owner reference of the caller `authority` names.
    /// A statement binds the owner to the client's profile and stated actor.
    /// The recorded party is checked separately by `proposal_party_mismatch`.
    pub(crate) fn proposal_owner_of(&self, authority: &ActionClaimContext) -> String {
        let issuer = self.caller_issuer(authority.caller_issuer());
        let Some(actor) = authority
            .party_binding()
            .and_then(|binding| binding.stated_actor())
        else {
            return self.proposal_owner_reference(issuer, authority.principal());
        };
        crate::idempotency::sha256_reference(
            "breg-proposal-stated-owner-v1",
            &[
                &self.expected.database_id,
                issuer,
                authority.principal(),
                authority.access_profile(),
                actor,
            ],
        )
    }

    /// The actor reference of the caller `authority` names.
    pub(crate) fn proposal_actor_of(
        &self,
        authority: &ActionClaimContext,
    ) -> Result<String, MutationError> {
        self.proposal_actor(
            self.caller_issuer(authority.caller_issuer()),
            authority.principal(),
        )
    }

    /// The keyed reference of the actor a `Registry-Acting-For` statement
    /// names, absent when the request states none. A file records it beside
    /// [`Self::proposal_actor_of`] so a service client stating one person is
    /// never treated as having attached another person's file.
    pub(crate) fn proposal_stated_actor_of(
        &self,
        authority: &ActionClaimContext,
    ) -> Result<Option<String>, MutationError> {
        authority
            .party_binding()
            .and_then(crate::idempotency::PartyBinding::stated_actor)
            .map(|actor| {
                self.audit
                    .profile()
                    .key_hasher()
                    .audit_reference_hash(
                        "breg-proposal-stated-actor-v1",
                        &self.expected.database_id,
                        actor,
                    )
                    .map_err(|_| MutationError::Unavailable)
            })
            .transpose()
    }

    /// Whether the caller attached this file themselves: the same actor and
    /// the same stated actor, both absent counting as equal. An erased file
    /// has no actor and is never the caller's own.
    pub(crate) async fn proposal_file_is_own(
        &self,
        tx: &Transaction<'_>,
        document: &ProposalDocument,
        slot: &str,
        addition: Option<Uuid>,
        authority: &ProposalAuthority,
    ) -> Result<bool, MutationError> {
        let Some((actor, stated)) = crate::attachment_store::uploader(
            tx,
            &document.action_id,
            document.proposal_id,
            document.header.submission_version,
            slot,
            addition,
        )
        .await?
        else {
            return Ok(false);
        };
        Ok(actor == self.proposal_actor_of(&authority.common)?
            && stated == self.proposal_stated_actor_of(&authority.common)?)
    }

    async fn proposal_document_binding(
        &self,
        tx: &Transaction<'_>,
        registry: &CompiledRegistry,
        input: &ProposalMutationInput<'_>,
        document: Option<&ProposalDocument>,
    ) -> Result<(crate::idempotency::ResolvedIdempotencyBinding, String), MutationError> {
        let action = proposal_action(registry, input.action_id)?;
        let revision = document
            .map(|document| document.action_revision.as_str())
            .unwrap_or(&action.definition_revision);
        let initial = self.proposal_binding(registry, input, Some(revision))?;
        let Some(document) = document else {
            return Ok((initial, revision.to_owned()));
        };
        let rows=tx.query("SELECT DISTINCT action_revision FROM registry_internal.registry_proposal_idempotency_links
            WHERE key_reference=$1 AND action_id=$2 AND proposal_id=$3",
            &[&initial.key_reference,&document.action_id,&document.proposal_id]).await.map_err(map_database_error)?;
        if rows.len() > 1 {
            return Err(MutationError::Unavailable);
        }
        let revision = rows
            .first()
            .map(|row| row.get::<_, String>(0))
            .unwrap_or_else(|| revision.to_owned());
        Ok((
            self.proposal_binding(registry, input, Some(&revision))?,
            revision,
        ))
    }

    /// Open a Proposal transaction and, when `Registry-Acting-For` is set on
    /// `authority`, verify upfront that the caller holds an active, in-window
    /// membership for that party under every target membership source.
    pub(crate) async fn begin_proposal_transaction<'a>(
        &self,
        client: &'a mut Client,
        authority: &ProposalAuthority,
    ) -> Result<crate::postgres::GuardedTransaction<'a>, MutationError> {
        let mut guarded = begin_proposal_transaction(
            client,
            self.lock_key,
            self.lock_timeout,
            &self.expected,
            authority,
        )
        .await
        .map_err(|_| MutationError::Unavailable)?;
        if let Some(party) = authority.common.acting_for() {
            let (kind, profile) = authority.policy_role();
            guarded
                .switch_policy_role(kind, profile)
                .await
                .map_err(|_| MutationError::Unavailable)?;
            let held = super::membership::verify_target_acting_for_held(
                guarded.transaction(),
                authority.common.access_profile(),
                authority.target_memberships(),
                party,
            )
            .await;
            guarded
                .leave_policy_role(held, MutationError::Unavailable)
                .await?;
        }
        Ok(guarded)
    }

    pub(crate) fn proposal_etag(
        &self,
        document: &ProposalDocument,
        authority: &ProposalAuthority,
    ) -> Result<String, MutationError> {
        self.proposal_etag_at(
            document,
            authority,
            &document.action_revision,
            document.header.workflow_revision,
            document.header.submission_version,
        )
    }

    fn proposal_etag_at(
        &self,
        document: &ProposalDocument,
        authority: &ProposalAuthority,
        action_revision: &str,
        revision: i64,
        version: i64,
    ) -> Result<String, MutationError> {
        let mut payload = json!({"action":document.action_id,"actionRevision":action_revision,
            "proposal":document.proposal_id,"version":version,
            "revision":revision,"profile":authority.common.access_profile(),
            "principal":authority.common.principal(),"purpose":authority.common.purpose(),
            "targets":authority.targets.iter().map(|(entity,boundaries)|json!({"entity":entity,
                "boundaries":boundaries.iter().map(|b|json!({"field":b.field(),"operator":b.operator().as_str(),"values":b.values()})).collect::<Vec<_>>()
            })).collect::<Vec<_>>()});
        if let Some(issuer) = authority.common.caller_issuer() {
            payload["callerIssuer"] = json!(issuer);
        }
        if let Some(party) = authority.common.acting_for() {
            payload["actingFor"] = json!(party.to_string());
        }
        let canonical = canonicalize_json(&payload).map_err(|_| MutationError::Unavailable)?;
        let digest = self
            .audit
            .profile()
            .key_hasher()
            .audit_reference_hash(
                "breg-proposal-etag-v1",
                action_revision,
                std::str::from_utf8(&canonical).map_err(|_| MutationError::Unavailable)?,
            )
            .map_err(|_| MutationError::Unavailable)?;
        Ok(format!("\"breg-proposal-{digest}\""))
    }

    pub(crate) async fn authorize_proposal_document_guarded(
        &self,
        guarded: &mut crate::postgres::GuardedTransaction<'_>,
        registry: &CompiledRegistry,
        document: &ProposalDocument,
        authority: &ProposalAuthority,
    ) -> Result<(), MutationError> {
        self.check_proposal_document_guarded(guarded, registry, document, authority, true)
            .await
    }

    pub(crate) async fn check_proposal_visibility_guarded(
        &self,
        guarded: &mut crate::postgres::GuardedTransaction<'_>,
        registry: &CompiledRegistry,
        document: &ProposalDocument,
        authority: &ProposalAuthority,
    ) -> Result<(), MutationError> {
        self.check_proposal_document_guarded(guarded, registry, document, authority, false)
            .await
    }

    async fn check_proposal_document_guarded(
        &self,
        guarded: &mut crate::postgres::GuardedTransaction<'_>,
        registry: &CompiledRegistry,
        document: &ProposalDocument,
        authority: &ProposalAuthority,
        lock_targets: bool,
    ) -> Result<(), MutationError> {
        if let Some(check) = proposal_document_refusal(
            &document.action_id,
            authority.common.action_id(),
            authority.proposal_scope.as_ref(),
            document.proposal_id,
            authority.party,
            &document.header.owner_reference,
            || self.proposal_owner_of(&authority.common),
            || {
                self.proposal_subject_matches(
                    document.header.subject_reference.as_deref(),
                    authority.common.principal(),
                    authority.person,
                )
            },
        ) {
            return Err(MutationError::AuthorizationRefused(check));
        }
        let mismatch = proposal_party_mismatch(document, authority);
        if let Some(error @ MutationError::AuthorizationRefused(_)) = mismatch {
            return Err(error);
        }
        let targets = self
            .check_proposal_targets_guarded(guarded, registry, document, authority, lock_targets)
            .await;
        if let Some(error) = mismatch {
            return match targets {
                Ok(()) => Err(error),
                Err(
                    MutationError::PreconditionFailed | MutationError::MembershipPreconditionFailed,
                ) => Err(MutationError::AuthorizationRefused(
                    registry_platform_authcommon::FailedCheck::Visibility,
                )),
                Err(error) => Err(error),
            };
        }
        targets
    }

    async fn check_proposal_targets_guarded(
        &self,
        guarded: &mut crate::postgres::GuardedTransaction<'_>,
        registry: &CompiledRegistry,
        document: &ProposalDocument,
        authority: &ProposalAuthority,
        lock_targets: bool,
    ) -> Result<(), MutationError> {
        let action = proposal_action(registry, &document.action_id)?;
        let (policy_kind, policy_profile) = authority.policy_role();
        for (entity_id, id) in &document.input_targets {
            let entity = registry
                .entities()
                .get(entity_id)
                .ok_or(MutationError::PreconditionFailed)?;
            let (phase, revision, digest) = if authority.is_system() {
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
                let preconditions = frozen.application_preconditions()?;
                let revision = frozen
                    .effects()
                    .iter()
                    .filter(|effect| effect.target().entity_id().as_str() == entity_id)
                    .find(|effect| {
                        effect
                            .target()
                            .existing_record_id()
                            .is_some_and(|record| record.as_str() == id.to_string())
                    })
                    .and_then(|effect| {
                        effect
                            .target()
                            .base_revision()
                            .map(|revision| revision.get())
                    })
                    .or_else(|| {
                        preconditions.and_then(|guards| {
                            guards
                                .targets
                                .iter()
                                .find(|target| {
                                    target.entity_id == *entity_id
                                        && target.record_id.as_str() == id.to_string()
                                })
                                .map(|target| target.expected_revision)
                        })
                    });
                (
                    ProposalTargetPhase::Application,
                    revision,
                    authority.frozen_digest(),
                )
            } else {
                (ProposalTargetPhase::Inspection, None, None)
            };
            authority
                .install_target(
                    guarded.transaction(),
                    registry,
                    document.proposal_id,
                    u32::try_from(document.header.submission_version)
                        .map_err(|_| MutationError::Unavailable)?,
                    phase,
                    entity_id,
                    *id,
                    Operation::Get,
                    &proposal_read_fields(action, &entity.id),
                    revision,
                    digest,
                )
                .await
                .map_err(target_install_error)?;
            // Cancel writes no target, so it checks the caller's current row
            // boundaries without a row lock, which would need a write
            // privilege on a Record type no Action may write any more. The
            // Proposal's own row lock serializes it with Apply.
            let lock = lock_targets
                && !matches!(
                    authority.operation,
                    ProposalAuthorityOperation::Lifecycle(
                        ProposalOperation::Get
                            | ProposalOperation::Cancel
                            | ProposalOperation::List
                            | ProposalOperation::GetReviewContext
                            | ProposalOperation::GetTaskGrantContext
                            | ProposalOperation::GetReviewStatus
                            | ProposalOperation::GetApplicationActor
                    )
                );
            load_admitted_proposal_row(guarded, authority, entity, *id, lock).await?;
        }
        if document.header.state == "submitted" && !document.header.current_proposal_erased {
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
            let expected = frozen
                .input_targets()
                .iter()
                .map(|target| {
                    Ok((
                        target.record_type.clone(),
                        Uuid::parse_str(target.record_id.as_str())
                            .map_err(|_| MutationError::PreconditionFailed)?,
                    ))
                })
                .collect::<Result<Vec<_>, MutationError>>()?;
            if expected != document.input_targets
                || document.input.as_ref() != Some(frozen.inputs())
            {
                return Err(MutationError::PreconditionFailed);
            }
            let targets = proposal_store::load_targets(
                guarded.transaction(),
                &document.action_id,
                document.proposal_id,
                document.header.submission_version,
            )
            .await?;
            for target in targets
                .iter()
                .filter(|target| target.operation == Operation::Create)
            {
                let entity = registry
                    .entities()
                    .get(&target.entity_id)
                    .ok_or(MutationError::PreconditionFailed)?;
                guarded
                    .switch_policy_role(policy_kind, policy_profile)
                    .await
                    .map_err(|_| MutationError::Unavailable)?;
                let admitted = require_proposal_target_snapshot(
                    guarded.transaction(),
                    authority,
                    entity,
                    target.record_id,
                    &target.after,
                )
                .await;
                guarded
                    .leave_policy_role(admitted, MutationError::Unavailable)
                    .await?;
            }
        }
        if document.header.state == "applied" {
            // Every record the application wrote bounds the read. History
            // erasure removes the result link to a revision it erases, so the
            // frozen targets name the records whose link is gone.
            let rows=guarded.transaction().query("SELECT target_entity_id,target_record_id FROM registry_internal.registry_proposal_targets
                WHERE action_id=$1 AND proposal_id=$2 AND submission_version=$3
                UNION SELECT target_entity_id,target_record_id FROM registry_internal.registry_proposal_results
                WHERE action_id=$1 AND proposal_id=$2 AND submission_version=$3 ORDER BY 1,2",
                &[&document.action_id,&document.proposal_id,&document.header.submission_version])
                .await.map_err(map_database_error)?;
            for row in rows {
                let entity_id: String = row.get(0);
                let id: Uuid = row.get(1);
                let entity = registry
                    .entities()
                    .get(&entity_id)
                    .ok_or(MutationError::PreconditionFailed)?;
                authority
                    .install_target(
                        guarded.transaction(),
                        registry,
                        document.proposal_id,
                        u32::try_from(document.header.submission_version)
                            .map_err(|_| MutationError::Unavailable)?,
                        ProposalTargetPhase::Inspection,
                        &entity_id,
                        id,
                        Operation::Get,
                        &BTreeSet::new(),
                        None,
                        None,
                    )
                    .await
                    .map_err(target_install_error)?;
                load_admitted_proposal_row(guarded, authority, entity, id, false).await?;
            }
        }
        Ok(())
    }

    pub(crate) async fn preflight_proposal_apply(
        &self,
        client: &mut Client,
        registry: &CompiledRegistry,
        input: &ProposalMutationInput<'_>,
    ) -> Result<ProposalApplyPreflight, MutationError> {
        let action = proposal_action(registry, input.action_id)?;
        validate_recovery_actor(action, input)?;
        let id = input.proposal_id.ok_or(MutationError::InvalidRequest)?;
        let mut guarded = self
            .begin_proposal_transaction(client, input.authority)
            .await?;
        // Message receipt checks and erasure serialize on the Proposal state
        // row. Take that lock before looking up a possible Apply receipt.
        let lock = if thread_of(action).is_some() {
            proposal_store::DocumentLock::Share
        } else {
            proposal_store::DocumentLock::None
        };
        let document = proposal_store::load_document(guarded.transaction(), id, lock).await?;
        self.check_proposal_document_guarded(
            &mut guarded,
            registry,
            &document,
            input.authority,
            !input.authority.locks_membership(),
        )
        .await?;
        let tx = guarded.transaction();
        let (binding, _) = self
            .proposal_document_binding(tx, registry, input, Some(&document))
            .await?;
        if let Some(stored) = lock_and_load(tx, &binding).await? {
            if !matches!(stored.metadata, StoredResultMetadata::Proposal { .. }) {
                return Err(MutationError::IdempotencyConflict);
            }
            let disclosure = self
                .replay_proposal_disclosure(
                    &mut guarded,
                    registry,
                    action,
                    &document,
                    input,
                    &stored,
                )
                .await?;
            let entry = self.proposal_terminal(
                input,
                &binding,
                &document,
                TerminalAuditOutcome::Replayed,
                0,
                &[],
                disclosure,
                None,
                None,
                Vec::new(),
                None,
            )?;
            check_current_proposal_grant(input.authority)?;
            guarded
                .commit()
                .await
                .map_err(|_| MutationError::Unavailable)?;
            self.audit
                .append(entry)
                .await
                .map_err(|_| MutationError::Unavailable)?;
            check_current_proposal_grant(input.authority)?;
            return Ok(ProposalApplyPreflight::Receipt(MutationOutcome {
                response: stored.response,
                replayed: true,
            }));
        }
        let action = proposal_action(registry, input.action_id)?;
        if document.header.state == "rejected" {
            return Err(MutationError::ProposalRejected);
        }
        if document.header.state == "submitted" {
            replay_party_refusal(&document, &binding)?;
        }
        if document.header.state != "submitted" {
            return Err(MutationError::PreconditionFailed);
        }
        let workflow = proposal_store::load(tx, &document.action_id, id, false).await?;
        let proposal = workflow
            .current_proposal()
            .ok_or(MutationError::PreconditionFailed)?;
        // Before the admission checks, which would answer a generic refusal.
        let preconditions = proposal.application_preconditions()?;
        let admission = crate::proposal_retention::submission_admission(
            tx,
            &self.expected,
            action,
            id,
            proposal,
        )
        .await?;
        if admission.is_none() {
            return Err(MutationError::PreconditionFailed);
        }
        verify_apply_binding(input, proposal)?;
        let task_authority = proposal_store::load_task_authority(
            tx,
            &document.action_id,
            id,
            document.header.submission_version,
        )
        .await?;
        if !input.authority.is_system()
            && !crate::api::proposals::external_recovery_actor_allowed(
                proposal.application_policy(),
                input.claims,
            )
        {
            return Err(MutationError::PreconditionFailed);
        }
        let accepted = match proposal.review_requirement() {
            CompiledProposalReview::None => None,
            CompiledProposalReview::Required {
                authority, policy, ..
            } => {
                let (stored_authority, accepted) = crate::review_store::load_accepted_binding(
                    tx,
                    &document.action_id,
                    id,
                    document.header.submission_version,
                    proposal.effect_digest().as_str(),
                )
                .await?;
                if *authority != stored_authority || !policy.matches(&accepted.policy) {
                    return Err(MutationError::PreconditionFailed);
                }
                let result = tx
                    .query_opt(
                        "SELECT result_id FROM registry_internal.registry_proposal_review_results
                    WHERE action_id=$1 AND proposal_id=$2 AND submission_version=$3",
                        &[
                            &document.action_id,
                            &id,
                            &document.header.submission_version,
                        ],
                    )
                    .await
                    .map_err(map_database_error)?;
                Some((stored_authority, accepted, result.map(|row| row.get(0))))
            }
        };
        guarded
            .commit()
            .await
            .map_err(|_| MutationError::Unavailable)?;
        let evidence = if let Some(guards) = preconditions {
            let records = guards
                .targets
                .iter()
                .map(|target| {
                    (
                        target.id.clone(),
                        target.values.clone().into_iter().collect(),
                    )
                })
                .collect();
            admitted_evidence_guards(action, Some(guards), admission).and_then(|rules| {
                crate::commit_evidence::requests(&rules, proposal.inputs(), &records)
            })
        } else {
            Ok(vec![])
        };
        Ok(ProposalApplyPreflight::Continue {
            task_authority,
            review: accepted,
            evidence,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn execute_proposal(
        &self,
        client: &mut Client,
        registry: &CompiledRegistry,
        input: ProposalMutationInput<'_>,
        review_evidence: Option<&crate::review_integration::AcceptedReviewEvidence>,
        commit_evidence: &[crate::action_evidence_client::VerifiedAcquisition],
        mut evidence_failure: Option<MutationError>,
        checked_task_authority: Option<&CheckedProposalTaskAuthority>,
        deadline: tokio::time::Instant,
    ) -> Result<MutationOutcome, MutationError> {
        let action = proposal_action(registry, input.action_id)?;
        validate_recovery_actor(action, &input)?;
        let mut guarded = self
            .begin_proposal_transaction(client, input.authority)
            .await?;
        guarded
            .set_statement_budget(deadline.saturating_duration_since(tokio::time::Instant::now()))
            .await
            .map_err(|_| MutationError::Unavailable)?;
        // An Apply derives its complete possible Record-type set from the
        // compiled Action before any Proposal document, job, attachment, or
        // target parent is locked. The staging wrapper filters timer-free
        // entities, so non-Apply operations and genuinely timer-free Actions
        // do no timer-control work. Actual staged rows are checked against
        // this admitted set again after the frozen targets are applied.
        let timer_staging =
            if input.operation == ProposalAuthorityOperation::Lifecycle(ProposalOperation::Apply) {
                let entities = action
                    .effects
                    .iter()
                    .map(|effect| {
                        registry
                            .entities()
                            .get(&effect.target.entity_id)
                            .ok_or(MutationError::PreconditionFailed)
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                begin_record_timer_staging(
                    guarded.transaction(),
                    entities,
                    &self.expected.activation_id,
                    self.idempotency.receipt_retention_days(),
                    TimerMutationOrigin::ordinary(),
                )
                .await?
            } else {
                None
            };
        let (membership, write_audited_memberships) = if input.authority.locks_membership() {
            (
                self.lock_apply_memberships(
                    &mut guarded,
                    registry,
                    action,
                    input.authority,
                    input.proposal_id.ok_or(MutationError::InvalidRequest)?,
                )
                .await?,
                Vec::new(),
            )
        } else {
            (
                None,
                self.lock_write_memberships(&mut guarded, registry, action, &input)
                    .await?,
            )
        };
        let existing = if let Some(id) = input.proposal_id {
            let document = proposal_store::load_document(
                guarded.transaction(),
                id,
                proposal_store::DocumentLock::Update,
            )
            .await?;
            if membership
                .as_ref()
                .is_some_and(|locks| locks.document_revision != document.header.workflow_revision)
                || (input.authority.locks_membership()
                    && document.header.state == "submitted"
                    && membership.is_none())
            {
                return Err(MutationError::PreconditionFailed);
            }
            self.check_proposal_document_guarded(
                &mut guarded,
                registry,
                &document,
                input.authority,
                !input.authority.locks_membership(),
            )
            .await
            .map_err(|error| proposal_mutation_target_error(input.operation, error))?;
            Some(document)
        } else {
            None
        };
        let tx = guarded.transaction();
        let submit_guards = if input.operation
            == ProposalAuthorityOperation::Lifecycle(ProposalOperation::Submit)
        {
            submit_guard_results(action, input.authority)?
        } else {
            Vec::new()
        };
        let (binding, binding_revision) = self
            .proposal_document_binding(tx, registry, &input, existing.as_ref())
            .await?;
        // A key spent on an existing Proposal names its revision by itself. A
        // Start names the one of the register it was sent to.
        let stored = if existing.is_none() {
            self.load_action_answer(
                tx,
                &binding,
                action,
                input.authority.common.access_profile(),
                str::to_owned,
            )
            .await?
        } else {
            lock_and_load(tx, &binding).await?
        };
        if let Some(stored) = stored {
            if !matches!(stored.metadata, StoredResultMetadata::Proposal { .. }) {
                return Err(MutationError::IdempotencyConflict);
            }
            let document = if let Some(document) = existing {
                document
            } else {
                let response: Value = serde_json::from_slice(stored.response.body())
                    .map_err(|_| MutationError::Unavailable)?;
                let id = response
                    .get("id")
                    .and_then(Value::as_str)
                    .and_then(|id| Uuid::parse_str(id).ok())
                    .ok_or(MutationError::Unavailable)?;
                let document =
                    proposal_store::load_document(tx, id, proposal_store::DocumentLock::None)
                        .await?;
                self.authorize_start_inputs(
                    &mut guarded,
                    registry,
                    action,
                    &document,
                    input.authority,
                )
                .await?;
                document
            };
            let disclosure = self
                .replay_proposal_disclosure(
                    &mut guarded,
                    registry,
                    action,
                    &document,
                    &input,
                    &stored,
                )
                .await?;
            let entry = self.proposal_terminal(
                &input,
                &binding,
                &document,
                TerminalAuditOutcome::Replayed,
                0,
                &[],
                disclosure,
                None,
                None,
                Vec::new(),
                None,
            )?;
            check_current_proposal_grant(input.authority)?;
            guarded
                .commit()
                .await
                .map_err(|_| MutationError::Unavailable)?;
            self.audit
                .append(entry)
                .await
                .map_err(|_| MutationError::Unavailable)?;
            check_current_proposal_grant(input.authority)?;
            return Ok(MutationOutcome {
                response: stored.response,
                replayed: true,
            });
        }
        let actor = self.proposal_actor_of(&input.authority.common)?;
        let stated_actor = self.proposal_stated_actor_of(&input.authority.common)?;
        let mut result_count = 0u16;
        let mut changed_inputs = Vec::new();
        let mut added_form_entry = None;
        let mut terminal_error = None;
        let mut hierarchy_moves = crate::hierarchy::HierarchyMoves::default();
        let mut applied_records = None;
        let mut bound_subject = None;
        let mut message_id = None;
        // How the active Action admitted the Apply's frozen submission; the
        // Evidence and commit guard checks read it instead of deciding again.
        let mut admission = None;
        let (id, from_state, transition) = match input.operation {
            ProposalAuthorityOperation::Start => {
                if existing.is_some() {
                    return Err(MutationError::InvalidRequest);
                }
                let values = validate_proposal_input(
                    action,
                    input.input.as_ref().ok_or(MutationError::InvalidRequest)?,
                )?;
                super::check_action_input_constraints(tx, action, &values).await?;
                validate_input_write_authority(action, input.authority, &values, None)?;
                let id = Uuid::new_v4();
                proposal_store::initialize_draft(
                    tx,
                    &action.id,
                    id,
                    &self.proposal_owner_of(&input.authority.common),
                    input
                        .authority
                        .common
                        .acting_for()
                        .map(|party| {
                            PartyScope::from_grant(registry, input.authority.target_memberships())
                                .map(|scope| (party, scope))
                        })
                        .transpose()?,
                )
                .await?;
                proposal_store::save_draft_input(
                    tx,
                    &action.id,
                    id,
                    &action.definition_revision,
                    action.display.label.as_deref(),
                    &values,
                )
                .await?;
                let document = bind_input_targets(tx, action, id, &values).await?;
                self.authorize_start_inputs(
                    &mut guarded,
                    registry,
                    action,
                    &document,
                    input.authority,
                )
                .await?;
                (id, "none".to_owned(), "started")
            }
            ProposalAuthorityOperation::Lifecycle(operation) => {
                let document = existing.as_ref().ok_or(MutationError::InvalidRequest)?;
                let id = document.proposal_id;
                if operation == ProposalOperation::Apply && document.header.state == "submitted" {
                    replay_party_refusal(document, &binding)?;
                }
                // Only the automatic worker's Apply goes without an ETag: its
                // claimed lease is verified under lock before any effect.
                let leased_apply = input.expected_etag.is_none()
                    && input.executor_lease.is_some()
                    && input.authority.is_system()
                    && operation == ProposalOperation::Apply;
                if !leased_apply
                    && input.expected_etag
                        != Some(self.proposal_etag(document, input.authority)?.as_str())
                {
                    return Err(MutationError::PreconditionFailed);
                }
                let workflow = proposal_store::load(tx, &action.id, id, false).await?;
                // A rejection is final: every command answers it, before any
                // blocked reason or revision change could look recoverable.
                if workflow.state() == crate::proposal_workflow::ProposalState::Rejected {
                    return Err(MutationError::ProposalRejected);
                }
                // Apply evaluates the frozen submission and Retry schedules
                // that evaluation, so both refuse one this release cannot
                // evaluate. No other command does.
                if workflow.state() == ProposalState::Submitted
                    && matches!(
                        operation,
                        ProposalOperation::Apply | ProposalOperation::Retry
                    )
                {
                    if let Some(frozen) = workflow.current_proposal() {
                        frozen.evaluable()?;
                    }
                }
                if workflow.state() == ProposalState::Submitted
                    && matches!(
                        operation,
                        ProposalOperation::Revise | ProposalOperation::Rebase
                    )
                    && !matches!(
                        current_status_and_turn(tx, document, workflow.current_proposal())
                            .await?
                            .0,
                        ProposalStatus::AwaitingParty | ProposalStatus::InReview
                    )
                {
                    return Err(MutationError::PreconditionFailed);
                }
                // A message does not depend on the Action revision, so a
                // package block leaves the thread open.
                if !matches!(
                    operation,
                    ProposalOperation::Cancel
                        | ProposalOperation::Rebase
                        | ProposalOperation::Message
                ) {
                    // Apply and Retry pass the one gate on a frozen
                    // submission, which also refuses a blocked one.
                    let admitted = if matches!(
                        operation,
                        ProposalOperation::Apply | ProposalOperation::Retry
                    ) {
                        if let Some(frozen) = workflow.current_proposal() {
                            admission = crate::proposal_retention::submission_admission(
                                tx,
                                &self.expected,
                                action,
                                id,
                                frozen,
                            )
                            .await?;
                            admission.is_some()
                        } else {
                            false
                        }
                    } else {
                        (document.blocked_reason.is_none()
                            || (operation == ProposalOperation::Revise
                                && revisable_block(document)))
                            && document.current_action_revision() == action.definition_revision
                    };
                    if !admitted {
                        return Err(MutationError::PreconditionFailed);
                    }
                }
                let previous = i64::try_from(workflow.workflow_revision().get())
                    .map_err(|_| MutationError::Unavailable)?;
                let context = transition_context(&actor)?;
                // A poll of this function reserves stack for the locals of all
                // its branches. The large ones are futures of their own, so an
                // operation takes the stack of its own branch only.
                let (workflow, transition) = match operation {
                    ProposalOperation::Answer => {
                        if workflow.state() != ProposalState::Submitted {
                            return Err(MutationError::PreconditionFailed);
                        }
                        let frozen = workflow
                            .current_proposal()
                            .ok_or(MutationError::PreconditionFailed)?;
                        if !matches!(
                            review_progress(tx, document, frozen).await?,
                            ProposalReviewProgress::Pending | ProposalReviewProgress::Retrying
                        ) {
                            return Err(MutationError::PreconditionFailed);
                        }
                        self.commit_ask_answer(
                            tx,
                            document,
                            input.answer.as_ref().ok_or(MutationError::InvalidRequest)?,
                            &actor,
                        )
                        .await?;
                        let workflow = workflow
                            .record_answer(context)
                            .map_err(workflow_error)?
                            .into_workflow();
                        proposal_store::save(tx, &action.id, id, previous, &workflow).await?;
                        (workflow, "answered")
                    }
                    ProposalOperation::Add if input.form.is_some() => {
                        ensure_additions_open(tx, document, &workflow).await?;
                        let form = input.form.as_ref().ok_or(MutationError::InvalidRequest)?;
                        added_form_entry = Some(
                            forms::insert(tx, action, document, input.authority, form, &actor)
                                .await?,
                        );
                        let workflow = workflow
                            .record_addition(context)
                            .map_err(workflow_error)?
                            .into_workflow();
                        proposal_store::save(tx, &action.id, id, previous, &workflow).await?;
                        (workflow, "added")
                    }
                    ProposalOperation::Message => {
                        let message = input
                            .message
                            .as_deref()
                            .ok_or(MutationError::InvalidRequest)?;
                        message_id = Some(
                            self.commit_message(
                                tx,
                                action,
                                document,
                                &workflow,
                                input.authority,
                                &actor,
                                message,
                            )
                            .await?,
                        );
                        let workflow = workflow
                            .record_message(context)
                            .map_err(workflow_error)?
                            .into_workflow();
                        proposal_store::save(tx, &action.id, id, previous, &workflow).await?;
                        (workflow, "messaged")
                    }
                    ProposalOperation::Add => {
                        ensure_additions_open(tx, document, &workflow).await?;
                        check_addition_count(tx, action, document).await?;
                        let attachment = input
                            .attachment
                            .as_ref()
                            .ok_or(MutationError::InvalidRequest)?;
                        validate_attachment_authority(action, input.authority, attachment)?;
                        let (Some(content_type), Some(bytes)) =
                            (&attachment.content_type, &attachment.bytes)
                        else {
                            return Err(MutationError::InvalidRequest);
                        };
                        let CompiledActionExecution::Proposal { proposal } = &action.execution
                        else {
                            return Err(MutationError::InvalidRequest);
                        };
                        let slot = proposal
                            .additions
                            .as_ref()
                            .ok_or(MutationError::PreconditionFailed)?;
                        let hash = crate::attachment_store::content_hash(bytes);
                        crate::attachment_store::additions::prepare_put(
                            tx,
                            &hash,
                            &self.attachment_storage.binding_digest(),
                            &self.attachment_verification.binding_digest(),
                        )
                        .await?;
                        if let crate::attachment_storage::AttachmentStorage::S3(store) =
                            &self.attachment_storage
                        {
                            crate::attachment_store::require_backend(
                                tx,
                                &hash,
                                &self.attachment_storage.binding_digest(),
                                bytes.len() as u64,
                            )
                            .await?;
                            check_current_proposal_grant(input.authority)?;
                            store
                                .put(&hash, bytes.clone())
                                .await
                                .map_err(|_| MutationError::Unavailable)?;
                        }
                        crate::attachment_store::additions::put(
                            tx,
                            &action.id,
                            id,
                            document.header.submission_version,
                            &slot.id,
                            content_type,
                            bytes,
                            &actor,
                            stated_actor.as_deref(),
                            &self.attachment_storage.binding_digest(),
                            &self.attachment_verification.binding_digest(),
                            slot.maximum_count,
                        )
                        .await?;
                        let workflow = workflow
                            .record_addition(context)
                            .map_err(workflow_error)?
                            .into_workflow();
                        proposal_store::save(tx, &action.id, id, previous, &workflow).await?;
                        (workflow, "added")
                    }
                    ProposalOperation::Submit => {
                        let submit = async {
                            let tx = guarded.transaction();
                            if workflow.state() != ProposalState::Draft {
                                return Err(MutationError::PreconditionFailed);
                            }
                            let values = document
                                .input
                                .as_ref()
                                .ok_or(MutationError::PreconditionFailed)?;
                            proposal_prepare::validate_inputs(registry, action, values)?;
                            // Activation moves a draft to the active Action's
                            // revision without reading its input, so Submit runs
                            // the checks that admitted the input again. The fixed
                            // inputs of `writableInputs` are not among them:
                            // Submit writes no input, and another role may have
                            // set one the submitter cannot write.
                            let trusted_now = input.correlation.request_instant();
                            super::check_action_input_constraints(tx, action, values).await?;
                            super::check_action_input_field_rules(
                                action,
                                registry,
                                values,
                                trusted_now,
                                super::action_profile_discloses_derived_rules(
                                    registry,
                                    action,
                                    input.authority.common.access_profile(),
                                ),
                            )?;
                            let document = &bind_input_targets(tx, action, id, values).await?;
                            self.authorize_start_inputs(
                                &mut guarded,
                                registry,
                                action,
                                document,
                                input.authority,
                            )
                            .await
                            .map_err(submit_start_error)?;
                            let tx = guarded.transaction();
                            let CompiledActionExecution::Proposal { proposal: policy } =
                                &action.execution
                            else {
                                return Err(MutationError::InvalidRequest);
                            };
                            self.verify_proposal_attachment_binding(guarded.transaction())
                                .await?;
                            let attachments = crate::attachment_store::submission_manifest(
                                tx,
                                id,
                                document.header.submission_version,
                                crate::attachment_store::SubmissionFacts {
                                    registry,
                                    action,
                                    inputs: values,
                                    now: trusted_now,
                                },
                            )
                            .await?;

                            let values = values.clone();
                            let evaluation_date = crate::action_handler::trusted_evaluation_date(
                                action,
                                registry,
                                trusted_now,
                            )
                            .map_err(MutationError::ActionHandlerFailure)?;
                            let candidate = evaluate_submission_plan(
                                action,
                                &values,
                                evaluation_date,
                                deadline,
                            )
                            .await?;
                            let effects = match candidate {
                                crate::action_handler::ActionHandlerOutcome::Effects(effects) => {
                                    effects
                                }
                                crate::action_handler::ActionHandlerOutcome::Refusal(
                                    mut refusal,
                                ) => {
                                    refusal.field = refusal.field.and_then(|id| {
                                        action
                                            .inputs
                                            .iter()
                                            .find(|input| input.id == id)
                                            .map(|input| input.api_name.clone())
                                    });
                                    return Err(MutationError::ActionRefusal(refusal));
                                }
                            };
                            let creates = effects
                                .iter()
                                .filter(|effect| effect.operation == Operation::Create)
                                .map(|effect| (effect.id.clone(), Uuid::new_v4()))
                                .collect();
                            let resolved = proposal_prepare::resolve_targets(
                                registry, action, &values, effects, &creates,
                            )?;
                            let (mut bases, guards, subject_field) = self
                                .load_submission_bases(
                                    &mut guarded,
                                    registry,
                                    action,
                                    document,
                                    input.authority,
                                    &resolved,
                                    &values,
                                    trusted_now,
                                )
                                .await?;
                            let tx = guarded.transaction();
                            bound_subject = self
                                .bind_proposal_subject(
                                    tx,
                                    action,
                                    document,
                                    input.authority,
                                    &values,
                                    subject_field,
                                )
                                .await?;
                            // Exact-command replay has already run. Both timings freeze the
                            // same UUIDs and scope inputs, but only Submit freezes issued values.
                            let mut create_fields = proposal_prepare::materialize_create_fields(
                                registry, &values, &resolved,
                            )?;
                            let (policy_kind, policy_profile) = input.authority.policy_role();
                            guarded
                                .switch_policy_role(policy_kind, policy_profile)
                                .await
                                .map_err(|_| MutationError::Unavailable)?;
                            let patches_result =
                                proposal_prepare::authorize_candidates_before_allocation(
                                    guarded.transaction(),
                                    registry,
                                    input.authority,
                                    &values,
                                    &resolved,
                                    &create_fields,
                                    &bases,
                                )
                                .await;
                            let patches_result = guarded
                                .leave_policy_role(patches_result, MutationError::Unavailable)
                                .await;
                            let patches = patches_result?;
                            let tx = guarded.transaction();
                            check_party_scope(
                                registry,
                                document.header.acting_for_party,
                                document.header.party_scope.as_ref(),
                                bases
                                    .iter()
                                    .map(|((kind, id), (_, data))| (kind.as_str(), *id, data)),
                                create_fields
                                    .iter()
                                    .chain(&patches)
                                    .map(|((kind, id), data)| (kind.as_str(), *id, data)),
                            )?;
                            bases.retain(|key, _| {
                                resolved.records.get(key) == Some(&Operation::Patch)
                            });
                            if policy.allocate_identifiers
                                == crate::contract::IdentifierAllocation::Submit
                            {
                                for effect in resolved
                                    .effects
                                    .iter()
                                    .filter(|effect| effect.operation == Operation::Create)
                                {
                                    let record_id = *resolved
                                        .effect_records
                                        .get(&effect.id)
                                        .ok_or(MutationError::InvalidRequest)?;
                                    let fields = create_fields
                                        .get_mut(&(effect.target.entity_id.clone(), record_id))
                                        .ok_or(MutationError::InvalidRequest)?;
                                    let entity = registry
                                        .entities()
                                        .get(&effect.target.entity_id)
                                        .ok_or(MutationError::InvalidRequest)?;
                                    crate::generated_identifiers::reserve_for_create(
                                        tx, entity, fields,
                                    )
                                    .await?;
                                }
                            }
                            let mut prepared =
                                proposal_prepare::prepare_with_reserved_create_fields(
                                    registry,
                                    action,
                                    &values,
                                    previous,
                                    &self.expected.activation_id,
                                    &resolved,
                                    create_fields,
                                    bases,
                                    guards,
                                )?;
                            prepared.proposal = prepared
                                .proposal
                                .with_attachments(attachments)
                                .and_then(|proposal| proposal.with_submit_guards(submit_guards))
                                .map_err(workflow_error)?;
                            for target in &prepared.targets {
                                let entity = registry
                                    .entities()
                                    .get(&target.entity_id)
                                    .ok_or(MutationError::InvalidRequest)?;
                                if !input
                                    .authority
                                    .authorizes_snapshot(entity, target.record_id, &target.after)
                                    .map_err(|_| MutationError::PreconditionFailed)?
                                {
                                    return Err(MutationError::PreconditionFailed);
                                }
                                check_proposal_candidate_field_rules(
                                    tx,
                                    entity,
                                    action,
                                    &resolved,
                                    target.record_id,
                                    target.expected_revision,
                                    &target.after,
                                    input.authority.common.access_profile(),
                                )
                                .await?;
                                for (field, value) in &target.after {
                                    if target.before.as_ref().and_then(|before| before.get(field))
                                        != Some(value)
                                    {
                                        let field = entity
                                            .fields
                                            .get(field)
                                            .ok_or(MutationError::InvalidRequest)?;
                                        super::validate_polygon_topology(
                                            tx,
                                            &field.field_type,
                                            value,
                                            || MutationError::InvalidRequest,
                                        )
                                        .await?;
                                    }
                                }
                            }
                            // The submitting profile is frozen with the version, so
                            // an automatic application is checked against it.
                            let context = context
                                .with_access_profile(input.authority.common.access_profile())
                                .map_err(workflow_error)?;
                            let workflow = workflow
                                .submit(context, prepared.proposal)
                                .map_err(workflow_error)?
                                .into_workflow();
                            proposal_store::save(tx, &action.id, id, previous, &workflow).await?;
                            proposal_store::save_targets(
                                tx,
                                &action.id,
                                id,
                                i64::from(workflow.current_version().get()),
                                &prepared.targets,
                            )
                            .await?;
                            if let Some(binding) = &input.authority.task_grant {
                                proposal_store::save_task_authority(
                                    tx,
                                    &action.id,
                                    id,
                                    i64::from(workflow.current_version().get()),
                                    binding,
                                )
                                .await?;
                            }
                            let frozen = workflow
                                .current_proposal()
                                .ok_or(MutationError::Unavailable)?;
                            if matches!(
                                frozen.review_requirement(),
                                CompiledProposalReview::Required { .. }
                            ) {
                                let CompiledProposalReview::Required { authority, .. } =
                                    frozen.review_requirement()
                                else {
                                    unreachable!()
                                };
                                if !self
                                    .review_authorities
                                    .as_ref()
                                    .is_some_and(|bindings| bindings.contains(authority))
                                {
                                    tracing::warn!(review_authority = %authority, phase = "submit", "Proposal Submit needs an unbound review authority; configure reviewAuthorities for this logical authority");
                                    return Err(MutationError::Unavailable);
                                }
                                let authorities = self
                                    .review_authorities
                                    .as_ref()
                                    .ok_or(MutationError::Unavailable)?;
                                crate::review_store::enqueue_submission(
                                    tx,
                                    registry,
                                    &action.id,
                                    id,
                                    frozen,
                                    document.action_title.as_deref(),
                                    &actor,
                                    input.human_identity,
                                    authorities,
                                )
                                .await?;
                            } else if frozen.application_policy().is_automatic() {
                                crate::review_store::enqueue_automatic_application(
                                    tx, &action.id, id, frozen,
                                )
                                .await?;
                            }
                            Ok::<_, MutationError>((workflow, "submitted"))
                        };
                        Box::pin(submit).await?
                    }
                    ProposalOperation::Edit
                    | ProposalOperation::Revise
                    | ProposalOperation::Rebase => {
                        let edit = async {
                            let tx = guarded.transaction();
                            if let Some(attachment) = &input.attachment {
                                if operation != ProposalOperation::Edit {
                                    return Err(MutationError::InvalidRequest);
                                }
                                validate_attachment_authority(action, input.authority, attachment)?;
                            }
                            let values = validate_proposal_input(
                                action,
                                input
                                    .input
                                    .as_ref()
                                    .or(document.input.as_ref())
                                    .ok_or(MutationError::InvalidRequest)?,
                            )?;
                            super::check_action_input_constraints(tx, action, &values).await?;
                            validate_input_write_authority(
                                action,
                                input.authority,
                                &values,
                                document.input.as_ref(),
                            )?;
                            validate_bound_subject_input(action, document, &values)?;
                            changed_inputs = action
                                .inputs
                                .iter()
                                .filter(|declared| {
                                    values.get(&declared.id)
                                        != document
                                            .input
                                            .as_ref()
                                            .and_then(|prior| prior.get(&declared.id))
                                })
                                .map(|declared| declared.id.clone())
                                .collect();
                            let workflow = match operation {
                                ProposalOperation::Edit => workflow.edit_draft(context),
                                ProposalOperation::Revise => workflow.revise(context),
                                ProposalOperation::Rebase => workflow.rebase(context),
                                _ => unreachable!(),
                            }
                            .map_err(workflow_error)?
                            .into_workflow();
                            if document.header.state == "submitted" {
                                crate::review_store::schedule_cancellation(
                                    tx,
                                    &action.id,
                                    id,
                                    document.header.submission_version,
                                )
                                .await?;
                                crate::review_store::close_application_jobs(tx, &action.id, id)
                                    .await?;
                            }
                            proposal_store::save(tx, &action.id, id, previous, &workflow).await?;
                            if operation == ProposalOperation::Revise && revisable_block(document) {
                                proposal_store::clear_rebase_block(tx, &action.id, id).await?;
                            }
                            if operation == ProposalOperation::Rebase {
                                let start = input
                                    .rebase_start_authority
                                    .ok_or(MutationError::PreconditionFailed)?;
                                if start.operation != ProposalAuthorityOperation::Start
                                    || start.common.action_id() != action.id
                                {
                                    return Err(MutationError::PreconditionFailed);
                                }
                                // The Start authority admits the replacement
                                // targets, so it answers to the recorded party.
                                if let Some(error) = proposal_party_mismatch(document, start) {
                                    return Err(error);
                                }
                                check_current_proposal_grant(start)?;
                                proposal_store::clear_rebase_block(tx, &action.id, id).await?;
                            }
                            let replacement = bind_input_targets(tx, action, id, &values).await?;
                            self.authorize_start_inputs(
                                &mut guarded,
                                registry,
                                action,
                                &replacement,
                                input.rebase_start_authority.unwrap_or(input.authority),
                            )
                            .await?;
                            let tx = guarded.transaction();
                            proposal_store::save_draft_input(
                                tx,
                                &action.id,
                                id,
                                &action.definition_revision,
                                action.display.label.as_deref(),
                                &values,
                            )
                            .await?;
                            if let Some(attachment) = &input.attachment {
                                if let (Some(content_type), Some(bytes)) =
                                    (&attachment.content_type, &attachment.bytes)
                                {
                                    if let crate::attachment_storage::AttachmentStorage::S3(store) =
                                        &self.attachment_storage
                                    {
                                        let hash = crate::attachment_store::content_hash(bytes);
                                        crate::attachment_store::lock_for_put(
                                            tx,
                                            &action.id,
                                            id,
                                            document.header.submission_version,
                                            &attachment.slot_id,
                                            &hash,
                                        )
                                        .await?;
                                        crate::attachment_store::require_backend(
                                            tx,
                                            &hash,
                                            &self.attachment_storage.binding_digest(),
                                            bytes.len() as u64,
                                        )
                                        .await?;
                                        check_current_proposal_grant(input.authority)?;
                                        store
                                            .put(&hash, bytes.clone())
                                            .await
                                            .map_err(|_| MutationError::Unavailable)?;
                                    }
                                    crate::attachment_store::put(
                                        tx,
                                        &action.id,
                                        id,
                                        document.header.submission_version,
                                        &attachment.slot_id,
                                        content_type,
                                        attachment.document_type.as_deref(),
                                        bytes,
                                        &actor,
                                        stated_actor.as_deref(),
                                        &self.attachment_storage.binding_digest(),
                                        &self.attachment_verification.binding_digest(),
                                    )
                                    .await?;
                                } else {
                                    crate::attachment_store::remove(
                                        tx,
                                        &action.id,
                                        id,
                                        document.header.submission_version,
                                        &attachment.slot_id,
                                    )
                                    .await?;
                                }
                            }
                            if workflow.current_version().get()
                                != u32::try_from(document.header.submission_version)
                                    .map_err(|_| MutationError::Unavailable)?
                            {
                                crate::attachment_store::carry_forward(
                                    tx,
                                    &action.id,
                                    id,
                                    document.header.submission_version,
                                    i64::from(workflow.current_version().get()),
                                )
                                .await?;
                            }
                            Ok::<_, MutationError>((
                                workflow,
                                match operation {
                                    ProposalOperation::Edit => "edited",
                                    ProposalOperation::Rebase => "rebased",
                                    _ => "revised",
                                },
                            ))
                        };
                        Box::pin(edit).await?
                    }
                    ProposalOperation::Retry => {
                        let frozen = workflow
                            .current_proposal()
                            .ok_or(MutationError::PreconditionFailed)?;
                        if !crate::api::proposals::external_recovery_actor_allowed(
                            frozen.application_policy(),
                            input.claims,
                        ) {
                            return Err(MutationError::PreconditionFailed);
                        }
                        crate::review_store::retry_submission_work(tx, &action.id, id, frozen)
                            .await?;
                        let workflow = workflow
                            .retry(context)
                            .map_err(workflow_error)?
                            .into_workflow();
                        proposal_store::save(tx, &action.id, id, previous, &workflow).await?;
                        (workflow, "retried")
                    }
                    ProposalOperation::Cancel => {
                        let workflow = workflow
                            .cancel(context)
                            .map_err(workflow_error)?
                            .into_workflow();
                        crate::review_store::schedule_cancellation(
                            tx,
                            &action.id,
                            id,
                            document.header.submission_version,
                        )
                        .await?;
                        crate::review_store::close_application_jobs(tx, &action.id, id).await?;
                        proposal_store::save(tx, &action.id, id, previous, &workflow).await?;
                        (workflow, "cancelled")
                    }
                    ProposalOperation::Apply => {
                        let apply = async {
                            let tx = guarded.transaction();
                            let applied = 'apply: {
                                let frozen = workflow
                                    .current_proposal()
                                    .ok_or(MutationError::PreconditionFailed)?;
                                verify_apply_binding(&input, frozen)?;
                                let checked_task_authority =
                                    checked_task_authority.ok_or(MutationError::Unavailable)?;
                                let retained_task_authority = proposal_store::load_task_authority(
                                    tx,
                                    &action.id,
                                    id,
                                    document.header.submission_version,
                                )
                                .await?;
                                checked_task_authority
                                    .verify_binding(retained_task_authority.as_ref())?;
                                if !input.authority.is_system()
                                    && !crate::api::proposals::external_recovery_actor_allowed(
                                        frozen.application_policy(),
                                        input.claims,
                                    )
                                {
                                    return Err(MutationError::PreconditionFailed);
                                }
                                let evidence = match evidence_failure.take() {
                                    Some(error) => Err(error),
                                    None => verify_proposal_evidence(
                                        action,
                                        frozen,
                                        admission,
                                        commit_evidence,
                                    ),
                                };
                                let evidence_refusal = match evidence {
                                    Ok(()) => None,
                                    Err(error) => {
                                        match automatic_evidence_refusal(&input, &error) {
                                            Some(refusal) => Some((error, refusal)),
                                            None => {
                                                if !holds_manual_application(frozen, &error)
                                                    || !proposal_store::hold_manual_application(
                                                        tx, &action.id, id, previous,
                                                    )
                                                    .await?
                                                {
                                                    return Err(error);
                                                }
                                                let held =
                                                    proposal_store::load(tx, &action.id, id, false)
                                                        .await?;
                                                self.record_submission_event(
                                                    tx, registry, action, &held, "blocked",
                                                    "system",
                                                )
                                                .await?;
                                                terminal_error = Some(error);
                                                break 'apply (workflow, "blocked");
                                            }
                                        }
                                    }
                                };
                                self.verify_proposal_attachment_binding(guarded.transaction())
                                    .await?;
                                let manifest = crate::attachment_store::manifest(
                                    tx,
                                    &action.id,
                                    id,
                                    document.header.submission_version,
                                )
                                .await?;
                                if &manifest != frozen.attachments() {
                                    return Err(MutationError::PreconditionFailed);
                                }
                                self.verify_executor_lease(tx, &input, frozen).await?;
                                // An Evidence answer no retry can change refuses the
                                // leased automatic Apply as a refused effect does.
                                if let Some((error, refusal)) = evidence_refusal {
                                    proposal_store::block_application_refusal(
                                        tx, &action.id, id, previous, refusal, None,
                                    )
                                    .await?;
                                    terminal_error = Some(error);
                                    break 'apply (workflow, "application-refused");
                                }
                                let mut targets = proposal_store::load_targets(
                                    tx,
                                    &action.id,
                                    id,
                                    document.header.submission_version,
                                )
                                .await?;
                                proposal_prepare::validate_frozen_targets(
                                    registry, action, frozen, &targets,
                                )?;
                                if admission
                                    == Some(crate::proposal_retention::SubmissionAdmission::Carried)
                                {
                                    proposal_prepare::name_added_fields(registry, &mut targets)?;
                                }
                                let application_id = Uuid::new_v4();
                                // Ensure the savepoint is entered under the login role so
                                // ROLLBACK TO SAVEPOINT always restores the login role.
                                guarded
                                    .reset_policy_role()
                                    .await
                                    .map_err(|_| MutationError::Unavailable)?;
                                guarded
                                    .transaction()
                                    .batch_execute("SAVEPOINT proposal_application_effects")
                                    .await
                                    .map_err(map_database_error)?;
                                let application = async {
                                    // The boundary and disclosure refusals that the frozen
                                    // rows decide answer `403 write.outside-boundary` before
                                    // the guards are evaluated.
                                    let early_refusal = membership
                                        .as_ref()
                                        .and_then(|locks| locks.candidate_refusal.clone())
                                        .or_else(|| {
                                            precheck_frozen_proposal_boundaries_and_disclosure(
                                                registry,
                                                action,
                                                input.authority,
                                                frozen,
                                                &targets,
                                            )
                                            .err()
                                        });
                                    let current = self
                                        .lock_frozen_scope(
                                            &mut guarded,
                                            registry,
                                            action,
                                            document,
                                            input.authority,
                                            frozen,
                                            membership.as_ref(),
                                            early_refusal.is_some(),
                                            &targets,
                                        )
                                        .await?;
                                    if let Some(error) = early_refusal {
                                        return Err(error);
                                    }
                                    self.verify_frozen_guards(
                                        &mut guarded,
                                        registry,
                                        action,
                                        document,
                                        input.authority,
                                        frozen,
                                        admission,
                                        input.correlation.request_instant(),
                                    )
                                    .await?;
                                    check_party_scope(
                                        registry,
                                        document.header.acting_for_party,
                                        document.header.party_scope.as_ref(),
                                        current.iter().map(|((kind, id), (_, data))| {
                                            (kind.as_str(), *id, data)
                                        }),
                                        targets.iter().map(|target| {
                                            (
                                                target.entity_id.as_str(),
                                                target.record_id,
                                                &target.after,
                                            )
                                        }),
                                    )?;
                                    // A fresh provider result may expire while locks or guards
                                    // are pending. Check before allocating and again at commit.
                                    verify_current_approval(id, frozen, review_evidence)?;
                                    self.apply_frozen_proposal(
                                        &mut guarded,
                                        registry,
                                        document,
                                        input.authority,
                                        frozen,
                                        &targets,
                                        &binding,
                                        application_id,
                                        timer_staging.as_ref(),
                                        membership.as_ref(),
                                    )
                                    .await
                                }
                                .await;
                                match application {
                                    Ok((observed, links, moved)) => {
                                        hierarchy_moves = moved;
                                        applied_records = Some(
                                            links
                                                .iter()
                                                .map(|link| {
                                                    (
                                                        link.entity_id().as_str().to_owned(),
                                                        link.record_id().as_str().to_owned(),
                                                    )
                                                })
                                                .collect::<Vec<_>>(),
                                        );
                                        guarded
                                            .reset_policy_role()
                                            .await
                                            .map_err(|_| MutationError::Unavailable)?;
                                        guarded
                                            .transaction()
                                            .batch_execute(
                                                "RELEASE SAVEPOINT proposal_application_effects",
                                            )
                                            .await
                                            .map_err(map_database_error)?;
                                        let tx = guarded.transaction();
                                        result_count = u16::try_from(links.len())
                                            .map_err(|_| MutationError::Unavailable)?;
                                        let application = PreparedApplication::new(
                                            ApplicationId::new(application_id.to_string())
                                                .map_err(workflow_error)?,
                                            links,
                                        )
                                        .map_err(workflow_error)?;
                                        let applied_contract = workflow
                                            .current_proposal()
                                            .ok_or(MutationError::PreconditionFailed)?
                                            .contract_fingerprint()
                                            .clone();
                                        let workflow = workflow
                                            .apply(
                                                transition_context(&actor)?,
                                                crate::proposal_workflow::SubmissionVersion::new(
                                                    input
                                                        .submission_version
                                                        .ok_or(MutationError::InvalidRequest)?,
                                                )
                                                .map_err(workflow_error)?,
                                                &ProposalDigest::new(
                                                    input
                                                        .effect_digest
                                                        .ok_or(MutationError::InvalidRequest)?,
                                                )
                                                .map_err(workflow_error)?,
                                                &applied_contract,
                                                review_evidence,
                                                observed,
                                                application,
                                                input.reason.map(str::to_owned),
                                            )
                                            .map_err(workflow_error)?
                                            .into_workflow();
                                        proposal_store::save(
                                            tx, &action.id, id, previous, &workflow,
                                        )
                                        .await?;
                                        proposal_store::retain_evidence(
                                            tx,
                                            application_id,
                                            commit_evidence,
                                        )
                                        .await?;
                                        (workflow, "applied")
                                    }
                                    Err(error) => {
                                        guarded
                                    .transaction()
                                    .batch_execute(
                                            "ROLLBACK TO SAVEPOINT proposal_application_effects;
                                     RELEASE SAVEPOINT proposal_application_effects",
                                        )
                                        .await
                                        .map_err(map_database_error)?;
                                        guarded
                                            .clear_tracked_policy_role_after_savepoint_rollback();
                                        let tx = guarded.transaction();
                                        // A manual Apply and the automatic worker block
                                        // the Proposal alike; Retry cannot cure it.
                                        if let Some(refusal) = ApplicationRefusal::for_error(&error)
                                        {
                                            proposal_store::block_application_refusal(
                                                tx,
                                                &action.id,
                                                id,
                                                previous,
                                                refusal,
                                                refusal
                                                    .party_error()
                                                    .map(|_| party_refusal_binding(&binding)),
                                            )
                                            .await?;
                                            terminal_error = Some(error);
                                            (workflow, "application-refused")
                                        } else {
                                            return Err(error);
                                        }
                                    }
                                }
                            };
                            Ok::<_, MutationError>(applied)
                        };
                        Box::pin(apply).await?
                    }
                    _ => return Err(MutationError::InvalidRequest),
                };
                let _ = workflow;
                (id, document.header.state.clone(), transition)
            }
        };
        let tx = guarded.transaction();
        let document =
            proposal_store::load_document(tx, id, proposal_store::DocumentLock::None).await?;
        if let Some(error) = terminal_error {
            // An application refusal is the outcome of the requested Apply,
            // not a Proposal workflow transition. Commit its durable marker
            // and terminal audit without advertising a lifecycle event that
            // observers could mistake for a successful state transition.
            let entry = self.proposal_terminal(
                &input,
                &binding,
                &document,
                TerminalAuditOutcome::Refused,
                0,
                &[],
                ProposalReadDisclosure::default(),
                None,
                None,
                Vec::new(),
                None,
            )?;
            if tokio::time::Instant::now() >= deadline {
                return Err(MutationError::Unavailable);
            }
            check_current_proposal_grant(input.authority)?;
            if input.operation == ProposalAuthorityOperation::Lifecycle(ProposalOperation::Apply) {
                checked_task_authority
                    .ok_or(MutationError::Unavailable)?
                    .verify_current()?;
            }
            guarded
                .commit()
                .await
                .map_err(|_| MutationError::CommitUnresolved)?;
            self.audit
                .append(entry)
                .await
                .map_err(|_| MutationError::CommitUnresolved)?;
            return Err(error);
        }
        let workflow = proposal_store::load(tx, &action.id, id, false).await?;
        // A Proposal event names its public resource, as Scheduling names an
        // appointment; record hooks keep their hashed record reference.
        let reference = format!("/v1/proposals/{id}");
        let event_source = self.event_source();
        crate::proposal_events::insert_proposal_lifecycle_event(
            tx,
            registry,
            Some(action),
            self.event_destinations.as_deref(),
            crate::proposal_events::ProposalLifecycleEvent {
                action_id: &action.id,
                action_revision: &document.action_revision,
                proposal_id: id,
                version: workflow.current_version().get(),
                revision: workflow.workflow_revision().get(),
                from_state: &from_state,
                state: workflow.state().as_storage(),
                transition,
                message_from: message_id
                    .map(|_| crate::proposal_messages::Side::of(input.authority.party).as_str()),
                effect_digest: workflow
                    .current_proposal()
                    .map(|proposal| proposal.effect_digest().as_str()),
                from_blocked_reason: None,
                authority_kind: if input.authority.is_system() {
                    "system"
                } else {
                    "caller"
                },
                system_grant_revision: input.authority.system_grant_revision(),
                turn: current_turn(tx, &document, workflow.current_proposal()).await?,
                reference: &reference,
                package_revision: &self.expected.activation_id,
                schema_fingerprint: &self.expected.schema_fingerprint,
                source: &event_source,
            },
        )
        .await?;
        let review_receipt = if input.message.is_some() {
            self.message_review_receipt(&mut guarded, registry, action, &document, &input)
                .await?
        } else {
            None
        };
        let (mut value, thread_side) = match review_receipt {
            Some(review) => (review, Some(Side::of(input.authority.party))),
            None => {
                self.proposal_public_projection(
                    &mut guarded,
                    registry,
                    &document,
                    input.claims,
                    input.authority,
                    input.correlation.request_instant(),
                )
                .await?
            }
        };
        if input.message.is_some() && thread_side.is_none() {
            return Err(MutationError::Unavailable);
        }
        if let Some((entry, _)) = &added_form_entry {
            value["formEntryId"] = json!(entry);
        }
        if let Some(summary) = &hierarchy_moves.visible {
            value["hierarchyMove"] =
                serde_json::to_value(summary).map_err(|_| MutationError::Unavailable)?;
        }
        // An Apply is kept against each Record it wrote, and any other step
        // against each Record the Proposal is about.
        crate::subject_access_log::record_action_writes(
            guarded.transaction(),
            registry,
            &input.authority.common,
            applied_records.unwrap_or_else(|| {
                document
                    .input_targets
                    .iter()
                    .map(|(record_type, id)| (record_type.clone(), id.to_string()))
                    .collect()
            }),
            &format!(
                "proposals.{}.{}",
                action.id,
                proposal_operation_name(input.operation)
            ),
            &self.expected,
            input.correlation,
            &self.audit,
        )
        .await
        .map_err(|()| MutationError::Unavailable)?;
        let mut headers = BTreeMap::from([
            (
                PermittedResponseHeader::ContentType,
                b"application/json".to_vec(),
            ),
            (
                PermittedResponseHeader::Etag,
                self.proposal_etag(&document, input.authority)?.into_bytes(),
            ),
        ]);
        if input.operation == ProposalAuthorityOperation::Start {
            headers.insert(
                PermittedResponseHeader::Location,
                format!("/v1/proposals/{id}").into_bytes(),
            );
        }
        let (held, disclosure) = hold_proposal_response(
            if input.operation == ProposalAuthorityOperation::Start {
                201
            } else {
                200
            },
            value,
            headers,
            thread_side,
        )?;
        insert_result(
            guarded.transaction(),
            &binding,
            &StoredResultMetadata::Proposal {
                record_reference: reference,
                record_revision: document.header.workflow_revision,
                submission_version: document.header.submission_version,
                result_count,
                thread_side,
            },
            &held,
        )
        .await?;
        proposal_store::link_idempotency_result(
            guarded.transaction(),
            &binding.key_reference,
            &action.id,
            id,
            document.header.submission_version,
            &binding_revision,
        )
        .await?;
        let entry = self.proposal_terminal(
            &input,
            &binding,
            &document,
            TerminalAuditOutcome::Committed,
            result_count,
            &changed_inputs,
            disclosure,
            bound_subject.as_deref(),
            added_form_entry,
            membership.as_ref().map_or_else(
                || write_audited_memberships.clone(),
                ProposalMembershipLocks::audited_memberships,
            ),
            hierarchy_moves.audited,
        )?;
        // A write records which message and which side, never its text.
        let entry = match message_id {
            Some(message_id) => {
                let mut record = entry.record().clone();
                record["messageId"] = json!(message_id);
                record["messageFrom"] =
                    json!(crate::proposal_messages::Side::of(input.authority.party).as_str());
                AuditEntry::response(
                    crate::audit::AUDIT_SCHEMA,
                    input.correlation.request_id().to_string(),
                    record,
                )
            }
            None => entry,
        };
        if tokio::time::Instant::now() >= deadline {
            return Err(MutationError::Unavailable);
        }
        if input.operation == ProposalAuthorityOperation::Lifecycle(ProposalOperation::Apply) {
            let frozen = workflow
                .current_proposal()
                .ok_or(MutationError::PreconditionFailed)?;
            verify_proposal_evidence(action, frozen, admission, commit_evidence)?;
            verify_current_approval(id, frozen, review_evidence)?;
            if let Some(lease) = &input.executor_lease {
                let tx = guarded.transaction();
                self.verify_executor_lease(tx, &input, frozen).await?;
                let application = workflow.application().ok_or(MutationError::Unavailable)?;
                let application_id = Uuid::parse_str(application.application_id().as_str())
                    .map_err(|_| MutationError::Unavailable)?;
                let changed=tx.execute("UPDATE registry_internal.registry_proposal_application_jobs
                    SET state='applied',application_id=$6,claim_token=NULL,last_error_code=NULL,updated_at=clock_timestamp()
                    WHERE action_id=$1 AND proposal_id=$2 AND submission_version=$3
                      AND job_id=$4 AND claim_token=$5 AND state='applying' AND next_attempt_at>clock_timestamp()",
                    &[&action.id,&id,&document.header.submission_version,&lease.job_id,&lease.claim_token,&application_id])
                    .await.map_err(map_database_error)?;
                if changed != 1 {
                    return Err(MutationError::PreconditionFailed);
                }
            }
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(MutationError::Unavailable);
        }
        check_current_proposal_grant(input.authority)?;
        if input.operation == ProposalAuthorityOperation::Lifecycle(ProposalOperation::Apply) {
            checked_task_authority
                .ok_or(MutationError::Unavailable)?
                .verify_current()?;
        }
        if input.operation == ProposalAuthorityOperation::Lifecycle(ProposalOperation::Apply) {
            self.observe_native_mutation_checkpoint(NativeMutationOperation::Proposal)
                .await?;
        }
        self.proposal_fault_for_test()
            .fail_at(MutationFaultPoint::BeforeCommit)?;
        guarded
            .commit()
            .await
            .map_err(|_| MutationError::CommitUnresolved)?;
        self.audit
            .append(entry)
            .await
            .map_err(|_| MutationError::CommitUnresolved)?;
        Ok(MutationOutcome {
            response: held,
            replayed: false,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn proposal_terminal(
        &self,
        input: &ProposalMutationInput<'_>,
        binding: &crate::idempotency::ResolvedIdempotencyBinding,
        document: &ProposalDocument,
        outcome: TerminalAuditOutcome,
        count: u16,
        changed_inputs: &[String],
        disclosure: ProposalReadDisclosure,
        bound_subject: Option<&str>,
        added_form_entry: Option<(Uuid, Vec<String>)>,
        memberships: Vec<crate::audit::AuditedMembershipRow>,
        hierarchy_move: Option<crate::hierarchy::HierarchyMoveSummary>,
    ) -> Result<AuditEntry, MutationError> {
        let terminal = TerminalAudit {
            context: input.authority.common.audit_context().cloned(),
            outcome,
            method: HttpMethod::Post,
            operation_id: format!(
                "proposals.{}.{}",
                document.action_id,
                proposal_operation_name(input.operation)
            ),
            entity_id: None,
            action_id: Some(document.action_id.clone()),
            package_revision: self.expected.activation_id.clone(),
            selected_access_profile: input.authority.common.access_profile().to_owned(),
            purpose_present: input.authority.common.purpose().is_some(),
            principal_reference: Some(binding.principal_reference.clone()),
            record_reference: None,
            record_revision: None,
            result_count: Some(usize::from(count)),
            field_set_reference: disclosure.field_set_reference.map(str::to_owned),
            acting_for: input.authority.common.acting_for(),
            memberships,
            hierarchy_move,
            correlation: input.correlation.clone(),
        };
        let entry = if outcome == TerminalAuditOutcome::Refused {
            terminal_entry(self.audit.profile(), terminal)
        } else {
            action_terminal_entry(
                self.audit.profile(),
                terminal,
                &format!(
                    "proposal:{}:{}",
                    document.proposal_id, document.header.workflow_revision
                ),
            )
        }?;
        let mut record = entry.record().clone();
        if outcome == TerminalAuditOutcome::Committed
            && matches!(
                input.operation,
                ProposalAuthorityOperation::Lifecycle(
                    ProposalOperation::Edit | ProposalOperation::Revise | ProposalOperation::Rebase
                )
            )
        {
            record["changedInputs"] = json!(changed_inputs);
        }
        if let (Some((entry, ids)), Some(form)) = (added_form_entry, &input.form) {
            record["additionalFormId"] = json!(form.id);
            record["formEntryId"] = json!(entry);
            record["formInputIds"] = json!(ids);
        }
        if let Some(answer) = &input.answer {
            record["reviewAskId"] = json!(answer.ask_id);
            record["citedAdditionIds"] = json!(answer.body.additions);
        }
        record["authorityKind"] = json!(if input.authority.is_system() {
            "system"
        } else {
            "caller"
        });
        if let Some(revision) = input.authority.system_grant_revision() {
            record["systemApplyGrantRevision"] = json!(revision);
        }
        if let Some(party) = input.authority.party {
            record["partyRole"] = json!(party);
        }
        // An Apply in the actor's own right, or by the system, names the
        // party the Proposal recorded. It carries no basis: the caller did
        // not name the party.
        if let (
            ProposalAuthorityOperation::Lifecycle(ProposalOperation::Apply),
            None,
            Some(party),
        ) = (
            input.operation,
            input.authority.common.acting_for(),
            document.header.acting_for_party,
        ) {
            record["actingForReference"] = json!(crate::audit::acting_for_reference(
                &self.audit.profile().key_hasher(),
                &self.expected.activation_id,
                party,
            )?);
        }
        if let Some(pseudonym) = bound_subject {
            record["subjectPseudonym"] = json!(pseudonym);
        }
        Ok(disclosure.annotate(
            registry_platform_audit::AuditEntry::response(
                crate::audit::AUDIT_SCHEMA,
                input.correlation.request_id().to_string(),
                record,
            ),
            input.correlation,
        ))
    }

    async fn authorize_start_inputs(
        &self,
        guarded: &mut crate::postgres::GuardedTransaction<'_>,
        registry: &CompiledRegistry,
        action: &CompiledAction,
        document: &ProposalDocument,
        authority: &ProposalAuthority,
    ) -> Result<(), MutationError> {
        let mut current = Vec::new();
        for (entity_id, id) in &document.input_targets {
            let entity = registry
                .entities()
                .get(entity_id)
                .ok_or(MutationError::InvalidRequest)?;
            let phase = if matches!(
                authority.operation,
                ProposalAuthorityOperation::Start
                    | ProposalAuthorityOperation::Lifecycle(ProposalOperation::Submit)
            ) {
                ProposalTargetPhase::Preparation
            } else {
                ProposalTargetPhase::Inspection
            };
            authority
                .install_target(
                    guarded.transaction(),
                    registry,
                    document.proposal_id,
                    u32::try_from(document.header.submission_version)
                        .map_err(|_| MutationError::Unavailable)?,
                    phase,
                    entity_id,
                    *id,
                    Operation::Get,
                    &proposal_read_fields(action, &entity.id),
                    None,
                    None,
                )
                .await
                .map_err(|_| MutationError::PreconditionFailed)?;
            let row = load_admitted_proposal_row(guarded, authority, entity, *id, true).await?;
            if document.header.acting_for_party.is_some() {
                current.push((entity_id.as_str(), *id, row.data));
            }
        }
        check_party_scope(
            registry,
            document.header.acting_for_party,
            document.header.party_scope.as_ref(),
            current.iter().map(|(kind, id, data)| (*kind, *id, data)),
            [],
        )?;
        Ok(())
    }

    #[allow(clippy::type_complexity)]
    #[allow(clippy::too_many_arguments)]
    async fn load_submission_bases(
        &self,
        guarded: &mut crate::postgres::GuardedTransaction<'_>,
        registry: &CompiledRegistry,
        action: &CompiledAction,
        document: &ProposalDocument,
        authority: &ProposalAuthority,
        resolved: &proposal_prepare::ResolvedProposalTargets<'_>,
        input: &Map<String, Value>,
        trusted_now: time::OffsetDateTime,
    ) -> Result<
        (
            proposal_prepare::ProposalPatchBases,
            BTreeMap<String, (Uuid, i64, Map<String, Value>)>,
            Option<Value>,
        ),
        MutationError,
    > {
        let (policy_kind, policy_profile) = authority.policy_role();
        let mut guards = BTreeMap::new();
        let mut needed = resolved
            .records
            .iter()
            .filter(|(_, operation)| **operation == Operation::Patch)
            .map(|(key, _)| key.clone())
            .collect::<BTreeSet<_>>();
        needed.extend(document.input_targets.iter().cloned());
        for guard in &action.requires {
            let id = input
                .get(&guard.input)
                .and_then(Value::as_str)
                .and_then(|id| Uuid::parse_str(id).ok())
                .ok_or(MutationError::InvalidRequest)?;
            needed.insert((guard.entity_id.clone(), id));
        }
        let mut rows = BTreeMap::new();
        let mut failed_guards = BTreeMap::new();
        for (entity_id, id) in needed {
            let entity = registry
                .entities()
                .get(&entity_id)
                .ok_or(MutationError::InvalidRequest)?;
            authority
                .install_target(
                    guarded.transaction(),
                    registry,
                    document.proposal_id,
                    u32::try_from(document.header.submission_version)
                        .map_err(|_| MutationError::Unavailable)?,
                    ProposalTargetPhase::Preparation,
                    &entity_id,
                    id,
                    Operation::Get,
                    &proposal_read_fields(action, &entity.id),
                    None,
                    None,
                )
                .await
                .map_err(|_| MutationError::PreconditionFailed)?;
            guarded
                .switch_policy_role(policy_kind, policy_profile)
                .await
                .map_err(|_| MutationError::Unavailable)?;
            let checked = async {
                let tx = guarded.transaction();
                let row = load_proposal_row(tx, entity, id, true).await?;
                require_proposal_target_snapshot(tx, authority, entity, id, &row.data).await?;
                // Row security shows only the target installed last, so a guard
                // reads its Record here, before the next target replaces it. A
                // failed guard is answered after every target is read, so it never
                // hides that another target is refused.
                for (position, guard) in action.requires.iter().enumerate() {
                    if guard.entity_id != entity_id
                        || input
                            .get(&guard.input)
                            .and_then(Value::as_str)
                            .and_then(|value| Uuid::parse_str(value).ok())
                            != Some(id)
                    {
                        continue;
                    }
                    match verify_guard_sql(
                        tx,
                        entity,
                        guard,
                        id,
                        input,
                        row.record_revision,
                        Some(row.record_revision),
                        registry,
                        trusted_now,
                    )
                    .await
                    {
                        Ok(()) => {}
                        Err(error @ MutationError::ProposalGuardFailed(_)) => {
                            failed_guards.insert(position, error);
                        }
                        Err(error) => return Err(error),
                    }
                }
                Ok(row)
            }
            .await;
            let row = guarded
                .leave_policy_role(checked, MutationError::Unavailable)
                .await?;
            rows.insert((entity_id, id), (row.record_revision, row.data));
        }
        if let Some((_, error)) = failed_guards.pop_first() {
            return Err(error);
        }
        for guard in &action.requires {
            let id = input
                .get(&guard.input)
                .and_then(Value::as_str)
                .and_then(|id| Uuid::parse_str(id).ok())
                .ok_or(MutationError::InvalidRequest)?;
            let (revision, row) = rows[&(guard.entity_id.clone(), id)].clone();
            guards.insert(guard.input.clone(), (id, revision, row));
        }
        for input_id in crate::commit_evidence::target_fields(&action.commit_evidence).keys() {
            let entity = reference_input_entity(action, input_id)?;
            let id = input
                .get(input_id)
                .and_then(Value::as_str)
                .and_then(|id| Uuid::parse_str(id).ok())
                .ok_or(MutationError::InvalidRequest)?;
            let (revision, row) = rows
                .get(&(entity.to_owned(), id))
                .ok_or(MutationError::PreconditionFailed)?
                .clone();
            guards.insert(input_id.clone(), (id, revision, row));
        }
        // The `field` form of a subject reads the referenced Record's field
        // under the same Preparation read a commit guard uses. The value is
        // compared and hashed, never returned to the submitter.
        let subject_field = match &action.execution {
            CompiledActionExecution::Proposal { proposal } => match &proposal.subject {
                Some(crate::contract::ProposalSubjectSource {
                    input: input_id,
                    field: Some(field),
                }) => {
                    let entity = reference_input_entity(action, input_id)?;
                    let id = input
                        .get(input_id)
                        .and_then(Value::as_str)
                        .and_then(|id| Uuid::parse_str(id).ok())
                        .ok_or(MutationError::InvalidRequest)?;
                    let (_, row) = rows
                        .get(&(entity.to_owned(), id))
                        .ok_or(MutationError::PreconditionFailed)?;
                    Some(row.get(field).cloned().unwrap_or(Value::Null))
                }
                _ => None,
            },
            CompiledActionExecution::Immediate => None,
        };
        Ok((rows, guards, subject_field))
    }

    /// Bind the Proposal's subject at Submit, or confirm the bound one. The
    /// subject is the declared input's value, or the field the reference
    /// input's Record holds. A Submit that names someone other than the
    /// submitter needs `submitsFor: anyone`. Returns the subject pseudonym
    /// audit records when this Submit bound it.
    async fn bind_proposal_subject(
        &self,
        tx: &Transaction<'_>,
        action: &CompiledAction,
        document: &ProposalDocument,
        authority: &ProposalAuthority,
        values: &Map<String, Value>,
        subject_field: Option<Value>,
    ) -> Result<Option<String>, MutationError> {
        let CompiledActionExecution::Proposal { proposal } = &action.execution else {
            return Err(MutationError::InvalidRequest);
        };
        let Some(subject) = &proposal.subject else {
            return Ok(None);
        };
        let declared = action
            .inputs
            .iter()
            .find(|input| input.id == subject.input)
            .ok_or(MutationError::InvalidRequest)?;
        let at_input = || {
            MutationError::InvalidRequestAt(crate::problem_location::RequestLocation::action_input(
                &declared.api_name,
            ))
        };
        let value = match subject_field {
            Some(field) => field,
            None => values.get(&subject.input).cloned().unwrap_or(Value::Null),
        };
        let value = value.as_str().unwrap_or_default();
        // A submitter who files only for themselves learns one thing: whether
        // the subject is them. An empty value answers as anyone else does.
        if value != authority.common.principal() && !authority.submits_for_anyone {
            return Err(MutationError::ProposalSubjectNotCaller);
        }
        if value.is_empty() {
            return Err(at_input());
        }
        let reference = self.proposal_subject_reference(value);
        match &document.header.subject_reference {
            Some(stored) if *stored == reference => Ok(None),
            Some(_) => Err(MutationError::ProposalSubjectChanged),
            None => {
                proposal_store::bind_subject(tx, &action.id, document.proposal_id, &reference)
                    .await?;
                Ok(Some(self.proposal_subject_pseudonym(value)?))
            }
        }
    }

    async fn lock_apply_memberships(
        &self,
        guarded: &mut crate::postgres::GuardedTransaction<'_>,
        registry: &CompiledRegistry,
        action: &CompiledAction,
        authority: &ProposalAuthority,
        id: Uuid,
    ) -> Result<Option<ProposalMembershipLocks>, MutationError> {
        use super::membership::{keys_for_row, MembershipLocks};

        let document = proposal_store::load_document(
            guarded.transaction(),
            id,
            proposal_store::DocumentLock::None,
        )
        .await?;
        self.check_proposal_visibility_guarded(guarded, registry, &document, authority)
            .await?;
        if document.header.state != "submitted" || document.header.current_proposal_erased {
            return Ok(None);
        }
        let workflow =
            proposal_store::load(guarded.transaction(), &document.action_id, id, false).await?;
        let frozen = workflow
            .current_proposal()
            .ok_or(MutationError::PreconditionFailed)?;
        let targets = proposal_store::load_targets(
            guarded.transaction(),
            &document.action_id,
            id,
            document.header.submission_version,
        )
        .await?;
        proposal_prepare::validate_frozen_targets(registry, action, frozen, &targets)?;

        let profile = authority.common.access_profile();
        let (policy_kind, policy_profile) = authority.policy_role();
        let mut needed = BTreeSet::new();
        let mut observed = BTreeMap::new();
        let mut proofs = BTreeSet::new();
        let mut sources = BTreeSet::new();
        let mut audited = BTreeSet::new();
        for ((entity_id, record_id), revision) in frozen_scope(frozen)? {
            let boundaries = authority.target_membership(&entity_id);
            if boundaries.is_empty() {
                continue;
            }
            let entity = &registry.entities()[&entity_id];
            authority
                .install_target(
                    guarded.transaction(),
                    registry,
                    id,
                    frozen.version().get(),
                    ProposalTargetPhase::Application,
                    &entity_id,
                    record_id,
                    Operation::Get,
                    &proposal_read_fields(action, &entity_id),
                    revision,
                    Some(frozen.effect_digest().as_str()),
                )
                .await
                .map_err(target_install_error)?;
            let row = load_proposal_row_as(
                guarded,
                policy_kind,
                policy_profile,
                entity,
                record_id,
                false,
            )
            .await?;
            let keys = keys_for_row(boundaries, Some(record_id), &row.data);
            for (boundary, field_keys) in boundaries.iter().zip(&keys) {
                MembershipLocks::collect_many(&mut needed, profile, boundary, field_keys);
            }
            observed.insert((entity_id, record_id), keys);
        }
        for target in &targets {
            let boundaries = authority.target_membership(&target.entity_id);
            for (boundary, field_keys) in
                boundaries
                    .iter()
                    .zip(keys_for_row(boundaries, None, &target.after))
            {
                MembershipLocks::collect_many(&mut needed, profile, boundary, &field_keys);
            }
        }
        // The shared package lock is already held. Take source locks before
        // locking the Proposal state or any target row.
        guarded
            .switch_policy_role(policy_kind, policy_profile)
            .await
            .map_err(|_| MutationError::Unavailable)?;
        let locks = MembershipLocks::acquire(guarded.transaction(), needed).await;
        let locks = guarded
            .leave_policy_role(locks, MutationError::Unavailable)
            .await?;
        let mut admit = |entity: &str, keys: &[Vec<Option<Uuid>>]| {
            let boundaries = authority.target_membership(entity);
            if !boundaries
                .iter()
                .zip(keys)
                .all(|(boundary, field_keys)| locks.allows_any(profile, boundary, field_keys))
            {
                return false;
            }
            for (boundary, field_keys) in boundaries.iter().zip(keys) {
                let helper = if boundary.is_within() {
                    crate::membership::within_target_function_name(
                        profile,
                        &boundary.membership_entity,
                    )
                } else {
                    crate::membership::target_function_name(profile, &boundary.membership_entity)
                };
                if let Some(key) = field_keys.iter().copied().flatten().find(|candidate| {
                    locks
                        .locked_row(profile, boundary, Some(*candidate))
                        .is_some()
                }) {
                    proofs.insert((helper, key));
                    sources.insert(boundary.membership_entity.clone());
                    if let Some(row) = locks.locked_row(profile, boundary, Some(key)) {
                        audited.insert(row);
                    }
                }
            }
            true
        };
        for ((entity, _), keys) in &observed {
            if !admit(entity, keys) {
                return Err(MutationError::MembershipPreconditionFailed);
            }
        }
        let mut candidate_refusal = None;
        let mut target_after_keys = Vec::with_capacity(targets.len());
        for target in &targets {
            let after_keys = keys_for_row(
                authority.target_membership(&target.entity_id),
                None,
                &target.after,
            );
            let admitted = admit(&target.entity_id, &after_keys);
            if !admitted {
                if target.operation != Operation::Patch {
                    candidate_refusal = Some(MutationError::MembershipPreconditionFailed);
                } else if candidate_refusal.is_none() {
                    candidate_refusal = Some(MutationError::MembershipWriteOutsideBoundary);
                }
            }
            target_after_keys.push((admitted, after_keys));
        }
        for (target, (admitted, after_keys)) in targets.iter().zip(target_after_keys) {
            if !admitted || target.operation != Operation::Patch {
                continue;
            }
            let Some(before_keys) = observed.get(&(target.entity_id.clone(), target.record_id))
            else {
                continue;
            };
            let boundaries = authority.target_membership(&target.entity_id);
            for ((boundary, before_field_keys), after_field_keys) in
                boundaries.iter().zip(before_keys).zip(&after_keys)
            {
                if !boundary.is_within() {
                    continue;
                }
                let helper = crate::membership::within_target_function_name(
                    profile,
                    &boundary.membership_entity,
                );
                for (before_key, after_key) in before_field_keys.iter().zip(after_field_keys) {
                    if before_key != after_key {
                        let before_ok = before_key.is_none_or(|key| {
                            locks.locked_row(profile, boundary, Some(key)).is_some()
                        });
                        let after_ok = after_key.is_some_and(|key| {
                            locks.locked_row(profile, boundary, Some(key)).is_some()
                        });
                        if !before_ok || !after_ok {
                            candidate_refusal
                                .get_or_insert(MutationError::MembershipWriteOutsideBoundary);
                        } else {
                            for key in before_key.iter().copied().chain(*after_key) {
                                proofs.insert((helper.clone(), key));
                                sources.insert(boundary.membership_entity.clone());
                                if let Some(row) = locks.locked_row(profile, boundary, Some(key)) {
                                    audited.insert(row);
                                }
                            }
                        }
                    }
                }
            }
        }
        Ok(Some(ProposalMembershipLocks {
            document_revision: document.header.workflow_revision,
            observed,
            candidate_refusal,
            proofs,
            sources,
            audited,
        }))
    }

    async fn lock_write_memberships(
        &self,
        guarded: &mut crate::postgres::GuardedTransaction<'_>,
        registry: &CompiledRegistry,
        action: &CompiledAction,
        input: &ProposalMutationInput<'_>,
    ) -> Result<Vec<crate::audit::AuditedMembershipRow>, MutationError> {
        use super::membership::{keys_for_row, MembershipLocks};

        let authorities: Vec<&ProposalAuthority> = std::iter::once(input.authority)
            .chain(input.rebase_start_authority)
            .filter(|authority| !authority.target_memberships().is_empty())
            .collect();
        if authorities.is_empty() {
            return Ok(Vec::new());
        }
        let document = match input.proposal_id {
            Some(id) => Some(
                proposal_store::load_document(
                    guarded.transaction(),
                    id,
                    proposal_store::DocumentLock::None,
                )
                .await?,
            ),
            None => None,
        };
        // A request naming another party than the Proposal records is refused
        // the same concealed way as the document check, before any lock probe
        // can answer for a target it may not read. A Rebase authorises its
        // replacement targets through the Start authority, so that authority
        // must name the recorded party too.
        if let Some(document) = &document {
            for authority in std::iter::once(input.authority).chain(input.rebase_start_authority) {
                if let Some(error) = proposal_party_mismatch(document, authority) {
                    if error == MutationError::ActingForNotApplicable {
                        self.check_proposal_visibility_guarded(
                            guarded,
                            registry,
                            document,
                            input.authority,
                        )
                        .await?;
                    }
                    return Err(error);
                }
            }
        }
        let values = input
            .input
            .as_ref()
            .or_else(|| document.as_ref().and_then(|doc| doc.input.as_ref()));
        let mut needed = BTreeSet::new();
        let mut collected: Vec<(&str, &crate::model::CompiledMembershipBoundary, Uuid)> =
            Vec::new();
        let mut record_targets: BTreeSet<(String, Uuid)> = BTreeSet::new();
        if let Some(doc) = &document {
            record_targets.extend(doc.input_targets.iter().cloned());
        }
        if let Some(values) = values {
            record_targets.extend(input_targets(action, values)?);
        }
        for authority in &authorities {
            let profile = authority.common.access_profile();
            if let Some(party) = authority.common.acting_for() {
                for boundary in authority.target_memberships().values().flatten() {
                    MembershipLocks::collect(&mut needed, profile, boundary, Some(party));
                    collected.push((profile, boundary, party));
                }
                continue;
            }
            for (entity_id, record_id) in &record_targets {
                let boundaries = authority.target_membership(entity_id);
                if boundaries.is_empty() {
                    continue;
                }
                let mut needs_row = false;
                for boundary in boundaries {
                    let fields = boundary.target_fields();
                    if fields.contains(&crate::membership::CANONICAL_ID) {
                        MembershipLocks::collect(&mut needed, profile, boundary, Some(*record_id));
                        collected.push((profile, boundary, *record_id));
                    }
                    if fields
                        .iter()
                        .any(|field| *field != crate::membership::CANONICAL_ID)
                    {
                        needs_row = true;
                    }
                }
                if needs_row {
                    // A target named only by the new input has no stored row
                    // to read yet: it is checked against the caller's grant
                    // when the document is.
                    let Some(doc) = &document else {
                        continue;
                    };
                    let entity = registry
                        .entities()
                        .get(entity_id)
                        .ok_or(MutationError::Unavailable)?;
                    let row = read_admitting_row(
                        guarded, registry, action, authority, doc, entity, *record_id,
                    )
                    .await
                    .map_err(|error| proposal_mutation_target_error(input.operation, error))?;
                    let keys = keys_for_row(boundaries, Some(*record_id), &row.data);
                    for (boundary, field_keys) in boundaries.iter().zip(keys) {
                        for key in field_keys.into_iter().flatten() {
                            MembershipLocks::collect(&mut needed, profile, boundary, Some(key));
                            collected.push((profile, boundary, key));
                        }
                    }
                }
            }
            if let Some(values) = values {
                for effect in &action.effects {
                    if effect.operation != Operation::Create {
                        continue;
                    }
                    let boundaries = authority.target_membership(&effect.target.entity_id);
                    if boundaries.is_empty() {
                        continue;
                    }
                    for mutation in &effect.mutations {
                        if let crate::model::CompiledPlanMutation::Set {
                            field,
                            value: crate::model::CompiledPlanValue::FromInput { input: input_id },
                        } = mutation
                        {
                            if let Some(key) = values
                                .get(input_id)
                                .and_then(Value::as_str)
                                .and_then(|text| Uuid::parse_str(text).ok())
                            {
                                for boundary in boundaries
                                    .iter()
                                    .filter(|b| b.target_fields().contains(&field.as_str()))
                                {
                                    MembershipLocks::collect(
                                        &mut needed,
                                        profile,
                                        boundary,
                                        Some(key),
                                    );
                                    collected.push((profile, boundary, key));
                                }
                            }
                        }
                    }
                }
            }
        }
        if needed.is_empty() {
            return Ok(Vec::new());
        }
        let (policy_kind, policy_profile) = input.authority.policy_role();
        guarded
            .switch_policy_role(policy_kind, policy_profile)
            .await
            .map_err(|_| MutationError::Unavailable)?;
        let locks = MembershipLocks::acquire(guarded.transaction(), needed).await;
        let locks = guarded
            .leave_policy_role(locks, MutationError::Unavailable)
            .await?;
        let mut audited = BTreeSet::new();
        for (profile, boundary, key) in collected {
            if let Some(row) = locks.locked_row(profile, boundary, Some(key)) {
                audited.insert(row);
            }
        }
        Ok(audited.into_iter().collect())
    }

    #[allow(clippy::too_many_arguments)]
    async fn lock_frozen_scope(
        &self,
        guarded: &mut crate::postgres::GuardedTransaction<'_>,
        registry: &CompiledRegistry,
        action: &CompiledAction,
        document: &ProposalDocument,
        authority: &ProposalAuthority,
        frozen: &crate::proposal_workflow::ProposalSnapshot,
        membership: Option<&ProposalMembershipLocks>,
        refused_before_guards: bool,
        snapshots: &[ProposalTargetSnapshot],
    ) -> Result<proposal_prepare::ProposalPatchBases, MutationError> {
        let (policy_kind, policy_profile) = authority.policy_role();
        let mut current = BTreeMap::new();
        let targets = frozen_scope(frozen)?;
        for ((entity_id, id), revision) in targets {
            let entity = registry
                .entities()
                .get(&entity_id)
                .ok_or(MutationError::PreconditionFailed)?;
            authority
                .install_target(
                    guarded.transaction(),
                    registry,
                    document.proposal_id,
                    frozen.version().get(),
                    ProposalTargetPhase::Application,
                    &entity_id,
                    id,
                    Operation::Get,
                    &proposal_read_fields(action, &entity_id),
                    revision,
                    Some(frozen.effect_digest().as_str()),
                )
                .await
                .map_err(|_| MutationError::PreconditionFailed)?;
            let row = load_proposal_row_as(guarded, policy_kind, policy_profile, entity, id, true)
                .await?;
            if let Some(expected) =
                membership.and_then(|locks| locks.observed.get(&(entity_id.clone(), id)))
            {
                if super::membership::keys_for_row(
                    authority.target_membership(&entity_id),
                    Some(id),
                    &row.data,
                ) != *expected
                {
                    return Err(MutationError::PreconditionFailed);
                }
            }
            if !authority
                .authorizes_snapshot(entity, id, &row.data)
                .map_err(|_| MutationError::PreconditionFailed)?
            {
                return Err(MutationError::PreconditionFailed);
            }
            // A stale Patch base takes precedence over a pre-guard candidate,
            // boundary or disclosure refusal, and over a party refusal, which
            // can prevent reaching the effect loop. Without one of them the
            // guards answer first, so a failed guard keeps its name.
            if (document.header.acting_for_party.is_some() || refused_before_guards)
                && snapshots.iter().any(|snapshot| {
                    snapshot.entity_id == entity_id
                        && snapshot.record_id == id
                        && snapshot.expected_revision.is_some_and(|revision| {
                            revision != row.record_revision
                                || snapshot.before.as_ref() != Some(&row.data)
                        })
                })
            {
                return Err(MutationError::ProposalTargetChanged);
            }
            if document.header.acting_for_party.is_some() {
                current.insert((entity_id, id), (row.record_revision, row.data));
            }
        }
        Ok(current)
    }

    /// Evaluate the frozen commit guards against the current Records, once
    /// [`admit_frozen_rules`] admits them.
    #[allow(clippy::too_many_arguments)]
    async fn verify_frozen_guards(
        &self,
        guarded: &mut crate::postgres::GuardedTransaction<'_>,
        registry: &CompiledRegistry,
        action: &CompiledAction,
        document: &ProposalDocument,
        authority: &ProposalAuthority,
        frozen: &crate::proposal_workflow::ProposalSnapshot,
        admission: Option<crate::proposal_retention::SubmissionAdmission>,
        trusted_now: time::OffsetDateTime,
    ) -> Result<(), MutationError> {
        let (policy_kind, policy_profile) = authority.policy_role();
        let preconditions = frozen.application_preconditions()?;
        admit_frozen_rules(
            admission,
            preconditions
                .map(|guards| guards.contract.as_slice())
                .unwrap_or(&[]),
            &crate::model::without_labels(&action.requires),
        )?;
        let Some(preconditions) = preconditions else {
            return Ok(());
        };
        preconditions.validate().map_err(workflow_error)?;
        let input = preconditions.input_values.clone().into_iter().collect();
        for target in &preconditions.targets {
            let entity = registry
                .entities()
                .get(&target.entity_id)
                .ok_or(MutationError::PreconditionFailed)?;
            let id = Uuid::parse_str(target.record_id.as_str())
                .map_err(|_| MutationError::PreconditionFailed)?;
            authority
                .install_target(
                    guarded.transaction(),
                    registry,
                    document.proposal_id,
                    frozen.version().get(),
                    ProposalTargetPhase::Application,
                    &entity.id,
                    id,
                    Operation::Get,
                    &proposal_read_fields(action, &entity.id),
                    Some(target.expected_revision),
                    Some(frozen.effect_digest().as_str()),
                )
                .await
                .map_err(|_| MutationError::PreconditionFailed)?;
            guarded
                .switch_policy_role(policy_kind, policy_profile)
                .await
                .map_err(|_| MutationError::Unavailable)?;
            // The guards read the Record again under the same policy role.
            let checked = async {
                let tx = guarded.transaction();
                let row = load_proposal_row(tx, entity, id, true).await?;
                if !authority
                    .authorizes_snapshot(entity, id, &row.data)
                    .map_err(|_| MutationError::PreconditionFailed)?
                {
                    return Err(MutationError::PreconditionFailed);
                }
                for guard in preconditions
                    .contract
                    .iter()
                    .filter(|guard| guard.input == target.id)
                {
                    if guard.revision_unchanged && row.record_revision != target.expected_revision {
                        return Err(MutationError::ProposalTargetChanged);
                    }
                    verify_guard_sql(
                        tx,
                        entity,
                        guard,
                        id,
                        &input,
                        row.record_revision,
                        Some(target.expected_revision),
                        registry,
                        trusted_now,
                    )
                    .await
                    .map_err(|error| restore_guard_label(error, action))?;
                }
                Ok(row)
            }
            .await;
            let row = guarded
                .leave_policy_role(checked, MutationError::Unavailable)
                .await?;
            if let Some(fields) =
                crate::commit_evidence::target_fields(&preconditions.evidence).get(&target.id)
            {
                if fields
                    .iter()
                    .any(|field| row.data.get(field) != target.values.get(field))
                {
                    return Err(MutationError::ProposalTargetChanged);
                }
            }
        }
        Ok(())
    }

    async fn verify_executor_lease(
        &self,
        tx: &Transaction<'_>,
        input: &ProposalMutationInput<'_>,
        frozen: &crate::proposal_workflow::ProposalSnapshot,
    ) -> Result<(), MutationError> {
        let Some(lease) = &input.executor_lease else {
            if input.authority.is_system() {
                return Err(MutationError::PreconditionFailed);
            }
            return Ok(());
        };
        if !input.authority.is_system() || !frozen.application_policy().is_automatic() {
            return Err(MutationError::PreconditionFailed);
        }
        let executor = "builtin";
        let row = tx
            .query_opt(
                "SELECT 1 FROM registry_internal.registry_proposal_application_jobs
            WHERE action_id=$1 AND proposal_id=$2 AND submission_version=$3 AND job_id=$4
              AND claim_token=$5 AND executor=$6 AND state='applying'
              AND system_grant_revision=$7
              AND next_attempt_at>clock_timestamp() FOR UPDATE",
                &[
                    &input.action_id,
                    &input.proposal_id,
                    &i64::from(frozen.version().get()),
                    &lease.job_id,
                    &lease.claim_token,
                    &executor,
                    &frozen.system_grant_revision(),
                ],
            )
            .await
            .map_err(map_database_error)?;
        if row.is_none() {
            return Err(MutationError::PreconditionFailed);
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn apply_frozen_proposal(
        &self,
        guarded: &mut crate::postgres::GuardedTransaction<'_>,
        registry: &CompiledRegistry,
        document: &ProposalDocument,
        authority: &ProposalAuthority,
        frozen: &crate::proposal_workflow::ProposalSnapshot,
        targets: &[ProposalTargetSnapshot],
        binding: &crate::idempotency::ResolvedIdempotencyBinding,
        application_id: Uuid,
        timer_staging: Option<&RecordTimerStaging>,
        membership: Option<&ProposalMembershipLocks>,
    ) -> Result<
        (
            Vec<ObservedTarget>,
            Vec<ApplicationResultLink>,
            crate::hierarchy::HierarchyMoves,
        ),
        MutationError,
    > {
        let (policy_kind, policy_profile) = authority.policy_role();
        let action = proposal_action(registry, &document.action_id)?;
        let mut observed = Vec::new();
        let mut links = Vec::new();
        let mut rows = Vec::new();
        let mut timer_rows = Vec::new();
        let mut hierarchy_moves = crate::hierarchy::HierarchyMoves::default();
        // Effect id to the record revision it wrote, for promotions.
        let mut applied = BTreeMap::<String, (String, Uuid, i64)>::new();
        let CompiledActionExecution::Proposal { proposal: policy } = &action.execution else {
            return Err(MutationError::PreconditionFailed);
        };
        let mut groups = Vec::<Vec<&crate::proposal_workflow::PreparedEffect>>::new();
        let mut positions = BTreeMap::<(String, Uuid), usize>::new();
        for effect in frozen.effects() {
            let target = effect.target();
            let id = target
                .existing_record_id()
                .or_else(|| target.reserved_record_id())
                .ok_or(MutationError::PreconditionFailed)?;
            let id = Uuid::parse_str(id.as_str()).map_err(|_| MutationError::PreconditionFailed)?;
            let key = (target.entity_id().as_str().to_owned(), id);
            if let Some(position) = positions.get(&key).copied() {
                groups[position].push(effect);
            } else {
                positions.insert(key, groups.len());
                groups.push(vec![effect]);
            }
        }
        let ordered = crate::plan::order_effect_groups(
            groups,
            |effect| effect.id().as_str(),
            |effect| effect.depends_on(),
        )
        .map_err(|_| MutationError::PreconditionFailed)?;
        for group in ordered {
            let identity = group[0].target();
            let id = identity
                .existing_record_id()
                .or_else(|| identity.reserved_record_id())
                .ok_or(MutationError::PreconditionFailed)?;
            let id = Uuid::parse_str(id.as_str()).map_err(|_| MutationError::PreconditionFailed)?;
            let target = targets
                .iter()
                .find(|target| {
                    target.entity_id == identity.entity_id().as_str() && target.record_id == id
                })
                .ok_or(MutationError::PreconditionFailed)?;
            let entity = registry
                .entities()
                .get(&target.entity_id)
                .ok_or(MutationError::PreconditionFailed)?;
            let fields = frozen_target_field_names(frozen, target);
            if let Some(revision) = target.expected_revision {
                authority
                    .install_target(
                        guarded.transaction(),
                        registry,
                        document.proposal_id,
                        frozen.version().get(),
                        ProposalTargetPhase::Application,
                        &entity.id,
                        target.record_id,
                        Operation::Get,
                        &proposal_read_fields(action, &entity.id),
                        Some(revision),
                        Some(frozen.effect_digest().as_str()),
                    )
                    .await
                    .map_err(|_| MutationError::PreconditionFailed)?;
                let current = load_proposal_row_as(
                    guarded,
                    policy_kind,
                    policy_profile,
                    entity,
                    target.record_id,
                    true,
                )
                .await?;
                if current.record_revision != revision
                    || Some(&current.data) != target.before.as_ref()
                {
                    return Err(MutationError::ProposalTargetChanged);
                }
                if !authority
                    .authorizes_snapshot(entity, target.record_id, &current.data)
                    .map_err(|_| MutationError::PreconditionFailed)?
                {
                    return Err(MutationError::PreconditionFailed);
                }
                observed.push(ObservedTarget::existing(
                    EntityId::new(&entity.id).map_err(workflow_error)?,
                    RecordId::new(target.record_id.to_string()).map_err(workflow_error)?,
                    RecordRevision::new(revision).map_err(workflow_error)?,
                ));
            } else {
                observed.push(ObservedTarget::reserved_create(
                    EntityId::new(&entity.id).map_err(workflow_error)?,
                    RecordId::new(target.record_id.to_string()).map_err(workflow_error)?,
                ));
            }
            if !authority
                .authorizes_snapshot(entity, target.record_id, &target.after)
                .map_err(|_| MutationError::PreconditionFailed)?
            {
                return Err(MutationError::PreconditionFailed);
            }
            authority
                .install_target(
                    guarded.transaction(),
                    registry,
                    document.proposal_id,
                    frozen.version().get(),
                    ProposalTargetPhase::Application,
                    &entity.id,
                    target.record_id,
                    target.operation,
                    &fields,
                    target.expected_revision,
                    Some(frozen.effect_digest().as_str()),
                )
                .await
                .map_err(|_| MutationError::PreconditionFailed)?;
            let tx = guarded.transaction();
            let write_fields = if target.operation == Operation::Patch {
                frozen_target_patch_fields(&fields, &target.after)?
            } else {
                let mut completed = target.after.clone();
                if policy.allocate_identifiers == crate::contract::IdentifierAllocation::Apply {
                    // The frozen instructions are already part of the installed write
                    // field set. Never put the issued values back in the review packet.
                    crate::generated_identifiers::reserve_for_create(tx, entity, &mut completed)
                        .await
                        .map_err(|error| match error {
                            crate::generated_identifiers::GeneratedIdentifierError::Exhausted => {
                                MutationError::ProposalIdentifierExhausted
                            }
                            other => other.into(),
                        })?;
                    for field in entity.generated_fields() {
                        let value = completed
                            .get(&field.id)
                            .ok_or(MutationError::PreconditionFailed)?;
                        if !crate::data::validate_field_value(
                            crate::data::FieldValue::Json(value),
                            &field.field_type,
                        ) {
                            return Err(MutationError::PreconditionFailed);
                        }
                    }
                    if !authority
                        .authorizes_snapshot(entity, target.record_id, &completed)
                        .map_err(|_| MutationError::PreconditionFailed)?
                    {
                        // Generated identifiers are allocated only after guards
                        // pass, so a boundary refusal on the completed row
                        // answers `412` rather than `403`.
                        return Err(MutationError::PreconditionFailed);
                    }
                }
                completed
            };
            guarded
                .switch_policy_role(policy_kind, policy_profile)
                .await
                .map_err(|_| MutationError::Unavailable)?;
            let written = async {
                let current = write_plan_row(
                    guarded.transaction(),
                    entity,
                    disclosure_writer(authority, frozen),
                    target.record_id,
                    target.expected_revision,
                    write_fields,
                    target.before.as_ref(),
                    self.field_encryption.as_deref(),
                    PlanWriteOrigin::ProposalApplication,
                )
                .await?;
                if let Some(locks) = membership.filter(|locks| locks.sources.contains(&entity.id)) {
                    locks.recheck(guarded.transaction()).await?;
                }
                Ok(current)
            }
            .await;
            let current = guarded
                .leave_policy_role(written, MutationError::Unavailable)
                .await?;
            let tx = guarded.transaction();
            // The count of a move is the runtime login's own measurement: only
            // the login may execute the internal functions that count it.
            if target.operation == Operation::Patch
                && crate::hierarchy::parent_changed(
                    entity,
                    current.before_data.as_ref(),
                    &current.data,
                )
            {
                let ref_entities =
                    crate::hierarchy::collect_move_ref_entities(registry.entities(), &entity.id);
                hierarchy_moves
                    .measure(
                        tx,
                        &entity.id,
                        &ref_entities,
                        current.record_uuid,
                        authority.common.access_profile(),
                    )
                    .await
                    .map_err(map_database_error)?;
            }
            let reference = record_reference(
                self.audit.profile(),
                &self.expected.activation_id,
                &current.record_id,
            )?;
            let snapshot = canonical_snapshot(&current.data)?;
            insert_revision(
                tx,
                RevisionInsert {
                    entity_id: &entity.id,
                    record_id: current.record_uuid,
                    record_reference: &reference,
                    record_revision: current.record_revision,
                    predecessor_revision: current.predecessor_revision,
                    lifecycle: &current.record_lifecycle,
                    package_revision: &self.expected.activation_id,
                    operation_id: &format!(
                        "records.{}.{}",
                        entity.id,
                        mutation_kind(target.operation)
                    ),
                    mutation_kind: mutation_kind(target.operation),
                    principal_reference: &binding.principal_reference,
                    request_reference: &binding.request_reference,
                    snapshot: &snapshot,
                },
            )
            .await?;
            let deliveries = exact_entity_event_deliveries(registry, entity)?;
            let schemas = event_data_schemas(
                registry.registry_id(),
                entity,
                mutation_trigger(target.operation),
                &deliveries,
            )?;
            let source = self.event_source();
            let application_reference = application_id.to_string();
            insert_configured_events(
                tx,
                entity,
                &deliveries,
                self.event_destinations.as_deref(),
                OutboxMutation {
                    trigger: mutation_trigger(target.operation),
                    application_reference: Some(&application_reference),
                    entity_id: &entity.id,
                    record_id: &current.record_id,
                    record_reference: &reference,
                    record_revision: current.record_revision,
                    package_revision: &self.expected.activation_id,
                    package_digest: &self.expected.package_digest,
                    schema_fingerprint: &self.expected.schema_fingerprint,
                    before: current.before_data.as_ref(),
                    after: Some(&current.data),
                    payload_retention: self
                        .event_destinations
                        .as_deref()
                        .map_or(Duration::from_secs(7 * 24 * 60 * 60), |d| {
                            d.payload_retention()
                        }),
                    envelope: EnvelopeBinding {
                        source: &source,
                        data_schemas: &schemas,
                        causation: None,
                    },
                },
            )
            .await?;
            links.push(ApplicationResultLink::new(
                EntityId::new(&entity.id).map_err(workflow_error)?,
                RecordId::new(current.record_id.clone()).map_err(workflow_error)?,
                RecordRevision::new(current.record_revision).map_err(workflow_error)?,
            ));
            rows.push((
                entity.id.clone(),
                current.record_uuid,
                current.record_revision,
            ));
            for effect in &group {
                applied.insert(
                    effect.id().as_str().to_owned(),
                    (
                        entity.id.clone(),
                        current.record_uuid,
                        current.record_revision,
                    ),
                );
            }
            timer_rows.push((entity, current));
        }
        let tx = guarded.transaction();
        self.promote_proposal_attachments(tx, action, document, frozen, binding, &applied)
            .await?;
        stage_record_timer_rows(
            tx,
            timer_staging,
            timer_rows
                .iter()
                .map(|(entity, current)| RecordTimerStage::new(entity, current)),
            self.field_encryption.as_deref(),
        )
        .await?;
        let refresh_captures = timer_rows
            .iter()
            .map(|(entity, current)| super::external_refresh_capture(&entity.id, current))
            .collect::<Vec<_>>();
        super::capture_external_refresh_rows(
            tx,
            &refresh_captures,
            crate::postgres::external_projection::enabled(registry),
        )
        .await?;
        let members = rows
            .iter()
            .map(|(entity, id, revision)| RevisionCommitMember {
                entity_id: entity,
                record_id: *id,
                record_revision: *revision,
            })
            .collect::<Vec<_>>();
        let change_context = proposal_change_context(document.header.acting_for_party)?;
        allocate_revision_commit(
            tx,
            CommitAllocation {
                package_revision: &self.expected.activation_id,
                origin: CommitOrigin::Mutation {
                    actor_reference: &binding.principal_reference,
                    request_reference: &binding.request_reference,
                },
                change_context: change_context.as_ref(),
                members: &members,
            },
        )
        .await?;
        Ok((observed, links, hierarchy_moves))
    }

    /// Fill the record slots the Action's effects promote into. Each slot
    /// references the bytes the frozen Proposal file already holds in the
    /// store, so nothing is copied. The reference commits with the record
    /// revision its effect wrote, or the apply fails. An empty optional
    /// Proposal slot leaves its record slot empty.
    async fn promote_proposal_attachments(
        &self,
        tx: &Transaction<'_>,
        action: &CompiledAction,
        document: &ProposalDocument,
        frozen: &crate::proposal_workflow::ProposalSnapshot,
        binding: &crate::idempotency::ResolvedIdempotencyBinding,
        applied: &BTreeMap<String, (String, Uuid, i64)>,
    ) -> Result<(), MutationError> {
        let CompiledActionExecution::Proposal { proposal } = &action.execution else {
            return Err(MutationError::PreconditionFailed);
        };
        if proposal.promotions.is_empty() {
            return Ok(());
        }
        let backend = self.attachment_storage.binding_digest();
        let verification = self.attachment_verification.binding_digest();
        // Content-hash lock order, as the immediate path uses, so two applies
        // sharing files cannot deadlock. An empty optional Proposal slot has
        // no file and promotes nothing.
        let mut promotions = proposal
            .promotions
            .iter()
            .filter_map(|promotion| {
                frozen
                    .attachments()
                    .get(&promotion.from_attachment)
                    .map(|file| (promotion, file))
            })
            .collect::<Vec<_>>();
        promotions.sort_by(|(left, left_file), (right, right_file)| {
            left_file
                .sha256
                .cmp(&right_file.sha256)
                .then_with(|| left.effect_id.cmp(&right.effect_id))
                .then_with(|| left.slot_id.cmp(&right.slot_id))
        });
        for (promotion, file) in promotions {
            let (entity_id, record_id, revision) = applied
                .get(&promotion.effect_id)
                .ok_or(MutationError::PreconditionFailed)?;
            // The compiler checked these bounds against the Proposal slot.
            // The frozen file is checked again so a changed slot fails closed.
            if *entity_id != promotion.entity_id
                || !promotion.content_types.contains(&file.content_type)
                || file.byte_size > u64::from(promotion.maximum_bytes)
            {
                return Err(MutationError::PreconditionFailed);
            }
            crate::attachment_store::require_frozen_reference(
                tx,
                &document.action_id,
                document.proposal_id,
                document.header.submission_version,
                &promotion.from_attachment,
                file,
            )
            .await?;
            crate::attachment_store::attach_record_reference(
                tx,
                &crate::attachment_store::RecordAttachmentReference {
                    entity_id,
                    record_id: *record_id,
                    slot_id: &promotion.slot_id,
                    sha256: &file.sha256,
                    content_type: &file.content_type,
                    byte_size: file.byte_size,
                    attached_revision: *revision,
                    attached_by: &binding.principal_reference,
                },
                &backend,
                &verification,
            )
            .await?;
        }
        Ok(())
    }

    pub(crate) async fn authorize_proposal_review_read(
        &self,
        guarded: &mut crate::postgres::GuardedTransaction<'_>,
        registry: &CompiledRegistry,
        document: &ProposalDocument,
        authority: &ProposalAuthority,
    ) -> Result<(), MutationError> {
        let action = proposal_action(registry, &document.action_id)?;
        let CompiledActionExecution::Proposal { proposal } = &action.execution else {
            return Err(MutationError::PreconditionFailed);
        };
        let permission = authority
            .permission(proposal)
            .ok_or(MutationError::PreconditionFailed)?;
        if authority.operation
            == ProposalAuthorityOperation::Lifecycle(ProposalOperation::GetTaskGrantContext)
        {
            if permission.actor_kind != Some(crate::contract::ActorKindSource::Service)
                || !permission
                    .operations
                    .contains(&ProposalOperation::GetTaskGrantContext)
                || permission.readable_context_fields.is_empty()
                || document.action_id != authority.common.action_id()
                || document.header.current_proposal_erased
                || authority
                    .proposal_scope
                    .as_ref()
                    .is_some_and(|scope| !scope.contains(&document.proposal_id))
            {
                return Err(MutationError::PreconditionFailed);
            }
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
            frozen
                .verify_digest(&crate::proposal_workflow::ProposalKey::new(
                    EntityId::new(&document.action_id).map_err(workflow_error)?,
                    RecordId::new(document.proposal_id.to_string()).map_err(workflow_error)?,
                ))
                .map_err(workflow_error)?;
            if i64::from(frozen.version().get()) != document.header.submission_version
                || frozen.contract_fingerprint().as_str() != document.action_revision
            {
                return Err(MutationError::PreconditionFailed);
            }
            check_current_proposal_grant(authority)?;
            return Ok(());
        }
        let Some(expected_authority) = &permission.review_authority else {
            return self
                .authorize_proposal_document_guarded(guarded, registry, document, authority)
                .await;
        };
        if authority.operation
            != ProposalAuthorityOperation::Lifecycle(ProposalOperation::GetReviewStatus)
            || permission.actor_kind != Some(crate::contract::ActorKindSource::Service)
            || document.action_id != authority.common.action_id()
            || document.header.current_proposal_erased
            || !permission.targets.is_empty()
            || permission.party.is_some()
            || authority
                .proposal_scope
                .as_ref()
                .is_some_and(|scope| !scope.contains(&document.proposal_id))
        {
            return Err(MutationError::PreconditionFailed);
        }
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
        frozen
            .verify_digest(&crate::proposal_workflow::ProposalKey::new(
                EntityId::new(&document.action_id).map_err(workflow_error)?,
                RecordId::new(document.proposal_id.to_string()).map_err(workflow_error)?,
            ))
            .map_err(workflow_error)?;
        let CompiledProposalReview::Required {
            authority: frozen_authority,
            ..
        } = frozen.review_requirement()
        else {
            return Err(MutationError::PreconditionFailed);
        };
        if expected_authority != frozen_authority
            || i64::from(frozen.version().get()) != document.header.submission_version
            || frozen.contract_fingerprint().as_str() != document.action_revision
        {
            return Err(MutationError::PreconditionFailed);
        }
        Self::verify_submission_review(
            guarded.transaction(),
            registry,
            document,
            frozen,
            expected_authority,
        )
        .await
    }

    async fn verify_submission_review(
        tx: &Transaction<'_>,
        registry: &CompiledRegistry,
        document: &ProposalDocument,
        frozen: &crate::proposal_workflow::ProposalSnapshot,
        expected_authority: &str,
    ) -> Result<(), MutationError> {
        let accepted =
            crate::review_store::load_review_status_binding(tx, registry, document, frozen).await?;
        if let Some(row) = tx
            .query_opt(
                "SELECT authority,result_id,result,status,completed_at,available_until
            FROM registry_internal.registry_proposal_review_results
            WHERE action_id=$1 AND proposal_id=$2 AND submission_version=$3",
                &[
                    &document.action_id,
                    &document.proposal_id,
                    &i64::from(frozen.version().get()),
                ],
            )
            .await
            .map_err(map_database_error)?
        {
            let accepted = accepted.ok_or(MutationError::PreconditionFailed)?;
            let result: registry_review_client::ReviewResult =
                serde_json::from_value(row.get(2))
                    .map_err(|_| MutationError::PreconditionFailed)?;
            result
                .check()
                .map_err(|_| MutationError::PreconditionFailed)?;
            let status =
                serde_json::to_value(result.status).map_err(|_| MutationError::Unavailable)?;
            if row.get::<_, String>(0) != expected_authority
                || row.get::<_, Uuid>(1) != result.result_id
                || row.get::<_, String>(3)
                    != status.as_str().ok_or(MutationError::PreconditionFailed)?
                || row
                    .get::<_, chrono::DateTime<chrono::Utc>>(4)
                    .timestamp_micros()
                    != result.completed_at.timestamp_micros()
                || row
                    .get::<_, chrono::DateTime<chrono::Utc>>(5)
                    .timestamp_micros()
                    != result.available_until.timestamp_micros()
                || result.request_id != accepted.request_id
                || result.subject != accepted.subject
                || result.policy != accepted.policy
                || result.submission_digest != accepted.submission_digest
            {
                return Err(MutationError::PreconditionFailed);
            }
        }
        Ok(())
    }

    /// One exact submission of a Proposal: its frozen effect digest, its review
    /// result and its application outcome, each reported separately. Only the
    /// current submission has application progress; an earlier one reports
    /// only a committed receipt. `None` means the submission existed but its
    /// review result window has lapsed or its detail was erased, and no
    /// application receipt remains to report.
    pub(crate) async fn proposal_submission_value(
        &self,
        tx: &Transaction<'_>,
        registry: &CompiledRegistry,
        document: &ProposalDocument,
        version: u32,
        authority: &ProposalAuthority,
    ) -> Result<Option<Value>, MutationError> {
        let version = i64::from(version);
        let Some(submission) = tx
            .query_opt(
                "SELECT effect_digest, erased_at IS NOT NULL, snapshot -> 'submitGuards'
                 FROM registry_internal.registry_proposal_submissions
                 WHERE action_id=$1 AND proposal_id=$2 AND submission_version=$3",
                &[&document.action_id, &document.proposal_id, &version],
            )
            .await
            .map_err(map_database_error)?
        else {
            return Err(MutationError::PreconditionFailed);
        };
        let erased: bool = submission.get(1);
        let workflow = if document.header.state != "draft"
            && document.header.submission_version == version
            && !document.header.current_proposal_erased
        {
            Some(proposal_store::load(tx, &document.action_id, document.proposal_id, false).await?)
        } else {
            None
        };
        let frozen = workflow
            .as_ref()
            .and_then(|workflow| workflow.current_proposal());
        let review = tx
            .query_opt(
                "SELECT status,result_id,
        to_char(completed_at AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"'),
        to_char(available_until AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"'),
        available_until<=transaction_timestamp()
        FROM registry_internal.registry_proposal_review_results
        WHERE action_id=$1 AND proposal_id=$2 AND submission_version=$3",
                &[&document.action_id, &document.proposal_id, &version],
            )
            .await
            .map_err(map_database_error)?;
        let review_lapsed = review.as_ref().is_some_and(|row| row.get::<_, bool>(4));
        let review = match review {
            Some(row) => json!({
                "state":if row.get::<_,bool>(4) {"expired".to_owned()} else {row.get::<_,String>(0)},
                "resultId":row.get::<_,Uuid>(1),"completedAt":row.get::<_,String>(2),
                "availableUntil":row.get::<_,String>(3)}),
            None if document.header.state == "submitted"
                && frozen.is_some_and(|frozen| {
                    matches!(
                        frozen.review_requirement(),
                        CompiledProposalReview::Required { .. }
                    )
                }) =>
            {
                json!({"state":"pending"})
            }
            None => Value::Null,
        };
        let receipt = tx
            .query_opt(
                "SELECT application_id,applied_by,
                    to_char(applied_at AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"')
        FROM registry_internal.registry_proposal_applications
        WHERE action_id=$1 AND proposal_id=$2 AND submission_version=$3",
                &[&document.action_id, &document.proposal_id, &version],
            )
            .await
            .map_err(map_database_error)?;
        let application = match (receipt, frozen) {
            (Some(row), _) => {
                let mut application =
                    json!({"state":"applied","applicationId":row.get::<_,Uuid>(0)});
                if application_actor_disclosed(registry, document, authority)? {
                    application["appliedBy"] = json!(row.get::<_, String>(1));
                    application["appliedAt"] = json!(row.get::<_, String>(2));
                }
                application
            }
            (None, Some(frozen)) => reachable_application_status(
                proposal_action(registry, &document.action_id)?,
                document,
                proposal_application_status(tx, document, frozen).await?,
            ),
            (None, None) => Value::Null,
        };
        if (review_lapsed || erased) && application.is_null() {
            return Ok(None);
        }
        let mut value = json!({
            "id":document.proposal_id,"actionId":document.action_id,
            "submissionVersion":version,"current":frozen.is_some(),
            "effectDigest":submission.get::<_,String>(0),
            "review":review,"application":application
        });
        if let Some(party) = document.header.acting_for_party {
            value["actingFor"] = json!(party);
        }
        // Read attestation metadata from the requested version's own snapshot.
        // Do not load another version's subject, frozen answers, or attestation.
        if let Some(guards) = submission.get::<_, Option<Value>>(2) {
            let guards: Vec<FrozenSubmitGuard> =
                serde_json::from_value(guards).map_err(|_| MutationError::Unavailable)?;
            validate_frozen_submit_guards(&guards).map_err(|_| MutationError::Unavailable)?;
            if !guards.is_empty() {
                value["submitGuards"] = json!(guards);
            }
        }
        if let Some(decision) =
            review_decision(tx, &document.action_id, document.proposal_id, version).await?
        {
            value["decision"] = decision;
        }
        if let Some(refusal) =
            handoff_refusal(tx, &document.action_id, document.proposal_id, version).await?
        {
            value["handoffRefusal"] = refusal;
        }
        Ok(Some(value))
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn proposal_review_value(
        &self,
        guarded: &mut crate::postgres::GuardedTransaction<'_>,
        registry: &CompiledRegistry,
        document: &ProposalDocument,
        authority: &ProposalAuthority,
        records: &BTreeMap<String, crate::api::proposals::ProposalRecordReadAuthority>,
        selected_fields: Option<&BTreeSet<String>>,
        task_request: Option<&crate::api::proposals::ProposalTaskContextRequest>,
        correlation: &RequestCorrelation,
    ) -> Result<Value, MutationError> {
        let action = proposal_action(registry, &document.action_id)?;
        // Current disclosure cannot reinterpret frozen work through a newer
        // Action mapping. Review document downloads use this same projection.
        let reads_context = matches!(
            authority.operation,
            ProposalAuthorityOperation::Lifecycle(
                ProposalOperation::GetReviewContext | ProposalOperation::GetTaskGrantContext
            )
        );
        if reads_context && action.definition_revision != document.current_action_revision() {
            return Err(MutationError::PreconditionFailed);
        }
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
        let contract = crate::compiler::review_context::compile_schema(registry, action)
            .map_err(|_| MutationError::Unavailable)?;
        if reads_context && !context_schema_current(frozen, contract.as_ref()) {
            return Err(MutationError::PreconditionFailed);
        }
        // The same revision the Proposal document states.
        let mut value = json!({"id":document.proposal_id,"actionId":document.action_id,
            "actionRevision":document.current_action_revision(),"submissionVersion":frozen.version().get(),
            "revision":document.header.workflow_revision,"effectDigest":frozen.effect_digest().as_str(),
            "subject":{"source":registry.registry_id(),"subjectType":"proposal","id":document.proposal_id,"version":frozen.version().get().to_string(),
                "digest":frozen.effect_digest().as_str()},
            "context":{"reference":format!("breg:{}:{}:{}:{}",registry.registry_id(),action.id,document.proposal_id,frozen.version().get())},
            "reviewable":document.header.state=="submitted"&&document.blocked_reason.is_none()});
        if let Some(contract) = contract {
            value["context"]["contract"] = json!({
                "id":contract.id,"revision":contract.revision,"schemaDigest":contract.digest
            });
        }
        if let CompiledProposalReview::Required {
            authority,
            source,
            policy,
        } = frozen.review_requirement()
        {
            value["authority"] = json!(authority);
            value["subject"]["source"] = json!(source);
            value["policy"] = json!(policy);
        }
        if let Some(request) = task_request {
            let expected = &request.expected;
            let matches = expected.action_id == document.action_id
                && value["subject"]["source"].as_str() == Some(&expected.subject.source)
                && value["subject"]["subjectType"].as_str() == Some(&expected.subject.subject_type)
                && value["subject"]["id"].as_str() == Some(&expected.subject.id)
                && value["subject"]["version"].as_str() == Some(&expected.subject.version)
                && value["subject"]["digest"].as_str() == Some(&expected.subject.digest)
                && value["context"]["contract"]["id"].as_str() == Some(&expected.contract.id)
                && value["context"]["contract"]["revision"].as_str()
                    == Some(&expected.contract.revision)
                && value["context"]["contract"]["schemaDigest"].as_str()
                    == Some(&expected.contract.schema_digest);
            if !matches {
                return Err(MutationError::PreconditionFailed);
            }
            if !matches!(
                frozen.review_requirement(),
                CompiledProposalReview::Required { .. }
            ) {
                return Err(MutationError::PreconditionFailed);
            }
            // The package may deliberately select a review policy by ID only.
            // Task grants bind to the concrete policy the review authority
            // accepted, never reinterpret an omitted selector pin as authority.
            let accepted = crate::review_store::load_task_context_binding(
                guarded.transaction(),
                registry,
                &document.action_id,
                document.proposal_id,
                frozen,
            )
            .await?;
            if accepted.request_id != request.request_id || accepted.policy != request.policy {
                return Err(MutationError::PreconditionFailed);
            }
            self.check_proposal_targets_guarded(guarded, registry, document, authority, false)
                .await?;
            value["policy"] = json!(accepted.policy);
        }
        match authority.operation {
            ProposalAuthorityOperation::Lifecycle(ProposalOperation::GetReviewStatus) => {
                if matches!(
                    frozen.review_requirement(),
                    CompiledProposalReview::Required { .. }
                ) {
                    if let Some(accepted) = crate::review_store::load_review_status_binding(
                        guarded.transaction(),
                        registry,
                        document,
                        frozen,
                    )
                    .await?
                    {
                        value["requestId"] = json!(accepted.request_id);
                    }
                    value["handoff"] = crate::review_store::load_handoff_status(
                        guarded.transaction(),
                        &document.action_id,
                        document.proposal_id,
                        document.header.submission_version,
                    )
                    .await?;
                    value["result"] =
                        proposal_review_result(guarded.transaction(), document).await?;
                }
            }
            ProposalAuthorityOperation::Lifecycle(
                ProposalOperation::GetReviewContext | ProposalOperation::GetTaskGrantContext,
            ) => {
                if let CompiledActionExecution::Proposal { proposal } = &action.execution {
                    if proposal.review_context.as_ref().is_some_and(|context| {
                        context.fields.values().any(|source| {
                            matches!(
                                source,
                                crate::contract::ProposalContextValueSource::Document { .. }
                                    | crate::contract::ProposalContextValueSource::Additions { .. }
                            )
                        })
                    }) {
                        self.verify_proposal_attachment_binding(guarded.transaction())
                            .await?;
                    }
                }
                let (fields, released) = context_projection::fields(
                    guarded,
                    registry,
                    document,
                    authority,
                    records,
                    frozen,
                    selected_fields,
                )
                .await?;
                let tx = guarded.transaction();
                // Every door that releases these values writes their subject
                // access entries first; a failed entry refuses the whole read.
                self.record_proposal_record_reads(
                    tx,
                    registry,
                    authority,
                    records,
                    &released,
                    correlation,
                )
                .await?;
                value["context"]["fields"] = Value::Object(fields);
                if authority.operation
                    == ProposalAuthorityOperation::Lifecycle(ProposalOperation::GetReviewContext)
                    && authority.receives_form_values
                {
                    if let CompiledActionExecution::Proposal { proposal } = &action.execution {
                        if !proposal.additional_forms.is_empty() {
                            value["context"]["additionalForms"] = json!(proposal
                                .additional_forms
                                .keys()
                                .map(|id| (id, id))
                                .collect::<BTreeMap<_, _>>());
                        }
                    }
                }
                // Answers are served to human reviewers of the current
                // binding only; see `receives_review_answers`.
                if authority.operation
                    == ProposalAuthorityOperation::Lifecycle(ProposalOperation::GetReviewContext)
                    && authority.receives_review_answers
                    && matches!(
                        frozen.review_requirement(),
                        CompiledProposalReview::Required { .. }
                    )
                {
                    let schema = value["context"]["contract"]["schemaDigest"]
                        .as_str()
                        .ok_or(MutationError::Unavailable)?
                        .to_owned();
                    value["context"]["asks"] = self
                        .intrinsic_asks(
                            guarded.transaction(),
                            registry,
                            document,
                            authority,
                            frozen,
                            &schema,
                        )
                        .await?;
                }
                // The thread sits beside the asks: its text for a context
                // read that asked for it, its counts for the inbox batch.
                if let Some((thread, text)) = &authority.review_messages {
                    if link_readable(
                        self.check_proposal_document_guarded(
                            guarded, registry, document, thread, false,
                        )
                        .await,
                    )? {
                        if let Some(mut messages) = self
                            .proposal_messages_member(
                                guarded.transaction(),
                                action,
                                document,
                                thread,
                                *text,
                            )
                            .await?
                        {
                            if !*text {
                                let side = crate::proposal_messages::Side::of(thread.party);
                                messages["readerSide"] = json!(side.as_str());
                            }
                            value["context"]["messages"] = messages;
                        }
                    }
                }
            }
            _ => return Err(MutationError::PreconditionFailed),
        }
        Ok(value)
    }

    /// Write one subject access entry for each Record a Proposal read
    /// releases, in the read's transaction, under the caller's attribution on
    /// that Record type. A Record type without `accessLog` writes none.
    pub(crate) async fn record_proposal_record_reads(
        &self,
        tx: &Transaction<'_>,
        registry: &CompiledRegistry,
        authority: &ProposalAuthority,
        records: &BTreeMap<String, crate::api::proposals::ProposalRecordReadAuthority>,
        released: &BTreeMap<String, BTreeSet<Uuid>>,
        correlation: &RequestCorrelation,
    ) -> Result<(), MutationError> {
        let operation_id = format!(
            "proposals.{}.{}",
            authority.common.action_id(),
            proposal_operation_name(authority.operation)
        );
        let alerts = crate::outbox::ReadAlerts::for_source(
            self.event_destinations.clone(),
            self.event_source(),
        );
        for (entity_id, ids) in released {
            let entity = registry
                .entities()
                .get(entity_id)
                .ok_or(MutationError::PreconditionFailed)?;
            let record = records
                .get(entity_id)
                .ok_or(MutationError::PreconditionFailed)?;
            let ids = ids.iter().map(Uuid::to_string).collect::<Vec<_>>();
            crate::subject_access_log::record_reads(
                tx,
                registry,
                Some(&alerts),
                entity,
                entity_id,
                &record.access,
                &ids,
                &operation_id,
                &self.expected,
                correlation,
                &self.audit,
            )
            .await
            .map_err(|_| MutationError::Unavailable)?;
        }
        Ok(())
    }

    /// The plain download of a file someone else attached is a read of each
    /// frozen target Record under the caller's current Record read rule, with
    /// its subject access entry. Any target the rule refuses refuses it whole.
    pub(crate) async fn authorize_proposal_target_reads(
        &self,
        guarded: &mut crate::postgres::GuardedTransaction<'_>,
        registry: &CompiledRegistry,
        document: &ProposalDocument,
        authority: &ProposalAuthority,
        records: &BTreeMap<String, crate::api::proposals::ProposalRecordReadAuthority>,
        correlation: &RequestCorrelation,
    ) -> Result<(), MutationError> {
        let released =
            context_projection::target_reads(guarded, registry, document, authority, records)
                .await?;
        self.record_proposal_record_reads(
            guarded.transaction(),
            registry,
            authority,
            records,
            &released,
            correlation,
        )
        .await
    }

    /// Match the frozen pre-effect subject, its immutable first-submission
    /// binding, and the original direct human owner. Only a positive match
    /// yields the revision. No identifier or private comparison key leaves
    /// BReg. Current Record disclosure still requires a separate authorized Get.
    fn matched_owner_revision(
        &self,
        document: &ProposalDocument,
        action: &CompiledAction,
        binding: &crate::contract::ProposalOwnerVerificationSource,
        targets: &[crate::proposal_prepare::ProposalTargetSnapshot],
    ) -> Option<i64> {
        let CompiledActionExecution::Proposal { proposal } = &action.execution else {
            return None;
        };
        let subject = proposal.subject.as_ref()?;
        let input = action.inputs.iter().find(|i| i.id == subject.input)?;
        let crate::contract::FieldTypeSource::Reference { target, .. } = &input.field_type else {
            return None;
        };
        let id = Uuid::parse_str(document.input.as_ref()?.get(&input.id)?.as_str()?).ok()?;
        let mut rows = targets.iter().filter(|r| {
            r.record_id == id && r.entity_id == *target && r.operation == Operation::Patch
        });
        let row = rows.next()?;
        if rows.next().is_some() {
            return None;
        }
        let principal = row
            .before
            .as_ref()?
            .get(subject.field.as_ref()?)?
            .as_str()?;
        let revision = row.expected_revision?;
        (revision > 0
            && !principal.is_empty()
            && document.header.owner_reference
                == self.proposal_owner_reference(binding.issuer.as_str(), principal)
            && self.proposal_subject_matches(
                document.header.subject_reference.as_deref(),
                principal,
                true,
            ))
        .then_some(revision)
    }

    pub(crate) async fn proposal_public_value(
        &self,
        guarded: &mut crate::postgres::GuardedTransaction<'_>,
        registry: &CompiledRegistry,
        document: &ProposalDocument,
        claims: Option<&crate::api::VerifiedRequestClaims>,
        current: &ProposalAuthority,
        now: time::OffsetDateTime,
    ) -> Result<Value, MutationError> {
        self.proposal_public_projection(guarded, registry, document, claims, current, now)
            .await
            .map(|(value, _)| value)
    }

    async fn proposal_public_projection(
        &self,
        guarded: &mut crate::postgres::GuardedTransaction<'_>,
        registry: &CompiledRegistry,
        document: &ProposalDocument,
        claims: Option<&crate::api::VerifiedRequestClaims>,
        current: &ProposalAuthority,
        now: time::OffsetDateTime,
    ) -> Result<(Value, Option<Side>), MutationError> {
        let action = proposal_action(registry, &document.action_id)?;
        // The revision the Proposal answers to under the active package: a
        // carried submission answers to the candidate's revision.
        let mut value = json!({"id":document.proposal_id,"actionId":document.action_id,
            "actionRevision":document.current_action_revision(),"submissionVersion":document.header.submission_version,
            "revision":document.header.workflow_revision,"state":document.header.state,
            "createdAt":document.created_at,"links":{}});
        if let Some(first) = &document.first_submitted_at {
            value["firstSubmittedAt"] = json!(first);
        }
        // The revision the submission was frozen under stays readable.
        if document.current_action_revision() != document.action_revision {
            value["submittedActionRevision"] = json!(document.action_revision);
        }
        if let Some(title) = &document.action_title {
            value["title"] = json!(title);
        }
        if let Some(party) = document.header.acting_for_party {
            value["actingFor"] = json!(party.to_string());
        }
        // The party whose entry admitted the caller; staff reads carry none.
        if let Some(party) = current.party {
            value["partyRole"] = json!(party);
        }
        let workflow = if document.header.current_proposal_erased {
            None
        } else {
            Some(
                proposal_store::load(
                    guarded.transaction(),
                    &document.action_id,
                    document.proposal_id,
                    false,
                )
                .await?,
            )
        };
        if let Some(proposal) = workflow
            .as_ref()
            .and_then(|workflow| workflow.current_proposal())
        {
            value["effectDigest"] = json!(proposal.effect_digest().as_str());
            let application = reachable_application_status(
                action,
                document,
                proposal_application_status(guarded.transaction(), document, proposal).await?,
            );
            if let Some(blocked) = public_blocked_reason(document, &application) {
                value["blockedReason"] = json!(blocked);
            }
            if claims.is_some() {
                value["applicationStatus"] = application;
            }
        } else if let Some(blocked) = public_blocked_reason(document, &Value::Null) {
            value["blockedReason"] = json!(blocked);
        }
        let (status, turn) = current_status_and_turn(
            guarded.transaction(),
            document,
            workflow
                .as_ref()
                .and_then(|workflow| workflow.current_proposal()),
        )
        .await?;
        value["turn"] = json!(turn.as_str());
        if claims.is_some() {
            value["status"] = json!(status);
        }
        let can_change_submission = matches!(
            status,
            ProposalStatus::AwaitingParty | ProposalStatus::InReview
        );
        if let Some(application) = workflow
            .as_ref()
            .and_then(|workflow| workflow.application())
        {
            value["application"] = public_application(
                application,
                application_actor_disclosed(registry, document, current)?,
            );
        }
        let Some(claims) = claims else {
            return Ok((value, None));
        };
        let thread_side = if let Some((messages, side)) = self
            .public_messages(guarded, registry, action, document, claims, current)
            .await?
        {
            value["messages"] = messages;
            Some(side)
        } else {
            None
        };
        // A command response discloses the decision, the hand-off refusal,
        // the inputs and the attachments to a caller whose selected access
        // profile holds Get authority on this Proposal: a command's authority
        // is not read authority, so a profile without Get is served none of
        // them. Reads serve the inputs and attachments the same way; a List
        // item carries the decision under List authority.
        let get_authority = match crate::api::proposals::authorize(
            registry,
            action,
            claims,
            Some(current.common.access_profile()),
            ProposalAuthorityOperation::Lifecycle(ProposalOperation::Get),
            Some(document.proposal_id),
            self.party_selection(document, current),
        )
        .map(|authority| for_same_request(authority, current))
        {
            Some(authority) => link_readable(
                self.check_proposal_document_guarded(
                    guarded, registry, document, &authority, false,
                )
                .await,
            )?
            .then_some(authority),
            None => None,
        };
        if get_authority.is_some() {
            self.append_public_asks(
                guarded,
                registry,
                document,
                current,
                claims,
                workflow
                    .as_ref()
                    .and_then(|workflow| workflow.current_proposal()),
                status,
                &mut value,
            )
            .await?;
        }
        let is_read = matches!(
            current.operation,
            ProposalAuthorityOperation::Lifecycle(ProposalOperation::Get | ProposalOperation::List)
        );
        if document.header.state != "draft"
            && workflow
                .as_ref()
                .is_some_and(|workflow| workflow.current_proposal().is_some())
            && (is_read || get_authority.is_some())
        {
            if let Some(decision) = review_decision(
                guarded.transaction(),
                &document.action_id,
                document.proposal_id,
                document.header.submission_version,
            )
            .await?
            {
                value["decision"] = decision;
            }
            if document.header.state == "submitted" {
                if let Some(refusal) = handoff_refusal(
                    guarded.transaction(),
                    &document.action_id,
                    document.proposal_id,
                    document.header.submission_version,
                )
                .await?
                {
                    value["handoffRefusal"] = refusal;
                }
            }
        }
        if let Some(get_authority) = &get_authority {
            let CompiledActionExecution::Proposal { proposal } = &action.execution else {
                return Err(MutationError::InvalidRequest);
            };
            if let Some(permission) = get_authority.permission(proposal) {
                if let Some(binding) = &permission.verify_owner {
                    if document.header.state == "submitted"
                        && !document.header.current_proposal_erased
                        && document.header.acting_for_party.is_none()
                        && document.current_action_revision() == document.action_revision
                        && document.action_revision == action.definition_revision
                        && matches!(
                            current.operation,
                            ProposalAuthorityOperation::Lifecycle(ProposalOperation::Get)
                        )
                    {
                        let targets = proposal_store::load_targets(
                            guarded.transaction(),
                            &document.action_id,
                            document.proposal_id,
                            document.header.submission_version,
                        )
                        .await?;
                        let frozen = workflow
                            .as_ref()
                            .and_then(|w| w.current_proposal())
                            .ok_or(MutationError::PreconditionFailed)?;
                        frozen
                            .verify_digest(&crate::proposal_workflow::ProposalKey::new(
                                EntityId::new(&document.action_id).map_err(workflow_error)?,
                                RecordId::new(document.proposal_id.to_string())
                                    .map_err(workflow_error)?,
                            ))
                            .map_err(workflow_error)?;
                        proposal_prepare::validate_frozen_targets(
                            registry, action, frozen, &targets,
                        )?;
                        if let Some(revision) =
                            self.matched_owner_revision(document, action, binding, &targets)
                        {
                            let digest = crate::artifacts::owner_binding_digest(
                                registry, action, permission,
                            )
                            .ok_or(MutationError::Unavailable)?;
                            value["verifiedOwner"] =
                                json!({"version":1,"targetRevision":revision,"digest":digest});
                        }
                    }
                }
                if let Some(inputs) =
                    public_inputs(action, &permission.readable_inputs, document.input.as_ref())
                {
                    value["input"] = Value::Object(inputs);
                }
            }
        }
        let review_refusal = match workflow
            .as_ref()
            .and_then(|workflow| workflow.current_proposal())
        {
            Some(frozen) if document.header.state == "submitted" => {
                review_progress(guarded.transaction(), document, frozen)
                    .await?
                    .apply_refusal()
            }
            _ => None,
        };
        let review_available = match &action.execution {
            CompiledActionExecution::Proposal { proposal } => match &proposal.review {
                CompiledProposalReview::None => true,
                CompiledProposalReview::Required { authority, .. } => self
                    .review_authorities
                    .as_ref()
                    .is_some_and(|configured| configured.contains(authority)),
            },
            _ => false,
        };
        let draft_inputs = document.input.as_ref().filter(|_| {
            document.header.state == "draft"
                && document.blocked_reason.is_none()
                && document.action_revision == action.definition_revision
        });
        let attachment_refusal = if let Some(inputs) = draft_inputs {
            match crate::attachment_store::submission_manifest(
                guarded.transaction(),
                document.proposal_id,
                document.header.submission_version,
                crate::attachment_store::SubmissionFacts {
                    registry,
                    action,
                    inputs,
                    now,
                },
            )
            .await
            {
                Ok(_) => None,
                Err(MutationError::AttachmentRequired { .. }) => {
                    Some(LinkRefusal::AttachmentRequired)
                }
                Err(MutationError::AttachmentNotAllowed { .. }) => {
                    Some(LinkRefusal::AttachmentNotAllowed)
                }
                Err(MutationError::AttachmentDocumentType { .. }) => {
                    Some(LinkRefusal::AttachmentDocumentType)
                }
                Err(MutationError::AttachmentVerificationPending { .. }) => {
                    Some(LinkRefusal::AttachmentPending)
                }
                Err(MutationError::AttachmentVerificationRejected { .. }) => {
                    Some(LinkRefusal::InvalidInput)
                }
                // A retained reference outside the current slot policy refuses
                // Submit, without concealing the otherwise readable Proposal.
                Err(MutationError::PreconditionFailed) => Some(LinkRefusal::WrongState),
                Err(error) => return Err(error),
            }
        } else {
            None
        };
        let retry_available = document.header.state == "submitted"
            && crate::review_store::submission_work_is_retryable(
                guarded.transaction(),
                &document.action_id,
                document.proposal_id,
                document.header.submission_version,
            )
            .await?;
        // Current disclosure never reads frozen work through another mapping
        // than the one it was submitted under.
        let context_changed = document.current_action_revision() != action.definition_revision
            || match workflow
                .as_ref()
                .and_then(|workflow| workflow.current_proposal())
            {
                Some(frozen) => !context_schema_current(
                    frozen,
                    crate::compiler::review_context::compile_schema(registry, action)
                        .map_err(|_| MutationError::Unavailable)?
                        .as_ref(),
                ),
                None => false,
            };
        let retired_submission = document.header.state == "submitted"
            && workflow
                .as_ref()
                .and_then(|workflow| workflow.current_proposal())
                .is_some_and(|frozen| frozen.evaluable().is_err());
        let operations = [
            ("self", ProposalOperation::Get),
            ("edit", ProposalOperation::Edit),
            ("submit", ProposalOperation::Submit),
            ("revise", ProposalOperation::Revise),
            ("cancel", ProposalOperation::Cancel),
            ("apply", ProposalOperation::Apply),
            ("rebase", ProposalOperation::Rebase),
            ("retry", ProposalOperation::Retry),
            ("reviewStatus", ProposalOperation::GetReviewStatus),
            ("reviewContext", ProposalOperation::GetReviewContext),
        ];
        for (name, operation) in operations {
            // The Get gate above already ran the document check for `self`.
            let authority = if operation == ProposalOperation::Get {
                get_authority.clone()
            } else {
                crate::api::proposals::authorize(
                    registry,
                    action,
                    claims,
                    Some(current.common.access_profile()),
                    ProposalAuthorityOperation::Lifecycle(operation),
                    Some(document.proposal_id),
                    self.party_selection(document, current),
                )
                .map(|authority| for_same_request(authority, current))
            };
            let Some(authority) = authority else {
                continue;
            };
            if operation == ProposalOperation::Rebase
                && crate::api::proposals::authorize(
                    registry,
                    action,
                    claims,
                    Some(current.common.access_profile()),
                    ProposalAuthorityOperation::Start,
                    None,
                    crate::api::proposals::PartySelection::Any,
                )
                .is_none()
            {
                continue;
            }
            if operation != ProposalOperation::Get
                && !link_readable(
                    self.check_proposal_document_guarded(
                        guarded, registry, document, &authority, false,
                    )
                    .await,
                )?
            {
                continue;
            }
            // Apply and Retry answer `410` for a submission this release cannot
            // evaluate, so neither is offered.
            let retired = retired_submission
                && matches!(
                    operation,
                    ProposalOperation::Apply | ProposalOperation::Retry
                );
            let available = match operation {
                _ if retired => false,
                ProposalOperation::Get => true,
                ProposalOperation::Edit => {
                    document.header.state == "draft" && document.blocked_reason.is_none()
                }
                ProposalOperation::Submit => {
                    document.header.state == "draft"
                        && document.blocked_reason.is_none()
                        && review_available
                        && attachment_refusal.is_none()
                }
                ProposalOperation::Revise => {
                    document.header.state == "submitted"
                        && can_change_submission
                        && revise_fits(action, document)
                }
                ProposalOperation::Rebase => {
                    document.header.state == "draft"
                        || document.header.state == "submitted" && can_change_submission
                }
                ProposalOperation::Retry => {
                    document.header.state == "submitted"
                        && document.blocked_reason.is_none()
                        && retry_available
                }
                ProposalOperation::Cancel => {
                    matches!(document.header.state.as_str(), "draft" | "submitted")
                }
                ProposalOperation::Apply => {
                    document.header.state == "submitted"
                        && document.blocked_reason.is_none()
                        && review_refusal.is_none()
                        && review_available
                }
                ProposalOperation::GetReviewContext => {
                    document.header.state == "submitted" && !context_changed
                }
                ProposalOperation::GetTaskGrantContext => document.header.state == "submitted",
                // The review-status read serves any submission whose frozen
                // Proposal is retained, decided or not, so the link stays
                // offered after a rejection or an application.
                ProposalOperation::GetReviewStatus => {
                    document.header.state != "draft" && !document.header.current_proposal_erased
                }
                ProposalOperation::GetApplicationActor => false,
                ProposalOperation::Add | ProposalOperation::Answer | ProposalOperation::Message => {
                    false
                }
                ProposalOperation::List => false,
            };
            if !available
                && matches!(
                    operation,
                    ProposalOperation::GetReviewContext
                        | ProposalOperation::GetTaskGrantContext
                        | ProposalOperation::GetReviewStatus
                        | ProposalOperation::List
                )
            {
                continue;
            }
            let path = match operation {
                ProposalOperation::Get => format!("/v1/proposals/{}", document.proposal_id),
                ProposalOperation::GetReviewContext => {
                    format!("/v1/proposals/{}/review-context", document.proposal_id)
                }
                ProposalOperation::GetTaskGrantContext => {
                    format!("/v1/proposals/{}/task-grant-context", document.proposal_id)
                }
                ProposalOperation::GetReviewStatus => {
                    format!("/v1/proposals/{}/review-status", document.proposal_id)
                }
                _ => format!(
                    "/v1/proposals/{}/{}",
                    document.proposal_id,
                    proposal_operation_name(authority.operation)
                ),
            };
            let refusal = if available {
                None
            } else if retired {
                Some(LinkRefusal::WrongState)
            } else {
                if document.header.state == "applied" {
                    Some(LinkRefusal::AlreadyApplied)
                } else if document.header.state == "rejected" {
                    Some(LinkRefusal::Rejected)
                } else if match operation {
                    ProposalOperation::Edit | ProposalOperation::Submit => {
                        document.header.state != "draft"
                    }
                    ProposalOperation::Revise
                    | ProposalOperation::Retry
                    | ProposalOperation::Apply => document.header.state != "submitted",
                    ProposalOperation::Rebase | ProposalOperation::Cancel => {
                        !matches!(document.header.state.as_str(), "draft" | "submitted")
                    }
                    _ => false,
                } {
                    Some(LinkRefusal::WrongState)
                } else if matches!(
                    operation,
                    ProposalOperation::Revise | ProposalOperation::Rebase
                ) && matches!(
                    status,
                    ProposalStatus::Approved | ProposalStatus::Processing
                ) {
                    Some(LinkRefusal::ApplicationPending)
                } else if operation == ProposalOperation::Revise
                    && document.current_action_revision() != action.definition_revision
                {
                    Some(LinkRefusal::PackageChanged)
                } else if let Some(blocked_reason) = document.blocked_reason.as_deref() {
                    Some(blocked_link_refusal(blocked_reason))
                } else if operation == ProposalOperation::Retry && !retry_available {
                    // A review that has ended leaves nothing to retry: the
                    // same review outcome Apply reports names Revise.
                    let refusal = review_refusal
                        .filter(|refusal| refusal.pair().1 == LinkRecovery::Revise)
                        .unwrap_or(LinkRefusal::InvalidInput);
                    Some(refusal)
                } else if operation == ProposalOperation::Submit && attachment_refusal.is_some() {
                    attachment_refusal
                } else if !review_available {
                    Some(LinkRefusal::DependencyOutage)
                } else if let Some(refusal) = review_refusal {
                    Some(refusal)
                } else {
                    Some(LinkRefusal::PendingReview)
                }
            };
            let refusal = refusal.map(|refusal| reachable_refusal(action, document, refusal));
            let mut link = json!({"method":if matches!(operation,ProposalOperation::Get|ProposalOperation::GetReviewContext|ProposalOperation::GetReviewStatus){"GET"}else{"POST"},
                "path":path,"accessProfile":authority.common.access_profile(),"operation":proposal_operation_name(authority.operation),
                "availability":ProposalAvailability::new(document.header.workflow_revision as u64, refusal)});
            if !matches!(
                operation,
                ProposalOperation::Get
                    | ProposalOperation::GetReviewContext
                    | ProposalOperation::GetReviewStatus
            ) {
                link["ifMatch"] = json!(self.proposal_etag(document, &authority)?);
            }
            value["links"][name] = link;
        }
        let CompiledActionExecution::Proposal { proposal: policy } = &action.execution else {
            return Err(MutationError::Unavailable);
        };
        let permission = current.permission(policy);
        if let Some(permission) = permission {
            // Attachments are Get-scoped like the inputs: the same gate decides them.
            let read = get_authority.as_ref();
            let write = crate::api::proposals::authorize(
                registry,
                action,
                claims,
                Some(current.common.access_profile()),
                ProposalAuthorityOperation::Lifecycle(ProposalOperation::Edit),
                Some(document.proposal_id),
                self.party_selection(document, current),
            )
            .map(|authority| for_same_request(authority, current));
            let write = match write {
                Some(authority) => link_readable(
                    self.check_proposal_document_guarded(
                        guarded, registry, document, &authority, false,
                    )
                    .await,
                )?
                .then_some(authority),
                None => None,
            };
            let metadata = if read.is_some() && !permission.readable_attachments.is_empty() {
                crate::attachment_store::metadata(
                    guarded.transaction(),
                    &document.action_id,
                    document.proposal_id,
                    document.header.submission_version,
                )
                .await?
            } else {
                BTreeMap::new()
            };
            let mut slots = Map::new();
            for (id, slot) in &policy.attachments {
                let readable = read.is_some() && permission.readable_attachments.contains(id);
                let writable = write.is_some() && permission.writable_attachments.contains(id);
                if !readable && !writable {
                    continue;
                }
                let path = format!("/v1/proposals/{}/attachments/{id}", document.proposal_id);
                let mut descriptor = json!({"id":id,"required":slot.required,"maximumBytes":slot.maximum_bytes,
                    "contentTypes":slot.content_types,"classification":slot.classification,"links":{}});
                crate::artifacts::describe_attachment_slot(&mut descriptor, slot);
                if readable {
                    if let Some(metadata) = metadata.get(id) {
                        descriptor["value"] = json!({"submissionVersion":document.header.submission_version,
                            "sha256":metadata.sha256,"byteSize":metadata.byte_size,"contentType":metadata.content_type,
                            "uploadedAt":metadata.uploaded_at,"verificationStatus":metadata.verification_status});
                        if let Some(document_type) = &metadata.document_type {
                            descriptor["value"]["documentType"] = json!(document_type);
                        }
                        if metadata.verification_status.permits_content() {
                            descriptor["links"]["download"] = json!({"method":"GET","path":format!("{path}?submissionVersion={}",document.header.submission_version),
                                "accessProfile":current.common.access_profile(),"operation":"download",
                                "availability":ProposalAvailability::new(document.header.workflow_revision as u64, None)});
                        }
                    }
                }
                if writable && document.header.state == "draft" && document.blocked_reason.is_none()
                {
                    let write = write.as_ref().ok_or(MutationError::Unavailable)?;
                    let etag = self.proposal_etag(document, write)?;
                    for (name, method) in [("upload", "PATCH"), ("remove", "DELETE")] {
                        descriptor["links"][name] = json!({"method":method,"path":path,"accessProfile":current.common.access_profile(),
                            "ifMatch":etag,"operation":name,"availability":ProposalAvailability::new(document.header.workflow_revision as u64, None)});
                    }
                }
                slots.insert(id.clone(), descriptor);
            }
            if !slots.is_empty() {
                value["attachments"] = Value::Object(slots);
            }
            self.append_forms(
                guarded, registry, action, document, current, claims, permission, read, status,
                &mut value,
            )
            .await?;
            self.append_additions(
                guarded, registry, action, document, current, claims, permission, read, status,
                &mut value,
            )
            .await?;
        }
        Ok((value, thread_side))
    }
}

fn public_inputs(
    action: &CompiledAction,
    readable: &BTreeSet<String>,
    inputs: Option<&Map<String, Value>>,
) -> Option<Map<String, Value>> {
    let inputs = inputs?;
    if readable.is_empty() {
        return None;
    }
    Some(
        action
            .inputs
            .iter()
            .filter(|input| readable.contains(&input.id))
            .filter_map(|input| {
                inputs
                    .get(&input.id)
                    .map(|value| (input.api_name.clone(), value.clone()))
            })
            .collect(),
    )
}

/// Observe only BReg's retained state for the current frozen binding. No
/// authority polling or guard execution belongs in a Proposal observation.
async fn proposal_application_status(
    tx: &Transaction<'_>,
    document: &ProposalDocument,
    frozen: &crate::proposal_workflow::ProposalSnapshot,
) -> Result<Value, MutationError> {
    let automatic = frozen.application_policy().is_automatic();
    let mut value = json!({"mode":if automatic {"automatic"} else {"manual"}});
    match document.header.state.as_str() {
        "applied" | "cancelled" | "rejected" => {
            value["state"] = json!(document.header.state);
            return Ok(value);
        }
        "submitted" => {}
        _ => return Err(MutationError::PreconditionFailed),
    }
    // An ended review blocks the submission before any application. Review
    // outcomes stay out of this status, as for every other decision.
    let application_blocked = document
        .blocked_reason
        .as_deref()
        .is_some_and(|reason| reason != REVIEW_ENDED_BLOCK);
    if application_blocked && !automatic {
        value["state"] = json!("blocked");
        let (reason, recovery) = blocked_application_status(document);
        value["reason"] = json!(reason);
        value["recovery"] = json!(recovery);
        return Ok(value);
    }
    if !automatic {
        let awaiting_review = !matches!(
            review_progress(tx, document, frozen).await?,
            ProposalReviewProgress::NotRequired | ProposalReviewProgress::Approved
        );
        value["state"] = json!(if awaiting_review {
            "awaiting-review"
        } else if document.evidence_held {
            "blocked"
        } else {
            "pending"
        });
        if value["state"] == "blocked" {
            let (reason, recovery) =
                automatic_application_recovery(Some("evidence-not-accepted"), false);
            value["reason"] = json!(reason);
            value["recovery"] = json!(recovery);
        }
        return Ok(value);
    }
    let row = tx
        .query_opt(
            "SELECT state,proposal_digest,system_grant_revision,executor,
        attempt_count,maximum_attempts,last_error_code,next_attempt_at<=clock_timestamp()
        FROM registry_internal.registry_proposal_application_jobs
        WHERE action_id=$1 AND proposal_id=$2 AND submission_version=$3",
            &[
                &document.action_id,
                &document.proposal_id,
                &document.header.submission_version,
            ],
        )
        .await
        .map_err(map_database_error)?;
    let Some(row) = row else {
        let CompiledProposalReview::Required {
            authority, policy, ..
        } = frozen.review_requirement()
        else {
            return Err(MutationError::PreconditionFailed);
        };
        // Review precedes application-job creation. This is an observation of
        // the exact retained local binding, not a fetch of review authority.
        let review = tx
            .query_opt(
                "SELECT s.proposal_digest,s.authority,s.expected_policy,
            s.on_approved_mode,s.executor,r.status,s.withdrawn
            FROM registry_internal.registry_proposal_review_submissions s
            LEFT JOIN registry_internal.registry_proposal_review_results r
              USING(action_id,proposal_id,submission_version)
            WHERE s.action_id=$1 AND s.proposal_id=$2 AND s.submission_version=$3",
                &[
                    &document.action_id,
                    &document.proposal_id,
                    &document.header.submission_version,
                ],
            )
            .await
            .map_err(map_database_error)?
            .ok_or(MutationError::PreconditionFailed)?;
        if review.get::<_, String>(0) != frozen.effect_digest().as_str()
            || review.get::<_, String>(1) != *authority
            || review.get::<_, Value>(2)
                != serde_json::to_value(policy).map_err(|_| MutationError::Unavailable)?
            || review.get::<_, String>(3) != "automatic"
            || review.get::<_, Option<String>>(4).as_deref() != Some("builtin")
        {
            return Err(MutationError::PreconditionFailed);
        }
        let result: Option<String> = review.get(5);
        let withdrawn: bool = review.get(6);
        if result.as_deref() == Some("approved") && !withdrawn {
            return Err(MutationError::PreconditionFailed);
        }
        // Without a job no executor has run, so nothing here is an
        // application refusal. A review outcome, a failed review submission
        // or a withdrawal is reported by the Apply, Retry and Revise links.
        // A withdrawn round cannot create its application even when a late
        // approval is retained or a restoring package clears the block.
        let blocked = application_blocked || withdrawn;
        value["state"] = json!(if blocked {
            "blocked"
        } else {
            "awaiting-review"
        });
        value["automaticRetry"] = json!({"scheduled":false,"attempts":0,
            "maximumAttempts":frozen.application_policy().maximum_attempts()});
        if blocked {
            let (reason, recovery) = blocked_application_status(document);
            value["reason"] = json!(reason);
            value["recovery"] = json!(recovery);
        }
        return Ok(value);
    };
    let state: String = row.get(0);
    let attempts: i32 = row.get(4);
    let maximum: i32 = row.get(5);
    if row.get::<_, String>(1) != frozen.effect_digest().as_str()
        || Some(row.get::<_, String>(2).as_str()) != frozen.system_grant_revision()
        || row.get::<_, String>(3) != "builtin"
        || !application_budget_matches(
            frozen.application_policy().maximum_attempts(),
            &state,
            attempts,
            maximum,
        )
    {
        return Err(MutationError::PreconditionFailed);
    }
    let error: Option<String> = row.get(6);
    let lease_expired: bool = row.get(7);
    let exhausted = attempts >= maximum && (state != "applying" || lease_expired);
    value["state"] = json!(match state.as_str() {
        "queued" if !exhausted => "pending",
        "applying" if !exhausted => "applying",
        "queued" | "applying" | "blocked" | "cancelled" => "blocked",
        _ => return Err(MutationError::PreconditionFailed),
    });
    value["automaticRetry"] = json!({
        "scheduled":!exhausted && (state=="queued" || state=="applying" && lease_expired),
        "attempts":attempts,"maximumAttempts":maximum
    });
    // Activation permanently closes this application even if a later rollback
    // clears the package block. Its requester can still inspect, Rebase or Cancel.
    if application_blocked || state == "cancelled" {
        value["state"] = json!("blocked");
        let (reason, recovery) = blocked_application_status(document);
        value["reason"] = json!(reason);
        value["recovery"] = json!(recovery);
        value["automaticRetry"]["scheduled"] = json!(false);
        return Ok(value);
    }
    if value["state"] == "blocked" || error.is_some() {
        let (reason, recovery) = automatic_application_recovery(error.as_deref(), exhausted);
        value["reason"] = json!(reason);
        value["recovery"] = json!(recovery);
    }
    Ok(value)
}

/// Why the Proposal is blocked, whoever acts next. The stored block comes
/// first, because it is the more exact one. An application can wait for staff
/// without one, and its reason then speaks for the Proposal. A queued
/// or running attempt is not blocked, whatever its last attempt reported.
fn public_blocked_reason<'a>(
    document: &'a ProposalDocument,
    application: &'a Value,
) -> Option<&'a str> {
    if !matches!(document.header.state.as_str(), "draft" | "submitted") {
        return None;
    }
    document.blocked_reason.as_deref().or_else(|| {
        (application["state"] == "blocked")
            .then(|| application["reason"].as_str())
            .flatten()
    })
}

fn automatic_application_recovery(
    error: Option<&str>,
    exhausted: bool,
) -> (&'static str, &'static str) {
    let refusal = error.and_then(ApplicationRefusal::from_storage);
    match error {
        Some("dependency-outage" | "source-unavailable" | "executor-unavailable") => {
            ("dependency-outage", "retry")
        }
        Some("evidence-not-accepted") => ("evidence-not-accepted", "retry"),
        Some("identifier-exhausted") => ("identifier-exhausted", "retry"),
        _ if exhausted && refusal.and_then(ApplicationRefusal::party_error).is_none() => {
            ("attempts-exhausted", "correct-input")
        }
        Some("lease-expired") => ("lease-expired", "retry"),
        _ => refusal.map_or(
            ("application-refused", "correct-input"),
            ApplicationRefusal::status,
        ),
    }
}

// A refused Apply advances the workflow revision without a success receipt.
// Only the exact original key, authority and request can replay its refusal.
fn party_refusal_binding(binding: &crate::idempotency::ResolvedIdempotencyBinding) -> String {
    crate::idempotency::sha256_reference(
        "breg-party-refusal-v1",
        &[&binding.key_reference, &binding.binding_reference],
    )
}

fn replay_party_refusal(
    document: &ProposalDocument,
    binding: &crate::idempotency::ResolvedIdempotencyBinding,
) -> Result<(), MutationError> {
    if document
        .party_refusal_binding
        .as_ref()
        .is_some_and(|digest| *digest == party_refusal_binding(binding))
    {
        return Err(document
            .blocked_reason
            .as_deref()
            .and_then(ApplicationRefusal::from_storage)
            .and_then(ApplicationRefusal::party_error)
            .unwrap_or(MutationError::Unavailable));
    }
    Ok(())
}

fn blocked_link_refusal(reason: &str) -> LinkRefusal {
    if reason == REVIEW_ENDED_BLOCK {
        return LinkRefusal::ReviewEnded;
    }
    match ApplicationRefusal::from_storage(reason) {
        Some(ApplicationRefusal::Rebase) => LinkRefusal::TargetChanged,
        Some(ApplicationRefusal::Revise) => LinkRefusal::ReviseInput,
        Some(ApplicationRefusal::Outside) => LinkRefusal::TargetOutsideParty,
        Some(ApplicationRefusal::Transfer) => LinkRefusal::TransferRefused,
        None => LinkRefusal::PackageChanged,
    }
}

/// Whether the party can lift the block with Revise. The other blocks need
/// Rebase or Cancel.
fn revisable_block(document: &ProposalDocument) -> bool {
    matches!(
        document.blocked_reason.as_deref(),
        Some("application-refused" | "application-rebase" | REVIEW_ENDED_BLOCK)
    )
}

/// Whether Revise can take the submission further under the active Action.
fn revise_fits(action: &CompiledAction, document: &ProposalDocument) -> bool {
    (document.blocked_reason.is_none() || revisable_block(document))
        && document.current_action_revision() == action.definition_revision
}

/// Rebase starts over, so nobody can use it on an Action closed to new work.
/// A refusal that names it names what is left instead: Revise where it still
/// fits, otherwise Cancel. The test is the Action's, not the caller's: a
/// recovery describes the Proposal to every reader, and a reader without Start
/// must not be told that a Proposal its requester can Rebase is lost.
fn reachable_refusal(
    action: &CompiledAction,
    document: &ProposalDocument,
    refusal: LinkRefusal,
) -> LinkRefusal {
    if refusal.pair().1 != LinkRecovery::Rebase || !action.permissions.is_empty() {
        refusal
    } else if revise_fits(action, document) {
        LinkRefusal::ReviseInput
    } else {
        LinkRefusal::ActionClosed
    }
}

/// The application status under the rule of [`reachable_refusal`].
fn reachable_application_status(
    action: &CompiledAction,
    document: &ProposalDocument,
    mut status: Value,
) -> Value {
    if status["recovery"] == "rebase" && action.permissions.is_empty() {
        let (reason, recovery) = if revise_fits(action, document) {
            ApplicationRefusal::Revise.status()
        } else {
            ("package-changed", "cancel")
        };
        status["reason"] = json!(reason);
        status["recovery"] = json!(recovery);
    }
    status
}

fn blocked_application_status(document: &ProposalDocument) -> (&'static str, &'static str) {
    document
        .blocked_reason
        .as_deref()
        .and_then(ApplicationRefusal::from_storage)
        .map_or(("package-changed", "rebase"), ApplicationRefusal::status)
}

fn application_actor_disclosed(
    registry: &CompiledRegistry,
    document: &ProposalDocument,
    authority: &ProposalAuthority,
) -> Result<bool, MutationError> {
    if authority.operation != ProposalAuthorityOperation::Lifecycle(ProposalOperation::Get) {
        return Ok(false);
    }
    if authority.task_grant.as_ref().is_some_and(|grant| {
        let collection = format!("proposal:{}", document.proposal_id);
        !grant
            .bounds()
            .breg_permissions()
            .is_some_and(|permissions| {
                permissions.iter().any(|permission| {
                    permission.collection() == collection
                        && permission
                            .operations()
                            .iter()
                            .any(|operation| operation == "get-application-actor")
                })
            })
    }) {
        return Ok(false);
    }
    let action = proposal_action(registry, &document.action_id)?;
    let CompiledActionExecution::Proposal { proposal } = &action.execution else {
        return Err(MutationError::InvalidRequest);
    };
    Ok(proposal.permissions.iter().any(|permission| {
        permission.profile_id == authority.common.access_profile()
            && permission.party == authority.party
            && permission
                .operations
                .contains(&ProposalOperation::GetApplicationActor)
    }))
}

fn public_application(
    application: &crate::proposal_workflow::ApplicationReceipt,
    disclose_actor: bool,
) -> Value {
    let mut value = json!({"applicationId":application.application_id().as_str(),
        "submissionVersion":application.version().get(),
        "effectDigest":application.effect_digest().as_str(),
        "resultLinks":application.result_links()});
    if disclose_actor {
        value["appliedBy"] = json!(application.applied_by().as_str());
        value["appliedAt"] = json!(application.applied_at().as_str());
    }
    value
}

fn proposal_change_context(
    recorded: Option<Uuid>,
) -> Result<Option<crate::history_context::ChangeContext>, MutationError> {
    crate::history_context::ChangeContext::attach_acting_for(None, recorded)
        .map_err(|_| MutationError::InvalidRequest)
}

fn frozen_scope(
    frozen: &crate::proposal_workflow::ProposalSnapshot,
) -> Result<BTreeMap<(String, Uuid), Option<i64>>, MutationError> {
    let mut targets = BTreeMap::new();
    for target in frozen.input_targets() {
        let id = Uuid::parse_str(target.record_id.as_str())
            .map_err(|_| MutationError::PreconditionFailed)?;
        targets.insert((target.record_type.clone(), id), None);
    }
    for effect in frozen.effects() {
        if let Some(id) = effect.target().existing_record_id() {
            targets.insert(
                (
                    effect.target().entity_id().as_str().to_owned(),
                    Uuid::parse_str(id.as_str()).map_err(|_| MutationError::PreconditionFailed)?,
                ),
                effect
                    .target()
                    .base_revision()
                    .map(|revision| revision.get()),
            );
        }
    }
    if let Some(guards) = frozen.application_preconditions()? {
        for target in &guards.targets {
            targets.insert(
                (
                    target.entity_id.clone(),
                    Uuid::parse_str(target.record_id.as_str())
                        .map_err(|_| MutationError::PreconditionFailed)?,
                ),
                Some(target.expected_revision),
            );
        }
    }
    Ok(targets)
}

fn proposal_action<'a>(
    registry: &'a CompiledRegistry,
    id: &str,
) -> Result<&'a CompiledAction, MutationError> {
    let action = registry
        .actions()
        .actions
        .iter()
        .find(|action| action.id == id)
        .ok_or(MutationError::InvalidRequest)?;
    if !action.execution.is_proposal() {
        return Err(MutationError::InvalidRequest);
    }
    Ok(action)
}

/// Whether the active package still publishes the review context schema
/// `frozen` was submitted under, as `contract`. A submission that recorded no
/// revision is bound by the Action revision alone.
fn context_schema_current(
    frozen: &crate::proposal_workflow::ProposalSnapshot,
    contract: Option<&crate::compiler::review_context::CompiledReviewContextSchema>,
) -> bool {
    frozen
        .context_schema_revision()
        .is_none_or(|submitted| contract.is_some_and(|contract| contract.revision == submitted))
}

impl ProposalReviewProgress {
    /// The Apply availability a review that has not approved this
    /// submission gives. `None` for an approval or no review.
    fn apply_refusal(self) -> Option<LinkRefusal> {
        match self {
            Self::NotRequired | Self::Approved => None,
            Self::Pending => Some(LinkRefusal::PendingReview),
            // Retry resumes the delivery or lookup that failed.
            Self::Retrying => Some(LinkRefusal::DependencyOutage),
            Self::Rejected => Some(LinkRefusal::ReviewRejected),
            Self::ChangesRequested => Some(LinkRefusal::ChangesRequested),
            Self::Failed | Self::ApprovalExpired | Self::Answered | Self::Ended => {
                Some(LinkRefusal::ReviewEnded)
            }
        }
    }

    /// Why a decided review closes the ask, form and file links. The worker
    /// can block an application without storing a reason on the Proposal, so
    /// only the status tells that the party must revise.
    fn addition_refusal(self, status: ProposalStatus) -> LinkRefusal {
        self.apply_refusal().unwrap_or(match status {
            ProposalStatus::AwaitingParty => LinkRefusal::ReviseInput,
            _ => LinkRefusal::ApplicationPending,
        })
    }
}

/// Read the current submission's review progress. Withdrawal ends its
/// authority immediately; a late result remains historical evidence even
/// while remote cancellation is still pending.
async fn review_progress(
    tx: &Transaction<'_>,
    document: &ProposalDocument,
    frozen: &crate::proposal_workflow::ProposalSnapshot,
) -> Result<ProposalReviewProgress, MutationError> {
    if !matches!(
        frozen.review_requirement(),
        CompiledProposalReview::Required { .. }
    ) {
        return Ok(ProposalReviewProgress::NotRequired);
    }
    let row = tx
        .query_opt(
            "SELECT s.state,s.withdrawn,s.last_error_code IS NOT NULL,r.status,
        r.available_until<=transaction_timestamp()
        FROM registry_internal.registry_proposal_review_submissions s
        LEFT JOIN registry_internal.registry_proposal_review_results r
          USING(action_id,proposal_id,submission_version)
        WHERE s.action_id=$1 AND s.proposal_id=$2 AND s.submission_version=$3",
            &[
                &document.action_id,
                &document.proposal_id,
                &document.header.submission_version,
            ],
        )
        .await
        .map_err(map_database_error)?;
    let Some(row) = row else {
        return Ok(ProposalReviewProgress::Pending);
    };
    let state: String = row.get(0);
    let withdrawn: bool = row.get(1);
    let erroring: bool = row.get(2);
    let status: Option<String> = row.get(3);
    let expired: Option<bool> = row.get(4);
    if withdrawn {
        return Ok(ProposalReviewProgress::Ended);
    }
    Ok(match status.as_deref() {
        Some("approved") if expired == Some(true) => ProposalReviewProgress::ApprovalExpired,
        Some("approved") => ProposalReviewProgress::Approved,
        Some("rejected") => ProposalReviewProgress::Rejected,
        Some("changes-requested") => ProposalReviewProgress::ChangesRequested,
        Some("answered") => ProposalReviewProgress::Answered,
        Some("cancelled" | "superseded") => ProposalReviewProgress::Ended,
        Some(_) => ProposalReviewProgress::Pending,
        None if state == "failed" => ProposalReviewProgress::Failed,
        None if erroring && matches!(state.as_str(), "pending" | "uncertain" | "accepted") => {
            ProposalReviewProgress::Retrying
        }
        None => ProposalReviewProgress::Pending,
    })
}

/// The turn of a Proposal as it stands in this transaction.
pub(crate) async fn current_turn(
    tx: &Transaction<'_>,
    document: &ProposalDocument,
    frozen: Option<&crate::proposal_workflow::ProposalSnapshot>,
) -> Result<&'static str, MutationError> {
    let (state, context) = current_turn_context(tx, document, frozen).await?;
    Ok(crate::lifecycle::proposal_turn(state, context).as_str())
}

async fn current_status_and_turn(
    tx: &Transaction<'_>,
    document: &ProposalDocument,
    frozen: Option<&crate::proposal_workflow::ProposalSnapshot>,
) -> Result<(ProposalStatus, ProposalTurn), MutationError> {
    let (state, context) = current_turn_context(tx, document, frozen).await?;
    Ok(proposal_status_and_turn(state, context))
}

async fn current_turn_context(
    tx: &Transaction<'_>,
    document: &ProposalDocument,
    frozen: Option<&crate::proposal_workflow::ProposalSnapshot>,
) -> Result<(ProposalState, ProposalTurnContext), MutationError> {
    let state = ProposalState::from_storage(&document.header.state)
        .map_err(|_| MutationError::Unavailable)?;
    let (review, application) = if state == ProposalState::Submitted {
        let frozen = frozen.ok_or(MutationError::PreconditionFailed)?;
        (
            review_progress(tx, document, frozen).await?,
            proposal_application_status(tx, document, frozen).await?,
        )
    } else {
        (ProposalReviewProgress::NotRequired, Value::Null)
    };
    let mut context =
        proposal_turn_context(document.blocked_reason.is_some(), review, &application);
    context.ask_open = document.ask_open;
    context.message_unread = document.party_message_unread;
    Ok((state, context))
}

/// Whose move a Proposal waits on: the party that drives it, an official
/// who reviews or applies it, or nobody. Derived from the lifecycle state,
/// the current submission's review progress and its application status;
/// nothing stores it.
#[cfg(test)]
pub(crate) fn proposal_turn(
    state: &str,
    blocked: bool,
    review: ProposalReviewProgress,
    application: &Value,
) -> &'static str {
    let Ok(state) = ProposalState::from_storage(state) else {
        return ProposalTurn::Nobody.as_str();
    };
    crate::lifecycle::proposal_turn(state, proposal_turn_context(blocked, review, application))
        .as_str()
}

fn proposal_turn_context(
    blocked: bool,
    review: ProposalReviewProgress,
    application: &Value,
) -> ProposalTurnContext {
    let application = if application["mode"] == "manual" {
        ProposalApplicationProgress::Manual
    } else {
        match (
            application["state"].as_str(),
            application["recovery"].as_str(),
        ) {
            (Some("blocked"), Some("retry")) => ProposalApplicationProgress::BlockedRetry,
            (Some("blocked"), _) => ProposalApplicationProgress::BlockedOther,
            _ => ProposalApplicationProgress::Other,
        }
    };
    ProposalTurnContext {
        submission_blocked: blocked,
        review,
        ask_open: false,
        message_unread: false,
        application,
    }
}

/// The audit marker of a response that served a decision's public reason: a
/// read, a command, or a command's replay.
pub(crate) const PUBLIC_REASON_REFERENCE: &str = "proposal-review-public-reason";
pub(crate) const REVIEW_PROGRESS_REFERENCE: &str = "proposal-review-progress";

/// Whether the document check lets the caller see a Proposal in a projection.
/// A refusal omits the candidate from a collection or a link. A store failure
/// still fails the request, since the caller may be entitled to the candidate.
pub(crate) fn link_readable(outcome: Result<(), MutationError>) -> Result<bool, MutationError> {
    match outcome {
        Ok(()) => Ok(true),
        Err(
            MutationError::AuthorizationRefused(_)
            | MutationError::ActingForNotApplicable
            | MutationError::PreconditionFailed
            | MutationError::MembershipPreconditionFailed,
        ) => Ok(false),
        Err(error) => Err(error),
    }
}

/// Why the review authority refused one submission's hand-off for good, as
/// the allowlisted code recorded when it refused. A hand-off still pending,
/// accepted, retrying or withdrawn names no refusal, and neither does a
/// terminal failure on this side, which records no code.
async fn handoff_refusal(
    tx: &Transaction<'_>,
    action_id: &str,
    proposal_id: Uuid,
    version: i64,
) -> Result<Option<Value>, MutationError> {
    let row = tx
        .query_opt(
            "SELECT refusal_code
             FROM registry_internal.registry_proposal_review_submissions
             WHERE action_id=$1 AND proposal_id=$2 AND submission_version=$3
               AND state='failed' AND last_error_code='remote-refused' AND NOT withdrawn
               AND refusal_code IS NOT NULL",
            &[&action_id, &proposal_id, &version],
        )
        .await
        .map_err(map_database_error)?;
    Ok(row.map(|row| json!({"code": row.get::<_, String>(0)})))
}

/// The reviewer's decision on one submission, read through the protocol's
/// own result type. Only the status, its time and the public reason are
/// served: the public reason is the one reviewer text the protocol releases
/// to the subject's owner. Provider-side ends (cancelled, superseded) are not
/// decisions, and a result whose content retention erased has none.
async fn review_decision(
    tx: &Transaction<'_>,
    action_id: &str,
    proposal_id: Uuid,
    version: i64,
) -> Result<Option<Value>, MutationError> {
    let Some(row) = tx
        .query_opt(
            "SELECT result FROM registry_internal.registry_proposal_review_results
             WHERE action_id=$1 AND proposal_id=$2 AND submission_version=$3",
            &[&action_id, &proposal_id, &version],
        )
        .await
        .map_err(map_database_error)?
    else {
        return Ok(None);
    };
    let stored: Value = row.get(0);
    if stored.as_object().is_some_and(Map::is_empty) {
        return Ok(None);
    }
    let result: registry_review_protocol::ReviewResult =
        serde_json::from_value(stored).map_err(|_| MutationError::Unavailable)?;
    use registry_review_protocol::ReviewResultStatus as Status;
    if matches!(result.status, Status::Cancelled | Status::Superseded) {
        return Ok(None);
    }
    let mut decision = json!({
        "status": result.status,
        "decidedAt": result
            .completed_at
            .to_rfc3339_opts(chrono::SecondsFormat::Micros, true),
    });
    if let Some(reason) = result.public_reason {
        decision["publicReason"] = json!(reason);
    }
    Ok(Some(decision))
}

async fn proposal_review_result(
    tx: &Transaction<'_>,
    document: &ProposalDocument,
) -> Result<Value, MutationError> {
    let row = tx
        .query_opt(
            "SELECT status,result_id,
        to_char(completed_at AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"'),
        to_char(available_until AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"'),
        available_until<=transaction_timestamp()
        FROM registry_internal.registry_proposal_review_results
        WHERE action_id=$1 AND proposal_id=$2 AND submission_version=$3",
            &[
                &document.action_id,
                &document.proposal_id,
                &document.header.submission_version,
            ],
        )
        .await
        .map_err(map_database_error)?;
    Ok(match row {
        None => json!({"state":"pending"}),
        Some(row) => {
            json!({"state":if row.get::<_,bool>(4){"expired".to_owned()}else{row.get::<_,String>(0)},
            "resultId":row.get::<_,Uuid>(1),"completedAt":row.get::<_,String>(2),"availableUntil":row.get::<_,String>(3)})
        }
    })
}

fn reference_input_entity<'a>(
    action: &'a CompiledAction,
    input: &str,
) -> Result<&'a str, MutationError> {
    action
        .inputs
        .iter()
        .find(|declared| declared.id == input)
        .and_then(|declared| match &declared.field_type {
            crate::contract::FieldTypeSource::Reference { target, .. } => Some(target.as_str()),
            _ => None,
        })
        .ok_or(MutationError::InvalidRequest)
}

/// Whether a refused Apply leaves a manual submission waiting for staff:
/// Evidence answered and BReg did not accept the answer, as when Evidence
/// moved to a configuration revision this package does not name. The approval
/// stands. An automatic submission keeps the hold on its application job.
fn holds_manual_application(
    frozen: &crate::proposal_workflow::ProposalSnapshot,
    error: &MutationError,
) -> bool {
    use crate::action_evidence_client::EvidenceRecoveryClass;
    !frozen.application_policy().is_automatic()
        && matches!(
            error,
            MutationError::ActionEvidenceFailure { failure, .. }
                if failure.recovery_class() == EvidenceRecoveryClass::NotAccepted
        )
}

/// The refusal a leased automatic Apply records for an Evidence answer no
/// retry can change: a requirement the answer does not satisfy. Any other
/// answer holds the submission for staff or for the next attempt.
fn automatic_evidence_refusal(
    input: &ProposalMutationInput<'_>,
    error: &MutationError,
) -> Option<ApplicationRefusal> {
    use crate::action_evidence_client::EvidenceRecoveryClass;
    if input.executor_lease.is_none() || !input.authority.is_system() {
        return None;
    }
    let MutationError::ActionEvidenceFailure { failure, .. } = error else {
        return None;
    };
    match failure.recovery_class() {
        EvidenceRecoveryClass::NotSatisfied => Some(ApplicationRefusal::Revise),
        _ => None,
    }
}

/// Apply verifies the frozen Evidence rules. A submission frozen under the
/// active revision must still hold that revision's rules; one the active
/// activation carried is verified against its frozen rules, asked through the
/// active Action's Evidence contract. Unadmitted work is refused.
fn verify_proposal_evidence(
    action: &CompiledAction,
    frozen: &crate::proposal_workflow::ProposalSnapshot,
    admission: Option<crate::proposal_retention::SubmissionAdmission>,
    acquisitions: &[crate::action_evidence_client::VerifiedAcquisition],
) -> Result<(), MutationError> {
    let preconditions = frozen.application_preconditions()?;
    let guards = admitted_evidence_guards(action, preconditions, admission)?;
    let timestamps = frozen_evidence_timestamp_inputs(action, preconditions)?;
    crate::commit_evidence::verify(
        &guards,
        frozen.inputs(),
        |input| timestamps.contains(input),
        acquisitions,
    )
}

/// The frozen Evidence rules Apply verifies, once [`admit_frozen_rules`]
/// admits them.
fn admitted_evidence_guards(
    action: &CompiledAction,
    preconditions: Option<&crate::proposal_workflow::FrozenApplicationPreconditions>,
    admission: Option<crate::proposal_retention::SubmissionAdmission>,
) -> Result<Vec<crate::model::CompiledCommitEvidence>, MutationError> {
    let guards = preconditions
        .map(|guards| guards.evidence.as_slice())
        .unwrap_or(&[]);
    admit_frozen_rules(admission, guards, &action.commit_evidence)?;
    // Rules admitted under the same revision equal the active ones already.
    Ok(crate::commit_evidence::under_active_contract(
        guards,
        &action.commit_evidence,
    ))
}

/// Whether Apply may evaluate a submission's `frozen` commit rules, as the
/// compatibility check admitted it: under the same Action revision they must
/// equal the `active` Action's; carried by the active activation, they stand
/// alone and no condition of the active Action is evaluated. An unadmitted
/// submission is refused.
fn admit_frozen_rules<T: PartialEq>(
    admission: Option<crate::proposal_retention::SubmissionAdmission>,
    frozen: &[T],
    active: &[T],
) -> Result<(), MutationError> {
    use crate::proposal_retention::SubmissionAdmission;
    match admission {
        Some(SubmissionAdmission::Carried) => Ok(()),
        Some(SubmissionAdmission::SameRevision) if frozen == active => Ok(()),
        Some(SubmissionAdmission::SameRevision) | None => Err(MutationError::PreconditionFailed),
    }
}

/// The timestamp flags of the inputs the frozen Evidence rules read. A
/// snapshot frozen before Submit recorded them reads them, and nothing else,
/// from the active Action; an input it no longer declares is refused.
/// Activation blocks such a snapshot when one of those inputs changed type or
/// was removed, so the active Action still answers as at Submit. This
/// fallback can go at the first upgrade stop after which no snapshot without
/// `evidenceTimestampInputs` can be open.
fn frozen_evidence_timestamp_inputs(
    action: &CompiledAction,
    preconditions: Option<&crate::proposal_workflow::FrozenApplicationPreconditions>,
) -> Result<BTreeSet<String>, MutationError> {
    let Some(preconditions) = preconditions else {
        return Ok(BTreeSet::new());
    };
    match &preconditions.evidence_timestamp_inputs {
        Some(timestamps) => Ok(timestamps.clone()),
        None => crate::commit_evidence::timestamp_inputs(&preconditions.evidence, &action.inputs),
    }
}
fn validate_proposal_input(
    action: &CompiledAction,
    input: &Map<String, Value>,
) -> Result<Map<String, Value>, MutationError> {
    proposal_prepare::validate_draft_inputs(action, input)?;
    Ok(input.clone())
}
fn input_targets(
    action: &CompiledAction,
    input: &Map<String, Value>,
) -> Result<Vec<(String, Uuid)>, MutationError> {
    proposal_prepare::input_target_bindings(action, input)?
        .into_iter()
        .map(|target| {
            Ok((
                target.record_type,
                Uuid::parse_str(target.record_id.as_str())
                    .map_err(|_| MutationError::InvalidRequest)?,
            ))
        })
        .collect()
}
/// Save the Records `input` names on the draft and read the document back with
/// them, as the caller's start authority is then checked against.
async fn bind_input_targets(
    tx: &Transaction<'_>,
    action: &CompiledAction,
    proposal_id: Uuid,
    input: &Map<String, Value>,
) -> Result<ProposalDocument, MutationError> {
    let targets = input_targets(action, input)?;
    proposal_store::save_input_targets(tx, &action.id, proposal_id, &targets).await?;
    proposal_store::load_document(tx, proposal_id, proposal_store::DocumentLock::None).await
}
/// The fields the frozen effects change on `target`.
fn frozen_target_field_names(
    frozen: &crate::proposal_workflow::ProposalSnapshot,
    target: &ProposalTargetSnapshot,
) -> BTreeSet<String> {
    frozen
        .effects()
        .iter()
        .filter(|effect| {
            effect.target().entity_id().as_str() == target.entity_id
                && effect
                    .target()
                    .existing_record_id()
                    .or_else(|| effect.target().reserved_record_id())
                    .is_some_and(|id| id.as_str() == target.record_id.to_string())
        })
        .flat_map(|effect| {
            effect
                .field_changes()
                .iter()
                .map(|change| change.field().as_str().to_owned())
        })
        .collect()
}

/// The values that `after` holds for the changed `fields` of a Patch.
fn frozen_target_patch_fields(
    fields: &BTreeSet<String>,
    after: &Map<String, Value>,
) -> Result<Map<String, Value>, MutationError> {
    fields
        .iter()
        .map(|field| {
            after
                .get(field)
                .cloned()
                .map(|value| (field.clone(), value))
                .ok_or(MutationError::PreconditionFailed)
        })
        .collect()
}

/// Refuse an application whose frozen rows leave the applier's target
/// boundaries or its disclosure, before any guard is evaluated.
fn precheck_frozen_proposal_boundaries_and_disclosure(
    registry: &CompiledRegistry,
    action: &CompiledAction,
    authority: &ProposalAuthority,
    frozen: &crate::proposal_workflow::ProposalSnapshot,
    targets: &[ProposalTargetSnapshot],
) -> Result<(), MutationError> {
    let CompiledActionExecution::Proposal { proposal: policy } = &action.execution else {
        return Err(MutationError::PreconditionFailed);
    };
    let writer = disclosure_writer(authority, frozen);
    for target in targets {
        let entity = registry
            .entities()
            .get(&target.entity_id)
            .ok_or(MutationError::PreconditionFailed)?;
        if !authority
            .authorizes_snapshot(entity, target.record_id, &target.after)
            .map_err(|_| MutationError::PreconditionFailed)?
        {
            return Err(MutationError::WriteOutsideBoundary);
        }
        let before_allocation = target.operation == Operation::Create
            && policy.allocate_identifiers == crate::contract::IdentifierAllocation::Apply;
        let write_fields = if target.operation == Operation::Patch {
            let fields = frozen_target_field_names(frozen, target);
            frozen_target_patch_fields(&fields, &target.after)?
        } else {
            target.after.clone()
        };
        precheck_plan_write_disclosure(
            entity,
            writer,
            target.before.as_ref(),
            &write_fields,
            before_allocation,
        )?;
    }
    Ok(())
}

/// The profile whose disclosure conditions the write rule checks on a Proposal
/// write. A manual application is checked as the applier. An automatic
/// application is checked as the profile that submitted the version, or as the
/// system apply profile when the version names none. A profile removed or no
/// longer exempt since submit is bound, so the write is refused. This check
/// does not change who writes: an automatic application still reads and writes
/// under the system apply profile, which no `record` condition can exempt, so
/// the row policy refuses a target that condition matches, or would mark,
/// whatever this check allows.
fn disclosure_writer<'a>(
    authority: &'a ProposalAuthority,
    frozen: &'a crate::proposal_workflow::ProposalSnapshot,
) -> &'a str {
    if !authority.is_system() {
        return authority.common.access_profile();
    }
    match frozen.submitted_profile() {
        Some(profile) if profile != crate::disclosure::TIMER_ACCESS_PROFILE => profile,
        _ => authority.common.access_profile(),
    }
}

fn transition_context(actor: &str) -> Result<TrustedTransitionContext, MutationError> {
    Ok(TrustedTransitionContext::from_verified_context(
        TrustedActorRef::from_verified_context(actor).map_err(workflow_error)?,
        TrustedTimestamp::from_server_clock(chrono::Utc::now().to_rfc3339())
            .map_err(workflow_error)?,
    ))
}

/// Evaluate the plan a Submit freezes. A handler computes on a blocking
/// thread, so other requests on the async threads keep running meanwhile.
async fn evaluate_submission_plan(
    action: &CompiledAction,
    values: &Map<String, Value>,
    evaluation_date: Option<time::Date>,
    deadline: tokio::time::Instant,
) -> Result<crate::action_handler::ActionHandlerOutcome, MutationError> {
    let evaluated = if action.handler.is_none() {
        crate::action_handler::evaluate_plan_detailed(
            action,
            values,
            evaluation_date,
            deadline.into_std(),
        )
    } else {
        // The blocking worker owns only bounded inputs and compiled
        // declarations. It holds no database authority, so it cannot settle
        // the Proposal after the caller leaves.
        let compiled_action = action.clone();
        let handler_inputs = values.clone();
        tokio::task::spawn_blocking(move || {
            crate::action_handler::evaluate_plan_detailed(
                &compiled_action,
                &handler_inputs,
                evaluation_date,
                deadline.into_std(),
            )
        })
        .await
        .map_err(|_| MutationError::Unavailable)?
    };
    evaluated.map_err(|diagnostic| {
        diagnostic.log_failure(action, "submit");
        submit_handler_error(action, &diagnostic)
    })
}

fn submit_handler_error(
    action: &CompiledAction,
    diagnostic: &ActionHandlerDiagnostic,
) -> MutationError {
    if let (ActionHandlerError::Input, Some(id)) = (diagnostic.kind, diagnostic.field.as_deref()) {
        if let Some(input) = action.inputs.iter().find(|input| input.id == id) {
            return MutationError::InvalidRequestAt(RequestLocation::action_input(&input.api_name));
        }
    }
    MutationError::ActionHandlerFailure(diagnostic.kind)
}

fn workflow_error(error: crate::proposal_workflow::WorkflowError) -> MutationError {
    match error {
        crate::proposal_workflow::WorkflowError::Rejected => MutationError::ProposalRejected,
        _ => MutationError::PreconditionFailed,
    }
}
fn verify_current_approval(
    id: Uuid,
    frozen: &crate::proposal_workflow::ProposalSnapshot,
    review_evidence: Option<&crate::review_integration::AcceptedReviewEvidence>,
) -> Result<(), MutationError> {
    if let CompiledProposalReview::Required {
        authority,
        source,
        policy,
    } = frozen.review_requirement()
    {
        if !review_evidence.is_some_and(|evidence| {
            evidence.matches_proposal(
                authority,
                source,
                policy,
                &id.to_string(),
                frozen.version().get(),
                frozen.effect_digest().as_str(),
                &chrono::Utc::now().to_rfc3339(),
            )
        }) {
            return Err(MutationError::PreconditionFailed);
        }
    }
    Ok(())
}

fn verify_apply_binding(
    input: &ProposalMutationInput<'_>,
    frozen: &crate::proposal_workflow::ProposalSnapshot,
) -> Result<(), MutationError> {
    if input.submission_version != Some(frozen.version().get())
        || input.effect_digest != Some(frozen.effect_digest().as_str())
    {
        return Err(MutationError::PreconditionFailed);
    }
    Ok(())
}
#[allow(clippy::too_many_arguments)]
async fn verify_guard_sql(
    tx: &Transaction<'_>,
    entity: &CompiledEntity,
    guard: &crate::model::CompiledCommitGuard,
    record_id: Uuid,
    input: &Map<String, Value>,
    actual_revision: i64,
    expected_revision: Option<i64>,
    registry: &CompiledRegistry,
    now: time::OffsetDateTime,
) -> Result<(), MutationError> {
    if guard.revision_unchanged {
        return if expected_revision == Some(actual_revision) && actual_revision > 0 {
            Ok(())
        } else {
            Err(MutationError::PreconditionFailed)
        };
    }
    if crate::commit_guard::guard_matches_sql_on_locked_row(
        tx, entity, record_id, guard, input, registry, now, true,
    )
    .await?
    .ok_or(MutationError::PreconditionFailed)?
    {
        Ok(())
    } else {
        Err(MutationError::ProposalGuardFailed(Box::new(
            ProposalGuardFailure {
                record_id,
                guard: guard.clone(),
                input: input.clone(),
                evaluated_at: now,
            },
        )))
    }
}

/// A frozen Proposal holds its guards without labels, so a refusal at Apply
/// takes the label from the Action as it is compiled now.
fn restore_guard_label(error: MutationError, action: &CompiledAction) -> MutationError {
    let MutationError::ProposalGuardFailed(mut failure) = error else {
        return error;
    };
    failure.guard.label = action
        .requires
        .iter()
        .find(|guard| guard.input == failure.guard.input && guard.when == failure.guard.when)
        .and_then(|guard| guard.label.clone());
    MutationError::ProposalGuardFailed(failure)
}

fn proposal_read_fields(action: &CompiledAction, entity_id: &str) -> BTreeSet<String> {
    action
        .target_uses
        .iter()
        .filter(|target| target.entity_id == entity_id)
        .flat_map(|target| target.fields.iter().cloned())
        .chain(
            action
                .requires
                .iter()
                .filter(|guard| guard.entity_id == entity_id)
                .flat_map(crate::model::CompiledCommitGuard::referenced_fields),
        )
        .collect()
}
/// Read the stored row of a Proposal target whose membership key decides
/// which membership row admits the write. The probe installs the target's
/// inspection context for the read and restores the transaction's previous
/// context afterwards, so no later statement runs under it by accident. A
/// target the caller can no longer read, or a store failure, fails the write:
/// a committed write never carries a membership audit it could not determine.
async fn read_admitting_row(
    guarded: &mut crate::postgres::GuardedTransaction<'_>,
    registry: &CompiledRegistry,
    action: &CompiledAction,
    authority: &ProposalAuthority,
    document: &ProposalDocument,
    entity: &CompiledEntity,
    record_id: Uuid,
) -> Result<CurrentRow, MutationError> {
    let previous: Option<String> = guarded
        .transaction()
        .query_one(
            "SELECT current_setting('registry.proposal_target_context', true)",
            &[],
        )
        .await
        .map_err(map_database_error)?
        .get(0);
    authority
        .install_target(
            guarded.transaction(),
            registry,
            document.proposal_id,
            u32::try_from(document.header.submission_version)
                .map_err(|_| MutationError::Unavailable)?,
            ProposalTargetPhase::Inspection,
            &entity.id,
            record_id,
            Operation::Get,
            &proposal_read_fields(action, &entity.id),
            None,
            None,
        )
        .await
        .map_err(target_install_error)?;
    let (policy_kind, policy_profile) = authority.policy_role();
    let row = load_proposal_row_as(
        guarded,
        policy_kind,
        policy_profile,
        entity,
        record_id,
        false,
    )
    .await;
    guarded
        .transaction()
        .execute(
            "SELECT set_config('registry.proposal_target_context', $1, true)",
            &[&previous.unwrap_or_default()],
        )
        .await
        .map_err(map_database_error)?;
    row
}

/// `record_revision` is the revision of the Record the candidate changes, and
/// `None` for a Record the Proposal creates.
#[allow(clippy::too_many_arguments)]
async fn check_proposal_candidate_field_rules(
    tx: &Transaction<'_>,
    entity: &CompiledEntity,
    action: &CompiledAction,
    resolved: &proposal_prepare::ResolvedProposalTargets<'_>,
    record_id: Uuid,
    record_revision: Option<i64>,
    after: &Map<String, Value>,
    access_profile: &str,
) -> Result<(), MutationError> {
    let mut rules = Vec::new();
    for field in entity.fields.values() {
        for (kind, expr) in [
            ("required-when", field.required_when.as_ref()),
            ("allowed-when", field.allowed_when.as_ref()),
        ] {
            if let Some(expr) = expr {
                rules.push((
                    field,
                    kind,
                    crate::predicate::field_rule_id(&field.id, kind),
                    expr,
                ));
            }
        }
    }
    if rules.is_empty() {
        return Ok(());
    }

    let mut needed_fields = BTreeSet::new();
    for (field, _, _, expr) in &rules {
        needed_fields.insert(field.id.clone());
        needed_fields.extend(expr.subjects());
    }

    let mut candidate_json = Map::new();
    for field_id in &needed_fields {
        let Some(field) = entity.fields.get(field_id) else {
            continue;
        };
        if field.encryption.is_some()
            || matches!(
                field.field_type,
                crate::contract::FieldTypeSource::Crs84Point { .. }
                    | crate::contract::FieldTypeSource::Crs84Polygon { .. }
            )
        {
            continue;
        }
        if let Some(value) = after.get(field_id) {
            if !value.is_null() {
                candidate_json.insert(field.physical_name.clone(), value.clone());
            }
        }
    }
    let json_text = serde_json::to_string(&Value::Object(candidate_json))
        .map_err(|_| MutationError::Unavailable)?;

    let sql = {
        let resolve = |field_id: &str| {
            entity.fields.get(field_id).map(|f| {
                // Encrypted and geometry controlling fields are omitted from
                // candidate_json, so resolve them to their nullness in `after`.
                let is_non_jsonb = f.encryption.is_some()
                    || matches!(
                        f.field_type,
                        crate::contract::FieldTypeSource::Crs84Point { .. }
                            | crate::contract::FieldTypeSource::Crs84Polygon { .. }
                    );
                let col_sql = if is_non_jsonb {
                    if after.get(field_id).is_some_and(|v| !v.is_null()) {
                        "1".to_owned()
                    } else {
                        "NULL".to_owned()
                    }
                } else {
                    format!("candidate.{}", quote_identifier(&f.physical_name))
                };
                (col_sql, f.field_type.clone())
            })
        };
        let resolver = crate::predicate::SqlColumnResolver {
            resolve: &resolve,
            inputs: None,
            today: None,
        };

        let mut cases = Vec::with_capacity(rules.len());
        for (field, kind, rule_id, expr) in &rules {
            // Encrypted and geometry governed fields are excluded from candidate_json
            // so plaintext never enters jsonb_populate_record and GeoJSON never fails
            // PostGIS coercion; render_check_sql only tests governed-column nullness.
            let is_non_jsonb_governed = field.encryption.is_some()
                || matches!(
                    field.field_type,
                    crate::contract::FieldTypeSource::Crs84Point { .. }
                        | crate::contract::FieldTypeSource::Crs84Polygon { .. }
                );
            let governed_col = if is_non_jsonb_governed {
                let is_present = after.get(&field.id).is_some_and(|v| !v.is_null());
                if is_present {
                    "1".to_owned()
                } else {
                    "NULL".to_owned()
                }
            } else {
                format!("candidate.{}", quote_identifier(&field.physical_name))
            };
            let check_sql = crate::predicate::render_check_sql(
                expr,
                &governed_col,
                *kind == "required-when",
                &resolver,
            )
            .map_err(|_| MutationError::Unavailable)?;
            let escaped_rule_id = rule_id.replace('\'', "''");
            cases.push(format!(
                "CASE WHEN ({check_sql}) IS FALSE THEN '{escaped_rule_id}' END"
            ));
        }

        format!(
            "SELECT array_remove(ARRAY[{}], NULL) FROM jsonb_populate_record(NULL::registry_data.{}, $1::text::jsonb) AS candidate",
            cases.join(", "),
            quote_identifier(&entity.physical_table),
        )
    };
    let failed: Vec<String> = tx
        .query_one(&sql, &[&json_text])
        .await
        .map_err(map_database_error)?
        .try_get(0)
        .map_err(|_| MutationError::Unavailable)?;
    let Some(first_failed) = failed.first() else {
        return Ok(());
    };
    let (field, kind, rule_id, _) = rules
        .iter()
        .find(|(_, _, id, _)| id == first_failed)
        .ok_or(MutationError::Unavailable)?;

    let mapped_input_api_name = resolved
        .effects
        .iter()
        .filter(|effect| {
            effect.target.entity_id == entity.id
                && resolved.effect_records.get(&effect.id) == Some(&record_id)
        })
        .flat_map(|effect| &effect.mutations)
        .find_map(|mutation| match mutation {
            crate::model::CompiledPlanMutation::Set {
                field: target_field,
                value: crate::model::CompiledPlanValue::FromInput { input: input_id },
            } if target_field == &field.id => action
                .inputs
                .iter()
                .find(|i| i.id == *input_id)
                .map(|i| i.api_name.as_str()),
            _ => None,
        });
    let unnamed = super::FieldRuleFailure {
        field_path: mapped_input_api_name
            .map(|name| format!("/{}", registry_platform_yaml::escape_pointer_segment(name))),
        rule: None,
        constraint: None,
    };
    // A rule is named only to a profile that reads the fields of all of them, as
    // for the rules derived on Action inputs.
    if !crate::predicate::profile_reads_every_field_rule(entity, access_profile) {
        return Err(MutationError::FieldRuleFailed(Box::new(unnamed)));
    }
    let api_name = entity.api_field_name(&field.id).unwrap_or(&field.id);
    let named = super::FieldRuleFailure {
        field_path: Some(format!(
            "/{}",
            registry_platform_yaml::escape_pointer_segment(api_name)
        )),
        rule: Some(*kind),
        constraint: Some(super::FieldRuleConstraint {
            record_type: entity.id.clone(),
            constraint_id: rule_id.clone(),
            field: Some(field.id.clone()),
            left: None,
            right: None,
        }),
    };
    let Some(record_revision) = record_revision else {
        return Err(MutationError::FieldRuleFailed(Box::new(named)));
    };
    Err(MutationError::ProposalFieldRuleFailed(Box::new(
        super::ProposalFieldRuleFailure {
            entity_id: entity.id.clone(),
            record_id,
            record_revision,
            rule_fields: needed_fields,
            named,
            unnamed,
        },
    )))
}

/// [`load_proposal_row`] as one policy role. The transaction is back under the
/// login role whatever the answer.
async fn load_proposal_row_as(
    guarded: &mut crate::postgres::GuardedTransaction<'_>,
    kind: crate::generated_ddl::PolicyRoleKind,
    profile: &str,
    entity: &CompiledEntity,
    id: Uuid,
    lock: bool,
) -> Result<CurrentRow, MutationError> {
    guarded
        .switch_policy_role(kind, profile)
        .await
        .map_err(|_| MutationError::Unavailable)?;
    let row = load_proposal_row(guarded.transaction(), entity, id, lock).await;
    guarded
        .leave_policy_role(row, MutationError::Unavailable)
        .await
}

/// The current Record of an installed target, once the Proposal grant admits
/// it. The transaction is back under the login role whatever the answer.
async fn load_admitted_proposal_row(
    guarded: &mut crate::postgres::GuardedTransaction<'_>,
    authority: &ProposalAuthority,
    entity: &CompiledEntity,
    id: Uuid,
    lock: bool,
) -> Result<CurrentRow, MutationError> {
    let (kind, profile) = authority.policy_role();
    guarded
        .switch_policy_role(kind, profile)
        .await
        .map_err(|_| MutationError::Unavailable)?;
    let admitted = async {
        let tx = guarded.transaction();
        let row = load_proposal_row(tx, entity, id, lock).await?;
        require_proposal_target_snapshot(tx, authority, entity, id, &row.data).await?;
        Ok(row)
    }
    .await;
    guarded
        .leave_policy_role(admitted, MutationError::Unavailable)
        .await
}

async fn load_proposal_row(
    tx: &Transaction<'_>,
    entity: &CompiledEntity,
    id: Uuid,
    lock: bool,
) -> Result<CurrentRow, MutationError> {
    let sql = format!(
        "SELECT {} FROM registry_data.{} WHERE record_id=$1 AND record_lifecycle='active'{}",
        returning_projection(entity),
        quote_identifier(&entity.physical_table),
        if lock { " FOR UPDATE" } else { "" }
    );
    let row = tx
        .query_opt(&sql, &[&id])
        .await
        .map_err(map_database_error)?
        .ok_or(MutationError::PreconditionFailed)?;
    row_to_current(entity, &row)
}

#[cfg(test)]
mod disclosure_tests {
    use super::*;

    #[test]
    fn acting_for_proposal_attribution_uses_only_the_recorded_party() {
        assert!(proposal_change_context(None).unwrap().is_none());
        let party = Uuid::new_v4();
        let context = proposal_change_context(Some(party)).unwrap().unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(context.canonical_bytes()).unwrap(),
            json!({"actingFor":party})
        );
    }

    #[test]
    fn attachment_and_answer_target_concealment_keeps_the_observed_cause() {
        use registry_platform_authcommon::FailedCheck;

        for operation in [ProposalOperation::Answer, ProposalOperation::Add] {
            let operation = ProposalAuthorityOperation::Lifecycle(operation);
            assert_eq!(
                proposal_mutation_target_error(operation, MutationError::PreconditionFailed),
                MutationError::AuthorizationRefused(FailedCheck::Visibility),
            );
            for error in [
                MutationError::MembershipPreconditionFailed,
                MutationError::Unavailable,
            ] {
                assert_eq!(
                    proposal_mutation_target_error(operation, error.clone()),
                    error
                );
            }
        }
        assert_eq!(
            proposal_mutation_target_error(
                ProposalAuthorityOperation::Lifecycle(ProposalOperation::Edit),
                MutationError::PreconditionFailed,
            ),
            MutationError::PreconditionFailed,
        );
    }

    fn coordinator(database: &str, activation: &str, key: u8, issuer: &str) -> MutationTransaction {
        let (audit, _capture) = crate::audit::test_support::capturing(
            registry_platform_audit::AuditProfile::production_from_secret_bytes(
                vec![key; 32].into(),
            )
            .unwrap(),
        );
        MutationTransaction::new(
            crate::postgres::RegistryLockKey::derive("proposal-test").unwrap(),
            std::time::Duration::from_secs(1),
            crate::postgres::ExpectedRegistryIdentity {
                package_id: "proposal-test".into(),
                database_id: database.into(),
                package_digest: "digest".into(),
                activation_id: activation.into(),
                schema_fingerprint: "schema".into(),
            },
            "instance",
            audit,
        )
        .with_idempotency_policy(crate::idempotency::IdempotencyPolicy::new(issuer, 7).unwrap())
    }
    #[test]
    fn proposal_actor_is_keyed_database_and_issuer_scoped_but_stable_across_activation() {
        const ISSUER: &str = "https://issuer.example";
        let first = "00000000-0000-4000-8000-000000000001";
        let second = "00000000-0000-4000-8000-000000000002";
        let actor = coordinator("database-a", first, 1, ISSUER)
            .proposal_actor(ISSUER, "principal-canary")
            .unwrap();
        assert_eq!(
            actor,
            coordinator("database-a", second, 1, ISSUER)
                .proposal_actor(ISSUER, "principal-canary")
                .unwrap()
        );
        assert_ne!(
            actor,
            coordinator("database-b", first, 1, ISSUER)
                .proposal_actor(ISSUER, "principal-canary")
                .unwrap()
        );
        assert_ne!(
            actor,
            coordinator("database-a", first, 2, ISSUER)
                .proposal_actor(ISSUER, "principal-canary")
                .unwrap()
        );
        assert_ne!(
            actor,
            coordinator("database-a", first, 1, ISSUER)
                .proposal_actor("https://other-issuer.example", "principal-canary")
                .unwrap()
        );
        assert_ne!(
            actor,
            coordinator("database-a", first, 1, ISSUER)
                .proposal_actor(ISSUER, "other-principal")
                .unwrap()
        );
        assert!(!actor.contains("principal-canary"));
    }
    #[test]
    fn proposal_owner_is_database_scoped_and_survives_audit_key_rotation() {
        const ISSUER: &str = "https://issuer.example";
        let activation = "00000000-0000-4000-8000-000000000001";
        let owner = coordinator("database-a", activation, 1, ISSUER)
            .proposal_owner_reference(ISSUER, "principal-canary");
        assert_eq!(
            owner,
            coordinator("database-a", activation, 2, ISSUER)
                .proposal_owner_reference(ISSUER, "principal-canary")
        );
        assert_ne!(
            owner,
            coordinator("database-b", activation, 1, ISSUER)
                .proposal_owner_reference(ISSUER, "principal-canary")
        );
        assert_ne!(
            owner,
            coordinator("database-a", activation, 1, ISSUER)
                .proposal_owner_reference("https://other-issuer.example", "principal-canary")
        );
        assert_ne!(
            owner,
            coordinator("database-a", activation, 1, ISSUER)
                .proposal_owner_reference(ISSUER, "other-principal")
        );
        assert!(!owner.contains("principal-canary"));
    }

    #[cfg(feature = "postgres-test")]
    mod stated_owner {
        use super::*;
        use crate::idempotency::PartyBinding;
        use crate::postgres::{posture_test_support::TestDatabase, PostgresRecordMutationService};

        const PARTY: Uuid = Uuid::from_u128(42);
        const ISSUER: &str = "https://issuer.example";

        fn transaction(database: &str, key: u8) -> MutationTransaction {
            coordinator(
                database,
                "00000000-0000-4000-8000-000000000001",
                key,
                "https://policy.example",
            )
        }

        fn caller(principal: &str, profile: &str) -> ActionClaimContext {
            ActionClaimContext::new(
                "rename".into(),
                principal.into(),
                profile.into(),
                None,
                BTreeSet::new(),
            )
            .unwrap()
            .with_caller_issuer(ISSUER)
            .unwrap()
        }

        fn statement(principal: &str, profile: &str, actor: &str) -> ActionClaimContext {
            caller(principal, profile)
                .with_party_binding(Some(PartyBinding::stated_for_test(PARTY, actor)))
        }

        fn household_project(stated: bool) -> crate::contract::RegistryProject {
            let mut project = crate::contract::parse_project_yaml(include_bytes!(
                "../../../../products/breg/examples/household-head/registry.yaml"
            ))
            .unwrap();
            if stated {
                let profile = project
                    .access_profiles
                    .iter_mut()
                    .find(|profile| profile.id == "household-head")
                    .unwrap();
                profile.actor_kind = Some(crate::contract::ActorKindSource::Service);
                profile.requester_clients = ["client".to_owned()].into();
                let mut direct = profile.clone();
                direct.id = "direct".into();
                let statement = Some(crate::contract::ActingForSource {
                    source_label: "applications".into(),
                });
                for grant in &mut profile.permissions.entities {
                    grant.acting_for = statement.clone();
                }
                profile.permissions.actions[0].acting_for = statement.clone();
                profile.permissions.proposals[0].acting_for = statement;
                let mut other = profile.clone();
                other.id = "other".into();
                let membership = project
                    .entities
                    .iter_mut()
                    .find_map(|entity| entity.membership.as_mut())
                    .unwrap();
                membership
                    .profiles
                    .extend([other.id.clone(), direct.id.clone()]);
                project.access_profiles.extend([other, direct]);
            }
            project
        }

        fn household_registry(stated: bool) -> CompiledRegistry {
            let project = household_project(stated);
            crate::compile_project(&project, &[], crate::CompileProfile::Authoring).unwrap()
        }

        fn household_authority(
            registry: &CompiledRegistry,
            action: &str,
            profile: &str,
            operation: ProposalAuthorityOperation,
            party: Option<ProposalParty>,
        ) -> ProposalAuthority {
            ProposalAuthority::for_compiled(
                registry,
                action,
                operation,
                "client",
                profile,
                party,
                None,
                BTreeMap::from([
                    ("household".into(), vec![]),
                    ("benefit-application".into(), vec![]),
                ]),
            )
            .unwrap()
        }

        fn check_derived_get(binding: Option<PartyBinding>) {
            let stated_actor = binding.as_ref().and_then(PartyBinding::stated_actor);
            let registry = household_registry(stated_actor.is_some());
            let authority = |operation, party| {
                household_authority(
                    &registry,
                    "propose-application",
                    "household-head",
                    operation,
                    party,
                )
            };
            let mut start = authority(ProposalAuthorityOperation::Start, None);
            start.common = start.common.with_party_binding(binding);
            let get = ProposalAuthorityOperation::Lifecycle(ProposalOperation::Get);
            let owner = Some(ProposalParty::Owner);
            let derived = for_same_request(authority(get, owner), &start);

            assert_eq!(derived.operation, get);
            assert_eq!(derived.party, owner);
            assert!(derived.common.acting_for() == start.common.acting_for());
            assert!(derived.common.party_binding() == start.common.party_binding());
            let tx = transaction("database-a", 1);
            assert!(tx.proposal_owner_of(&derived.common) == tx.proposal_owner_of(&start.common));
        }

        #[test]
        fn derived_get_keeps_the_stated_actor_and_owner() {
            check_derived_get(Some(PartyBinding::stated_for_test(PARTY, "actor")));
        }

        #[test]
        fn derived_get_keeps_direct_ownership_with_or_without_a_party() {
            check_derived_get(Some(PartyBinding::direct(PARTY)));
            check_derived_get(None);
        }

        #[test]
        fn rebase_and_its_separate_start_keep_the_stated_actor() {
            let mut project = household_project(true);
            let profile = project
                .access_profiles
                .iter_mut()
                .find(|profile| profile.id == "household-head")
                .unwrap();
            profile.permissions.proposals[0]
                .operations
                .insert(ProposalOperation::Rebase);
            let registry =
                crate::compile_project(&project, &[], crate::CompileProfile::Authoring).unwrap();
            let mut rebase = household_authority(
                &registry,
                "propose-application",
                "household-head",
                ProposalAuthorityOperation::Lifecycle(ProposalOperation::Rebase),
                Some(ProposalParty::Owner),
            );
            let binding = PartyBinding::stated_for_test(PARTY, "actor");
            rebase.common = rebase.common.with_party_binding(Some(binding.clone()));
            let start = household_authority(
                &registry,
                rebase.common.action_id(),
                rebase.common.access_profile(),
                ProposalAuthorityOperation::Start,
                None,
            );
            // The recorded party alone cannot distinguish a lost actor.
            let mut document = draft(rebase.common.action_id());
            document.header.acting_for_party = Some(PARTY);
            let mut party_only = start.clone();
            party_only.common = party_only
                .common
                .with_acting_for(rebase.common.acting_for());
            assert!(proposal_party_mismatch(&document, &party_only).is_none());
            assert!(party_only.common.party_binding() != Some(&binding));

            let start = for_same_request(start, &rebase);
            assert_eq!(start.operation, ProposalAuthorityOperation::Start);
            assert_eq!(start.party, None);
            assert!(rebase.common.party_binding() == Some(&binding));
            assert!(start.common.party_binding() == Some(&binding));
        }

        #[test]
        fn review_record_context_keeps_the_stated_actor() {
            use crate::contract::{
                ActionExecutionSource, ProposalContextValueSource, ProposalReviewContextSource,
            };

            let mut project = household_project(true);
            let ActionExecutionSource::Proposal { proposal } = &mut project.actions[0].execution
            else {
                unreachable!()
            };
            proposal.review_context = Some(ProposalReviewContextSource {
                id: "application".into(),
                fields: BTreeMap::from([(
                    "address".into(),
                    ProposalContextValueSource::Record {
                        input: "household".into(),
                        field: "address".into(),
                    },
                )]),
            });
            // Exercise the copy after admission. The ordinary service profile
            // lets the Record check run without admitting a statement over HTTP.
            let profile = project
                .access_profiles
                .iter_mut()
                .find(|profile| profile.id == "direct")
                .unwrap();
            let operation = ProposalOperation::GetReviewContext;
            let grant = &mut profile.permissions.proposals[0];
            grant.operations.insert(operation);
            grant.readable_context_fields.insert("address".into());
            let registry =
                crate::compile_project(&project, &[], crate::CompileProfile::Authoring).unwrap();
            let action = &registry.actions().actions[0];
            let mut review = household_authority(
                &registry,
                &action.id,
                "direct",
                ProposalAuthorityOperation::Lifecycle(operation),
                Some(ProposalParty::Owner),
            );
            let binding = PartyBinding::stated_for_test(PARTY, "actor");
            review.common = review.common.with_party_binding(Some(binding.clone()));
            let records = crate::api::proposals::review_record_authorities(
                &registry,
                action,
                &service_claims(),
                &review,
                operation,
                None,
                &axum::http::HeaderMap::new(),
            )
            .unwrap();
            let context = &records["household"].context;
            assert_eq!(context.principal(), Some("client"));
            assert!(context.acting_for() == review.common.acting_for());
            assert!(context.party_binding() == Some(&binding));
        }

        fn service_claims() -> crate::api::VerifiedRequestClaims {
            crate::api::VerifiedRequestClaims::authenticated(
                "sub",
                "client",
                BTreeSet::from(["registry:households:act".into()]),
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
            .unwrap()
        }

        #[test]
        fn stated_owner_preselection_agrees_with_document_and_final_owner_checks() {
            use crate::api::proposals::PartySelection;
            use crate::postgres::{ConnectionConfig, PoolBounds};

            let registry = Arc::new(household_registry(true));
            let tx = transaction("database-a", 1);
            // Only the in-memory party checks run. The pool never opens a connection.
            let mut config = tokio_postgres::Config::new();
            config.user("test").dbname("test");
            let timeout = tx.lock_timeout;
            let pool = ConnectionConfig::from_test_config(
                config,
                PoolBounds::new(1, timeout, timeout, timeout).unwrap(),
            )
            .unwrap()
            .build_pool()
            .unwrap();
            let service = PostgresRecordMutationService::new(
                pool,
                registry.clone(),
                tx.expected.clone(),
                "instance",
                tx.lock_key,
                timeout,
                tx.audit.clone(),
            )
            .with_idempotency_policy(tx.idempotency.clone());
            // The verified service is the same for every request. Only the
            // resolved profile and the statement distinguish the callers.
            let claims = service_claims();
            let mut start = household_authority(
                &registry,
                "propose-application",
                "household-head",
                ProposalAuthorityOperation::Start,
                None,
            );
            let actor_a = PartyBinding::stated_for_test(PARTY, "actor-a");
            start.common = start.common.with_party_binding(Some(actor_a.clone()));
            let mut document = draft(start.common.action_id());
            document.header.owner_reference = tx.proposal_owner_of(&start.common);
            document.header.acting_for_party = Some(PARTY);
            // Even a matching principal cannot make a service the subject.
            document.header.subject_reference = Some(tx.proposal_subject_reference("client"));
            let owner = &document.header.owner_reference;
            let subject = document.header.subject_reference.as_deref();
            let actor_b = PartyBinding::stated_for_test(PARTY, "actor-b");
            let direct = PartyBinding::direct(PARTY);
            for (case, profile, binding, owns) in [
                ("other actor", "household-head", actor_b, false),
                ("other profile", "other", actor_a.clone(), false),
                ("direct service", "direct", direct, false),
                ("stated owner", "household-head", actor_a, true),
            ] {
                let mut get = household_authority(
                    &registry,
                    "propose-application",
                    profile,
                    ProposalAuthorityOperation::Lifecycle(ProposalOperation::Get),
                    Some(ProposalParty::Owner),
                );
                get.common = get.common.with_party_binding(Some(binding));
                let expected = PartySelection::Proposal {
                    owner: owns,
                    subject: false,
                };
                assert_eq!(tx.party_selection(&document, &get), expected, "{case}");
                assert_eq!(
                    service.proposal_party_matches(&get, owner, subject),
                    owns,
                    "{case}"
                );
                assert_eq!(
                    service.party_selection(&claims, Some(&get), owner, subject),
                    expected,
                    "{case}"
                );
            }
        }

        fn precheck_registry() -> CompiledRegistry {
            let mut project = household_project(true);
            // Same caller, profile and party, but the first Action checks a
            // separate membership source that has no rows.
            let mut source = project
                .entities
                .iter()
                .find(|e| e.membership.is_some())
                .unwrap()
                .clone();
            source.id = "alternate-headship".into();
            source.route = "alternate-headships".into();
            let mut action = project.actions[0].clone();
            action.id = "propose-alternate".into();
            let grants = &mut project
                .access_profiles
                .iter_mut()
                .find(|p| p.id == "household-head")
                .unwrap()
                .permissions;
            let mut start = grants.actions[0].clone();
            let mut proposal = grants.proposals[0].clone();
            start.action.clone_from(&action.id);
            proposal.action.clone_from(&action.id);
            for target in &mut start.targets {
                target.membership_row_boundaries[0]
                    .membership
                    .clone_from(&source.id);
            }
            for target in &mut proposal.targets {
                target.membership_row_boundaries[0]
                    .membership
                    .clone_from(&source.id);
            }
            grants.actions.push(start);
            grants.proposals.push(proposal);
            project.entities.push(source);
            project.actions.push(action);
            crate::compile_project(&project, &[], crate::CompileProfile::Authoring).unwrap()
        }

        async fn precheck_service(
            database: &TestDatabase,
            registry: &Arc<CompiledRegistry>,
        ) -> PostgresRecordMutationService {
            use crate::postgres::{
                initialize_compiled_registry_state_for_test, install_compiled_schema,
                RegistryLockKey, RegistryStateTestIdentity,
            };

            database
                .admin
                .batch_execute("CREATE EXTENSION btree_gist")
                .await
                .unwrap();
            let (migration, task) = database.connect_migration().await;
            database.provision_policy_roles(registry).await;
            install_compiled_schema(&migration, registry, &database.runtime_role)
                .await
                .unwrap();
            let expected = initialize_compiled_registry_state_for_test(
                &migration,
                &database.runtime_role,
                registry,
                RegistryStateTestIdentity {
                    package_id: "proposal-test",
                    database_id: "database",
                    label: "precheck",
                },
            )
            .await
            .unwrap();
            task.abort();
            let household = &registry.entities()["household"];
            database
                .admin
                .execute(
                    &format!(
                        "INSERT INTO registry_data.{} (record_id, active_package_revision, {}, {})
                         VALUES ($1, $2, 'code', 'address')",
                        quote_identifier(&household.physical_table),
                        quote_identifier(&household.fields["household-code"].physical_name),
                        quote_identifier(&household.fields["address"].physical_name),
                    ),
                    &[&PARTY, &expected.activation_id],
                )
                .await
                .unwrap();
            let source = &registry.entities()["household-headship"];
            database
                .admin
                .execute(
                    &format!(
                        "INSERT INTO registry_data.{}
                         (record_id, active_package_revision, {}, {}, {})
                         VALUES ($1, $2, $3, 'actor', true)",
                        quote_identifier(&source.physical_table),
                        quote_identifier(&source.fields["household"].physical_name),
                        quote_identifier(&source.fields["principal"].physical_name),
                        quote_identifier(&source.fields["active"].physical_name),
                    ),
                    &[&Uuid::new_v4(), &expected.activation_id, &PARTY],
                )
                .await
                .unwrap();

            let tx = transaction(&expected.database_id, 1);
            let lock = RegistryLockKey::derive(&expected.package_id).unwrap();
            PostgresRecordMutationService::new(
                database.runtime_config.build_pool().unwrap(),
                registry.clone(),
                expected,
                "instance",
                lock,
                tx.lock_timeout,
                tx.audit,
            )
        }

        #[tokio::test]
        async fn real_postgres_proposal_precheck_preserves_the_stated_actor() {
            let registry = Arc::new(precheck_registry());
            let candidates = ["propose-alternate", "propose-application"].map(|action| {
                let mut get = household_authority(
                    &registry,
                    action,
                    "household-head",
                    ProposalAuthorityOperation::Lifecycle(ProposalOperation::Get),
                    Some(ProposalParty::Owner),
                );
                get.common = get
                    .common
                    .with_party_binding(Some(PartyBinding::stated_for_test(PARTY, "actor")));
                get
            });
            let database = TestDatabase::create(1).await;
            let service = precheck_service(&database, &registry).await;
            let candidates = candidates.each_ref();
            let exact = service.verify_proposal_acting_for_held(candidates[1]).await;
            let route = service.held_proposal_grants(&candidates[1..], PARTY).await;
            let missing = service.verify_proposal_acting_for_held(candidates[0]).await;
            let later = service.held_proposal_grants(&candidates, PARTY).await;

            // An unavailable first probe must stop the search even if the second would admit.
            let probe =
                crate::membership::target_function_name("household-head", "alternate-headship");
            let derived_roles =
                crate::postgres::list_derived_policy_roles(&database.admin, &database.runtime_role)
                    .await
                    .unwrap();
            let mut revoke_sql = format!(
                "REVOKE EXECUTE ON FUNCTION registry_context.{}(uuid) FROM {};\n",
                quote_identifier(&probe),
                database.runtime_role.quoted(),
            );
            for role in derived_roles {
                revoke_sql.push_str(&format!(
                    "REVOKE EXECUTE ON FUNCTION registry_context.{}(uuid) FROM {};\n",
                    quote_identifier(&probe),
                    quote_identifier(&role),
                ));
            }
            database.admin.batch_execute(&revoke_sql).await.unwrap();
            let failed = service.held_proposal_grants(&candidates, PARTY).await;

            let source = &registry.entities()["household-headship"];
            let principal = quote_identifier(&source.fields["principal"].physical_name);
            let changed = database
                .admin
                .execute(
                    &format!(
                        "UPDATE registry_data.{} SET {principal} = 'client'
                         WHERE {principal} = 'actor'",
                        quote_identifier(&source.physical_table),
                    ),
                    &[],
                )
                .await
                .unwrap();
            let client_exact = service.verify_proposal_acting_for_held(candidates[1]).await;
            let client_route = service.held_proposal_grants(&candidates[1..], PARTY).await;
            drop(service);
            database.cleanup().await;

            assert_eq!(exact, Ok(true));
            assert_eq!(missing, Ok(false));
            assert!(matches!(failed, Err(MutationError::Unavailable)));
            assert_eq!(changed, 1);
            assert_eq!(client_exact, Ok(false));
            assert!(client_route.unwrap().is_empty());
            for held in [route.unwrap(), later.unwrap()] {
                assert_eq!(held.len(), 1);
                assert_eq!(held[0].common.action_id(), "propose-application");
            }
        }

        #[test]
        fn different_actors_have_distinct_owners() {
            let tx = transaction("database-a", 1);
            let first = statement("client", "clerk", "actor-a");
            let second = statement("client", "clerk", "actor-b");
            assert!(tx.proposal_owner_of(&first) != tx.proposal_owner_of(&second));
        }

        #[test]
        fn different_profiles_have_distinct_owners() {
            let tx = transaction("database-a", 1);
            let first = statement("client", "clerk", "actor");
            let second = statement("client", "editor", "actor");
            assert!(tx.proposal_owner_of(&first) != tx.proposal_owner_of(&second));
        }

        #[test]
        fn a_statement_and_a_direct_call_have_distinct_owners() {
            let tx = transaction("database-a", 1);
            let stated = statement("client", "clerk", "actor");
            let direct = caller("client", "clerk").with_acting_for(Some(PARTY));
            assert!(tx.proposal_owner_of(&stated) != tx.proposal_owner_of(&direct));
        }

        #[test]
        fn owner_binds_client_issuer_and_database_across_audit_key_rotation() {
            let tx = transaction("database-a", 1);
            let stated = statement("client", "clerk", "actor");
            let owner = tx.proposal_owner_of(&stated);
            let other_client = statement("other-client", "clerk", "actor");
            let other_issuer = stated
                .clone()
                .with_caller_issuer("https://other.example")
                .unwrap();
            assert!(owner != tx.proposal_owner_of(&other_client));
            assert!(owner != tx.proposal_owner_of(&other_issuer));
            assert!(owner != transaction("database-b", 1).proposal_owner_of(&stated));
            assert!(owner == transaction("database-a", 2).proposal_owner_of(&stated));
        }

        #[test]
        fn direct_calls_keep_the_existing_owner_with_or_without_a_party() {
            let tx = transaction("database-a", 1);
            let expected = tx.proposal_owner_reference(ISSUER, "principal-canary");
            for party in [None, Some(PARTY)] {
                let context = caller("principal-canary", "clerk").with_acting_for(party);
                assert!(expected == tx.proposal_owner_of(&context));
                assert!(expected == transaction("database-a", 2).proposal_owner_of(&context));
            }
        }
    }

    /// A proposal's owner and actor are named under the issuer that verified
    /// the caller. A caller no token verified is named under the policy's
    /// issuer.
    #[test]
    fn a_proposal_owner_and_actor_are_named_under_the_issuer_that_verified_the_caller() {
        let activation = "00000000-0000-4000-8000-000000000001";
        let coordinator = coordinator("database-a", activation, 1, "https://issuer.example");
        let other = "https://other-issuer.example";
        assert_ne!(
            coordinator.proposal_owner_reference("https://issuer.example", "principal-canary"),
            coordinator.proposal_owner_reference(other, "principal-canary")
        );
        assert_ne!(
            coordinator
                .proposal_actor("https://issuer.example", "principal-canary")
                .unwrap(),
            coordinator
                .proposal_actor(other, "principal-canary")
                .unwrap()
        );
        let caller = || {
            crate::postgres::ActionClaimContext::new(
                "rename".into(),
                "principal-canary".into(),
                "clerk".into(),
                None,
                BTreeSet::new(),
            )
            .unwrap()
        };
        assert_eq!(
            coordinator.caller_issuer(caller().with_caller_issuer(other).unwrap().caller_issuer()),
            other
        );
        assert_eq!(
            coordinator.caller_issuer(caller().caller_issuer()),
            "https://issuer.example"
        );
    }

    /// The writes the registry starts itself build their contexts without a
    /// caller issuer, so they are recorded under the policy's issuer: a record
    /// timer and a proposal a hook declares for a principal.
    #[test]
    fn a_timer_or_hook_declared_write_is_recorded_under_the_policy_issuer() {
        let activation = "00000000-0000-4000-8000-000000000001";
        let coordinator = coordinator("database-a", activation, 1, "https://policy.example");
        for (principal, profile) in [
            (
                crate::mutation::TIMER_PRINCIPAL.to_owned(),
                crate::mutation::TIMER_ACCESS_PROFILE.to_owned(),
            ),
            (
                "hook:principal-canary".to_owned(),
                "principal-canary".to_owned(),
            ),
        ] {
            let context = crate::postgres::ActionClaimContext::new(
                "rename".into(),
                principal.clone(),
                profile,
                None,
                BTreeSet::new(),
            )
            .unwrap();
            assert_eq!(context.caller_issuer(), None, "{principal}");
            assert_eq!(
                coordinator.caller_issuer(context.caller_issuer()),
                "https://policy.example",
                "{principal}"
            );
        }
    }

    /// One issuer entry names a proposal's owner and actor as it always has.
    #[test]
    fn one_issuer_keeps_the_proposal_owner_and_actor_it_always_named() {
        let activation = "00000000-0000-4000-8000-000000000001";
        let coordinator = coordinator("database-a", activation, 1, "https://issuer.example");
        assert_eq!(
            coordinator.proposal_owner_reference("https://issuer.example", "principal-canary"),
            "sha256:83c7d0c24ad53e616cb9c24d1e89d53aa0c280c27ec7b8ec263e608179803c7c"
        );
        assert_eq!(
            coordinator
                .proposal_actor("https://issuer.example", "principal-canary")
                .unwrap(),
            "hmac-sha256:25744cb5f2d9d3a1b2ec31ee62028c9a13f4345efb704c10c0d2b3c72bce8e98"
        );
    }

    fn draft(action_id: &str) -> ProposalDocument {
        ProposalDocument {
            action_id: action_id.to_owned(),
            proposal_id: Uuid::nil(),
            action_revision: "sha256:action-rev".to_owned(),
            carried_action_revision: None,
            action_title: None,
            input: None,
            input_targets: Vec::new(),
            blocked_reason: None,
            party_refusal_binding: None,
            evidence_held: false,
            ask_open: false,
            party_message_unread: false,
            created_at: "2026-10-14T00:00:00Z".to_owned(),
            first_submitted_at: None,
            header: crate::proposal_store::ProposalWorkflowHeader {
                owner_reference: "owner".to_owned(),
                state: "draft".to_owned(),
                submission_version: 0,
                workflow_revision: 1,
                current_proposal_erased: false,
                applier_reference: None,
                application_reason_present: false,
                subject_reference: None,
                acting_for_party: None,
                party_scope: None,
            },
        }
    }

    #[test]
    fn proposal_etag_separates_callers_across_issuers_and_preserves_single_issuer() {
        let project = crate::contract::parse_project_yaml(include_bytes!(
            "../../../../products/breg/examples/minimal/registry.yaml"
        ))
        .expect("minimal project parses");
        let compiled = crate::compiler::compile_project(
            &project,
            &[],
            crate::compiler::CompileProfile::Authoring,
        )
        .expect("project compiles");
        let activation = "00000000-0000-4000-8000-000000000001";
        let coordinator = coordinator("database-a", activation, 1, "https://staff.example");
        let document = draft("register-contact");
        let authority_for = |issuer: Option<&str>| {
            let mut authority = ProposalAuthority::for_compiled(
                &compiled,
                "register-contact",
                ProposalAuthorityOperation::Lifecycle(ProposalOperation::Get),
                "alice",
                "directory-editor",
                Some(ProposalParty::Owner),
                Some("directory-administration"),
                BTreeMap::from([(
                    "contact".to_owned(),
                    vec![crate::postgres::RowBoundaryContext::Equals {
                        field: "jurisdiction".to_owned(),
                        value: "north".to_owned(),
                    }],
                )]),
            )
            .unwrap();
            if let Some(issuer) = issuer {
                authority.common = authority.common.with_caller_issuer(issuer).unwrap();
            }
            authority
        };
        let single = coordinator
            .proposal_etag(&document, &authority_for(None))
            .unwrap();
        let staff = coordinator
            .proposal_etag(&document, &authority_for(Some("https://staff.example")))
            .unwrap();
        let partner = coordinator
            .proposal_etag(&document, &authority_for(Some("https://partner.example")))
            .unwrap();
        assert_ne!(staff, partner);
        assert_ne!(staff, single);
    }
    #[test]
    fn public_application_projection_omits_actor_without_disclosure_and_internal_reason() {
        use crate::proposal_workflow::*;
        let receipt = ApplicationReceipt::restore(
            ApplicationId::new(Uuid::new_v4().to_string()).unwrap(),
            SubmissionVersion::new(1).unwrap(),
            ProposalDigest::new(format!("sha256:{}", "a".repeat(64))).unwrap(),
            TrustedActorRef::from_verified_context("actor-canary").unwrap(),
            TrustedTimestamp::from_server_clock("2026-10-14T00:00:00Z").unwrap(),
            vec![ApplicationResultLink::new(
                EntityId::new("target").unwrap(),
                RecordId::new(Uuid::new_v4().to_string()).unwrap(),
                RecordRevision::new(2).unwrap(),
            )],
            Some("reason-canary".into()),
            true,
        )
        .unwrap();
        let public = public_application(&receipt, false);
        assert_eq!(
            public
                .as_object()
                .unwrap()
                .keys()
                .cloned()
                .collect::<BTreeSet<_>>(),
            BTreeSet::from(
                [
                    "applicationId",
                    "submissionVersion",
                    "effectDigest",
                    "resultLinks"
                ]
                .map(str::to_owned)
            )
        );
        let wire = serde_json::to_string(&public).unwrap();
        for forbidden in [
            "actor-canary",
            "reason-canary",
            "appliedBy",
            "appliedAt",
            "reasonPresent",
            "2026-10-14",
        ] {
            assert!(
                !wire.contains(forbidden),
                "private receipt member {forbidden}"
            );
        }
    }
}

/// The check a Proposal document fails against the caller's authority, if
/// any: another action, a Proposal outside the grant's bound scope, or a
/// Proposal another caller owns.
#[allow(clippy::too_many_arguments)]
fn proposal_document_refusal(
    document_action_id: &str,
    authority_action_id: &str,
    scope: Option<&BTreeSet<Uuid>>,
    proposal_id: Uuid,
    party: Option<ProposalParty>,
    document_owner: &str,
    caller_owner: impl FnOnce() -> String,
    caller_subject: impl FnOnce() -> bool,
) -> Option<registry_platform_authcommon::FailedCheck> {
    use registry_platform_authcommon::FailedCheck;
    if document_action_id != authority_action_id {
        return Some(FailedCheck::Operation);
    }
    if scope.is_some_and(|scope| !scope.contains(&proposal_id)) {
        return Some(FailedCheck::TaskGrantScope);
    }
    match party {
        Some(ProposalParty::Owner) if document_owner != caller_owner() => {
            return Some(FailedCheck::Ownership);
        }
        Some(ProposalParty::Subject) if !caller_subject() => {
            return Some(FailedCheck::Ownership);
        }
        _ => {}
    }
    None
}

#[cfg(test)]
mod document_refusal_tests {
    use super::*;
    use registry_platform_authcommon::FailedCheck;

    #[test]
    fn each_refusing_condition_names_its_own_check() {
        let id = Uuid::from_u128(1);
        let scope = BTreeSet::from([id]);
        let owner = || "owner-a".to_owned();
        let check =
            |action: &str, scope: Option<&BTreeSet<Uuid>>, proposal: Uuid, ownership, who: &str| {
                proposal_document_refusal(
                    action,
                    "action-a",
                    scope,
                    proposal,
                    ownership,
                    who,
                    owner,
                    || false,
                )
            };
        assert_eq!(
            check("action-b", None, id, None, "owner-a"),
            Some(FailedCheck::Operation)
        );
        assert_eq!(
            check(
                "action-a",
                Some(&scope),
                Uuid::from_u128(2),
                None,
                "owner-a"
            ),
            Some(FailedCheck::TaskGrantScope)
        );
        assert_eq!(
            check(
                "action-a",
                Some(&scope),
                id,
                Some(ProposalParty::Owner),
                "owner-b"
            ),
            Some(FailedCheck::Ownership)
        );
        assert_eq!(
            check(
                "action-a",
                Some(&scope),
                id,
                Some(ProposalParty::Owner),
                "owner-a"
            ),
            None
        );
        // Another owner's Proposal is admitted when ownership is not the caller's.
        assert_eq!(check("action-a", None, id, None, "owner-b"), None);
        // A subject entry admits only the bound subject, whoever owns it.
        assert_eq!(
            check(
                "action-a",
                None,
                id,
                Some(ProposalParty::Subject),
                "owner-a"
            ),
            Some(FailedCheck::Ownership)
        );
        let subject = proposal_document_refusal(
            "action-a",
            "action-a",
            None,
            id,
            Some(ProposalParty::Subject),
            "owner-b",
            owner,
            || true,
        );
        assert_eq!(subject, None);
    }
}

#[cfg(test)]
mod turn_tests {
    use super::*;

    #[test]
    fn automatic_budget_allows_only_one_extra_claim_per_retry() {
        assert!(application_budget_matches(3, "queued", 0, 3));
        assert!(application_budget_matches(3, "blocked", 1, 3));
        for attempts in [3, 4, 999] {
            let maximum = attempts + 1;
            assert!(application_budget_matches(3, "queued", attempts, maximum));
            assert!(application_budget_matches(
                3,
                "cancelled",
                attempts,
                maximum
            ));
            for state in ["applying", "blocked"] {
                assert!(application_budget_matches(3, state, maximum, maximum));
                assert!(!application_budget_matches(3, state, attempts, maximum));
            }
        }
        for (attempts, maximum) in [(0, 2), (2, 4), (3, 5), (4, 3), (1000, 1001)] {
            assert!(!application_budget_matches(3, "queued", attempts, maximum));
        }
    }

    #[test]
    fn exhausted_outages_stay_with_officials_for_retry() {
        for code in [
            "dependency-outage",
            "source-unavailable",
            "executor-unavailable",
        ] {
            let (reason, recovery) = automatic_application_recovery(Some(code), true);
            assert_eq!((reason, recovery), ("dependency-outage", "retry"), "{code}");
            let status = json!({"mode":"automatic","state":"blocked","recovery":recovery});
            for review in [
                ProposalReviewProgress::NotRequired,
                ProposalReviewProgress::Approved,
            ] {
                assert_eq!(
                    proposal_turn("submitted", false, review, &status),
                    "official",
                    "{code}"
                );
            }
        }
    }

    #[test]
    fn evidence_not_accepted_stays_with_officials_for_retry() {
        for exhausted in [false, true] {
            let (reason, recovery) =
                automatic_application_recovery(Some("evidence-not-accepted"), exhausted);
            assert_eq!(
                (reason, recovery),
                ("evidence-not-accepted", "retry"),
                "{exhausted}"
            );
            let status = json!({"mode":"automatic","state":"blocked","recovery":recovery});
            assert_eq!(
                proposal_turn(
                    "submitted",
                    false,
                    ProposalReviewProgress::NotRequired,
                    &status
                ),
                "official",
                "{exhausted}"
            );
        }
    }

    #[test]
    fn non_outage_exhaustion_preserves_refusals() {
        for code in [
            None,
            Some("lease-expired"),
            Some("application-refused"),
            Some("application-rebase"),
            Some("application-attempts-exhausted"),
        ] {
            assert_eq!(
                automatic_application_recovery(code, true),
                ("attempts-exhausted", "correct-input"),
                "{code:?}"
            );
        }
        for code in ["target-outside-party", "transfer-refused"] {
            assert_eq!(
                automatic_application_recovery(Some(code), true),
                (code, "cancel")
            );
        }
    }

    #[test]
    fn turn_follows_state_review_and_application() {
        let manual = json!({"mode":"manual","state":"pending"});
        let queued = json!({"mode":"automatic","state":"queued"});
        let retry = json!({"mode":"automatic","state":"blocked","recovery":"retry"});
        let correct = json!({"mode":"automatic","state":"blocked","recovery":"correct-input"});
        for state in ["applied", "cancelled", "rejected"] {
            assert_eq!(
                proposal_turn(
                    state,
                    false,
                    ProposalReviewProgress::NotRequired,
                    &Value::Null,
                ),
                "nobody",
                "{state}"
            );
        }
        assert_eq!(
            proposal_turn(
                "draft",
                false,
                ProposalReviewProgress::NotRequired,
                &Value::Null,
            ),
            "party"
        );
        assert_eq!(
            proposal_turn("submitted", true, ProposalReviewProgress::Pending, &manual,),
            "party",
            "a blocked submission waits on its party"
        );
        for review in [
            ProposalReviewProgress::Pending,
            ProposalReviewProgress::Retrying,
        ] {
            assert_eq!(
                proposal_turn("submitted", false, review, &queued),
                "official"
            );
        }
        for review in [
            ProposalReviewProgress::Failed,
            ProposalReviewProgress::ApprovalExpired,
            ProposalReviewProgress::Rejected,
            ProposalReviewProgress::ChangesRequested,
            ProposalReviewProgress::Answered,
            ProposalReviewProgress::Ended,
        ] {
            assert_eq!(proposal_turn("submitted", false, review, &queued), "party");
        }
        for review in [
            ProposalReviewProgress::NotRequired,
            ProposalReviewProgress::Approved,
        ] {
            assert_eq!(
                proposal_turn("submitted", false, review, &manual),
                "official"
            );
            assert_eq!(proposal_turn("submitted", false, review, &queued), "nobody");
            assert_eq!(
                proposal_turn("submitted", false, review, &retry),
                "official"
            );
            assert_eq!(proposal_turn("submitted", false, review, &correct), "party");
        }
        assert_eq!(
            proposal_turn(
                "future-state",
                true,
                ProposalReviewProgress::Pending,
                &manual,
            ),
            "nobody",
            "an unknown stored state keeps the established closed fallback"
        );
    }
}
#[cfg(test)]
mod input_write_tests {
    use super::*;
    fn action() -> CompiledAction {
        let source = json!({"apiVersion":"id.registrystack.org/formats/breg/project/v1","kind":"BRegProject",
            "project":{"id":"input-write-test","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://proposal.example.test"},
            "datasets":{"directory": {}},
            "recordTypes":{"target": {"primaryDataset":"directory","route":"targets","mutationMode":"mutable",
                "mutationPolicy":{"patch":"proposal-required"},
                "fields":[{"id":"name","type":"string","required":true,"maximumLength":64,"classification":"internal"}]}},
            "actions":{"correct-name": {"execution":{"mode":"proposal","proposal":{
                "review":{"type":"none"},"application":{"mode":"manual"},"retention":{"mode":"retain"}}},
                "inputs":[{"id":"target","type":"reference","target":"target","required":true,"classification":"internal"},
                    {"id":"value","type":"string","required":true,"maximumLength":64,"classification":"internal"},
                    {"id":"licence-number","type":"string","required":false,"maximumLength":64,"classification":"internal"}],
                "plan":{"type":"fixed","effects":[{"id":"name","target":{"fromInput":"target"},"operation":"patch","set":{"name":{"fromInput":"value"}}}]}}},
            "accessProfiles":{"clerk": {"default":true,"principalClaim":"sub","requiredScopes":["records:write"],"permissions":{
                "actions":[{"action":"correct-name","operations":["start"],"targets":[{"recordType":"target","rowBoundaries":"unrestricted"}]}]}}}});
        let project =
            crate::contract::parse_project_json(&serde_json::to_vec(&source).unwrap()).unwrap();
        let registry =
            crate::compile_project(&project, &[], crate::CompileProfile::Authoring).unwrap();
        registry.actions().actions[0].clone()
    }
    fn input(value: Value) -> Map<String, Value> {
        value.as_object().unwrap().clone()
    }

    #[test]
    fn submit_locates_only_input_errors_with_a_declared_id() {
        let action = action();
        let failure = |kind, field: Option<&str>| {
            let diagnostic = ActionHandlerDiagnostic {
                field: field.map(str::to_owned),
                ..ActionHandlerDiagnostic::from(kind)
            };
            submit_handler_error(&action, &diagnostic)
        };
        assert!(matches!(
            failure(ActionHandlerError::Input, Some("licence-number")),
            MutationError::InvalidRequestAt(location) if location.as_str() == "/input/licenceNumber"
        ));
        for field in [None, Some("licenceNumber"), Some("unknown")] {
            assert!(matches!(
                failure(ActionHandlerError::Input, field),
                MutationError::ActionHandlerFailure(ActionHandlerError::Input)
            ));
        }
        assert!(matches!(
            failure(ActionHandlerError::Result, Some("licence-number")),
            MutationError::ActionHandlerFailure(ActionHandlerError::Result)
        ));
    }

    #[test]
    fn fixed_inputs_distinguish_absent_and_null_and_name_the_api_name() {
        let action = action();
        let writable = BTreeSet::from(["target".to_owned(), "value".to_owned()]);
        let base = input(json!({"target":"t","value":"before"}));
        let writable_only = input(json!({"target":"t","value":"after"}));
        assert_eq!(
            fixed_input_changed(&action, &writable, &writable_only, Some(&base)),
            None
        );
        let with_null = input(json!({"target":"t","value":"before","licence-number":null}));
        assert_eq!(
            fixed_input_changed(&action, &writable, &with_null, Some(&base)),
            Some("licenceNumber")
        );
        assert_eq!(
            fixed_input_changed(&action, &writable, &base, Some(&with_null)),
            Some("licenceNumber")
        );
        let changed = input(json!({"target":"t","value":"before","licence-number":"L-1"}));
        assert_eq!(
            fixed_input_changed(&action, &writable, &changed, Some(&base)),
            Some("licenceNumber")
        );
        assert_eq!(
            fixed_input_changed(&action, &writable, &base, Some(&changed)),
            Some("licenceNumber")
        );
        assert_eq!(
            fixed_input_changed(&action, &writable, &changed, None),
            Some("licenceNumber")
        );
        assert_eq!(fixed_input_changed(&action, &writable, &base, None), None);
        assert_eq!(
            fixed_input_changed(&action, &BTreeSet::new(), &base, None),
            Some("target")
        );
    }
}
#[cfg(test)]
mod commit_guard_date_tests {
    use super::*;

    #[test]
    fn a_proposal_current_date_guard_compares_against_the_registry_local_date() {
        let source = json!({"apiVersion":"id.registrystack.org/formats/breg/project/v1","kind":"BRegProject",
            "project":{"id":"guard-date-test","version":"1","defaultLanguage":"en",
                "canonicalBaseIri":"https://proposal.example.test","timezone":"Asia/Colombo"},
            "datasets":{"directory": {}},
            "recordTypes":{"target": {"primaryDataset":"directory","route":"targets","mutationMode":"mutable",
                "fields":[{"id":"name","type":"string","required":true,"maximumLength":64,"classification":"internal"}]}}});
        let project =
            crate::contract::parse_project_json(&serde_json::to_vec(&source).unwrap()).unwrap();
        let registry = crate::compiler::compile_project(
            &project,
            &[],
            crate::compiler::CompileProfile::Authoring,
        )
        .unwrap();
        let guard = crate::model::CompiledCommitGuard {
            input: "target".into(),
            reason: None,
            label: None,
            entity_id: "target".into(),
            revision_unchanged: false,
            when: Some(
                serde_json::from_value(json!({
                    "field": "opens-on",
                    "atLeast": { "today": {} }
                }))
                .expect("guard predicate parses"),
            ),
            field_types: BTreeMap::from([(
                "opens-on".to_owned(),
                crate::contract::FieldTypeSource::Date,
            )]),
        };
        let late_evening_utc = time::macros::datetime!(2026-10-30 23:30 UTC);
        let check = |opens_on: &str| {
            crate::commit_guard::guard_matches(
                &guard,
                &Map::new(),
                json!({"opens-on": opens_on}).as_object().unwrap(),
                &registry,
                late_evening_utc,
            )
        };
        assert!(check("2026-10-31"));
        // Colombo is already on 31 October at 23:30 UTC.
        assert!(!check("2026-10-30"));
    }
}

#[cfg(test)]
mod target_install_tests {
    use super::*;
    use crate::postgres::PostgresKernelError;

    #[test]
    fn a_refused_target_context_is_a_refusal_and_a_store_failure_is_unavailable() {
        assert!(matches!(
            target_install_error(PostgresKernelError::Configuration(
                "verified database context is incomplete or invalid"
            )),
            MutationError::PreconditionFailed
        ));
        assert!(matches!(
            target_install_error(PostgresKernelError::Connection),
            MutationError::Unavailable
        ));
    }
}

#[cfg(test)]
#[path = "proposal/evidence_admission_tests.rs"]
mod evidence_admission_tests;
