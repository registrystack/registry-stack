// SPDX-License-Identifier: Apache-2.0

//! First-class Proposal HTTP resources. Action start and lifecycle grants are
//! admitted independently; a business Record is never used as a Proposal.

use super::*;
mod answers;
mod receipts;
pub(crate) use receipts::ProposalReceipt;
pub(super) use receipts::{addition_receipt, describe_receipts};
pub(super) mod messages;
use crate::audit::StatedAttribution;
use crate::idempotency::PartyBinding;
use crate::model::{
    CompiledAction, CompiledActionExecution, CompiledActionRoute, CompiledProposalPermission,
    CompiledRegistry, HttpMethod, ProposalOperation, ProposalParty,
};
use crate::postgres::{ProposalAuthority, ProposalAuthorityOperation, RowBoundaryContext};
use crate::problem_location::ProposalApplyMember;
pub(super) use answers::answer;
mod forms;
mod target_titles;
pub(super) use forms::add_form;
pub(crate) use forms::FormMutation;
pub(crate) use target_titles::ProposalTargetRead;

pub(super) fn proposal_problem(error: MutationError) -> Response {
    match error {
        MutationError::AuthorizationRefused(check) => concealed(check),
        error => mutation_problem(error),
    }
}

pub(super) fn proposal_target_problem(error: MutationError) -> Response {
    match error {
        MutationError::AuthorizationRefused(_) => concealed(FailedCheck::Visibility),
        error => proposal_problem(error),
    }
}

#[derive(Clone, Debug, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct ExecutorLease {
    pub job_id: Uuid,
    pub claim_token: Uuid,
}

pub(crate) struct ProposalMutationInput<'a> {
    pub receipt: Option<ProposalReceipt>,
    pub action_id: &'a str,
    pub proposal_id: Option<Uuid>,
    pub operation: ProposalAuthorityOperation,
    pub authority: &'a ProposalAuthority,
    pub idempotency_key: &'a str,
    pub expected_etag: Option<&'a str>,
    pub input: Option<Map<String, Value>>,
    pub submission_version: Option<u32>,
    pub effect_digest: Option<&'a str>,
    pub reason: Option<&'a str>,
    pub executor_lease: Option<ExecutorLease>,
    pub rebase_start_authority: Option<&'a ProposalAuthority>,
    pub attachment: Option<crate::attachment::AttachmentMutation>,
    pub form: Option<FormMutation<'a>>,
    pub answer: Option<crate::review_store::asks::AnswerMutation>,
    /// The text of a message written to the Proposal's thread.
    pub message: Option<String>,
    pub correlation: &'a RequestCorrelation,
    pub human_identity: Option<&'a registry_review_client::HumanIdentity>,
    pub claims: Option<&'a VerifiedRequestClaims>,
    /// The request's access headers, for a response that releases Record
    /// member values: the message review receipt binds them as a read would.
    pub access_headers: Option<&'a HeaderMap>,
}

#[derive(Default)]
pub(crate) struct ProposalListQuery {
    pub ids: BTreeSet<Uuid>,
    pub include_targets: bool,
    pub action: Option<String>,
    pub owner: Option<String>,
    pub state: Option<String>,
    pub target: Option<Uuid>,
    pub turn: Option<String>,
    pub pending_manual_application: bool,
    pub after: Option<Uuid>,
    pub limit: usize,
}

pub(crate) struct ProposalRecordReadAuthority {
    pub fields: BTreeSet<String>,
    pub context: crate::postgres::ClaimContext,
    /// The caller on this Record type with its access headers bound as a
    /// Record read binds them. Each released Record's subject access entry
    /// names this requester, purpose and reason.
    pub access: AuthorizedRequestContext,
}

#[derive(Clone, Copy)]
pub(crate) enum ReviewDocumentSource<'a> {
    Field(&'a str),
    Ask(Uuid),
}
pub(crate) struct ReviewContextDocumentRead<'a> {
    pub source: ReviewDocumentSource<'a>,
    pub effect_digest: &'a str,
    pub schema_digest: &'a str,
    pub records: &'a BTreeMap<String, ProposalRecordReadAuthority>,
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct ProposalTaskContextSubject {
    pub source: String,
    pub subject_type: String,
    pub id: String,
    pub version: String,
    pub digest: String,
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct ProposalTaskContextContract {
    pub id: String,
    pub revision: String,
    pub schema_digest: String,
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct ProposalTaskContextIdentity {
    pub action_id: String,
    pub subject: ProposalTaskContextSubject,
    pub contract: ProposalTaskContextContract,
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct ProposalTaskContextRequest {
    pub expected: ProposalTaskContextIdentity,
    pub request_id: Uuid,
    pub task_id: Uuid,
    pub task_revision: i64,
    pub policy: registry_review_protocol::PolicyBinding,
    pub purpose: String,
    pub fields: Vec<String>,
}

impl ProposalTaskContextRequest {
    fn valid(&self) -> bool {
        let unique = self.fields.iter().collect::<BTreeSet<_>>();
        registry_platform_yaml::LocalId::new(&self.expected.action_id).is_ok()
            && self.expected.subject.subject_type == "proposal"
            && Uuid::parse_str(&self.expected.subject.id).is_ok()
            && !self.expected.subject.source.is_empty()
            && self.expected.subject.source.len() <= 512
            && !self.expected.subject.source.chars().any(char::is_control)
            && !self.expected.subject.version.is_empty()
            && self.expected.subject.version.len() <= 128
            && !self.expected.subject.version.chars().any(char::is_control)
            && valid_digest(&self.expected.subject.digest)
            && self
                .expected
                .contract
                .id
                .starts_with("urn:registry:breg:review-context:")
            && self.expected.contract.id.len() <= 2048
            && !self.expected.contract.id.chars().any(char::is_control)
            && valid_digest(&self.expected.contract.revision)
            && valid_digest(&self.expected.contract.schema_digest)
            && !self.request_id.is_nil()
            && !self.task_id.is_nil()
            && self.task_revision >= 1
            && self.policy.check().is_ok()
            && !self.purpose.is_empty()
            && self.purpose.len() <= 128
            && !self.purpose.chars().any(char::is_control)
            && (1..=128).contains(&self.fields.len())
            && unique.len() == self.fields.len()
            && self
                .fields
                .iter()
                .all(|field| crate::logical_names::valid_api_name(field))
    }
}

fn valid_digest(value: &str) -> bool {
    value.strip_prefix("sha256:").is_some_and(|hex| {
        hex.len() == 64
            && hex
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    })
}

fn permission_matches(
    permission: &CompiledProposalPermission,
    claims: &VerifiedRequestClaims,
    standing_own_draft: bool,
) -> Result<(), FailedCheck> {
    request_matches(
        permission.principal_claim.as_deref(),
        &permission.required_scopes,
        &permission.required_purposes,
        permission.actor_kind,
        &permission.requester_clients,
        claims,
        standing_own_draft,
    )
}

/// The checks a Proposal permission and an Action start grant share, in the
/// order they are made. The first that fails names itself.
fn request_matches(
    principal_claim: Option<&str>,
    required_scopes: &BTreeSet<String>,
    required_purposes: &BTreeSet<String>,
    actor_kind: Option<crate::contract::ActorKindSource>,
    requester_clients: &BTreeSet<String>,
    claims: &VerifiedRequestClaims,
    standing_own_draft: bool,
) -> Result<(), FailedCheck> {
    if principal_claim != claims.principal_claim() {
        return Err(FailedCheck::TokenClaims);
    }
    if !required_scopes.iter().all(|scope| claims.has_scope(scope)) {
        claims.declare_scope_refusal(required_scopes, None);
        return Err(FailedCheck::Scope);
    }
    if !required_purposes.is_empty()
        && !claims
            .purpose()
            .is_some_and(|purpose| required_purposes.contains(purpose))
    {
        return Err(FailedCheck::Purpose);
    }
    actor_matches(actor_kind, claims, standing_own_draft)?;
    if !requester_clients.is_empty()
        && !claims
            .requester_client()
            .is_some_and(|client| requester_clients.contains(client))
    {
        return Err(FailedCheck::RequesterClient);
    }
    Ok(())
}

fn actor_matches(
    expected: Option<crate::contract::ActorKindSource>,
    claims: &VerifiedRequestClaims,
    standing_own_draft: bool,
) -> Result<(), FailedCheck> {
    use crate::contract::ActorKindSource;
    use registry_platform_oidc::ActorKind;
    if claims.actor_subject().is_some() && expected != Some(ActorKindSource::Agent) {
        return Err(FailedCheck::Delegation);
    }
    let matches = match expected {
        None => true,
        Some(ActorKindSource::Human) => claims.actor_kind() == Some(ActorKind::Human),
        Some(ActorKindSource::Agent) => {
            claims.actor_kind() == Some(ActorKind::Agent)
                && (claims.actor_subject().is_some()
                    || claims.grant().is_some()
                    || standing_own_draft)
        }
        Some(ActorKindSource::Service) => claims.actor_kind() == Some(ActorKind::Service),
    };
    if matches {
        Ok(())
    } else {
        Err(FailedCheck::ActorKind)
    }
}

fn boundaries(
    sources: &[crate::contract::RowBoundarySource],
    claims: &VerifiedRequestClaims,
) -> Option<Vec<RowBoundaryContext>> {
    verified_row_boundaries_from_sources(sources, claims)?
        .into_iter()
        .map(|boundary| match boundary.operator() {
            RowBoundaryOperator::Equals => Some(RowBoundaryContext::Equals {
                field: boundary.field().to_owned(),
                value: boundary.values().first()?.clone(),
            }),
            RowBoundaryOperator::In => Some(RowBoundaryContext::In {
                field: boundary.field().to_owned(),
                values: boundary.values().clone(),
            }),
        })
        .collect()
}

pub(crate) fn external_recovery_actor_allowed(
    application: &crate::model::CompiledProposalApplication,
    claims: Option<&VerifiedRequestClaims>,
) -> bool {
    !application.is_automatic()
        || claims.is_some_and(|claims| {
            claims.actor_kind() == Some(registry_platform_oidc::ActorKind::Human)
        })
}

fn proposal_requires_access_reason(action: &CompiledAction, profile_id: &str) -> bool {
    let crate::model::CompiledActionExecution::Proposal { proposal } = &action.execution else {
        return false;
    };
    proposal
        .permissions
        .iter()
        .any(|p| p.profile_id == profile_id && p.require_access_reason)
}

/// Read the reason a profile requires and keep it with the authority, so a
/// change to a Proposal can record it. `false` refuses the request.
fn bind_proposal_access_reason(
    action: &CompiledAction,
    authority: &mut ProposalAuthority,
    claims: &VerifiedRequestClaims,
    headers: &HeaderMap,
) -> bool {
    if !proposal_requires_access_reason(action, authority.common.access_profile()) {
        return true;
    }
    let Ok(attribution) = crate::subject_access_log::WriteAttribution::of_action(
        claims,
        authority.common.principal(),
        authority.common.purpose(),
        headers,
    ) else {
        return false;
    };
    authority.common.bind_write_attribution(attribution);
    true
}

pub(crate) fn authorize(
    registry: &CompiledRegistry,
    action: &CompiledAction,
    claims: &VerifiedRequestClaims,
    selected: Option<&str>,
    operation: ProposalAuthorityOperation,
    proposal_id: Option<Uuid>,
    parties: PartySelection,
) -> Option<ProposalAuthority> {
    let candidate = resolve_proposal_grant(
        registry,
        action,
        claims,
        selected,
        operation,
        proposal_id,
        parties,
    )
    .ok()?;
    // A document projection also checks Start for its Rebase link. Route-wide
    // Get checks (discovery and Record links) never inherit a statement.
    let binding = match (operation, parties) {
        (_, PartySelection::Proposal { .. }) | (ProposalAuthorityOperation::Start, _) => {
            acting_for::bound_statement()
        }
        _ => None,
    };
    candidate.into_authority(binding.as_ref()).ok()
}

/// Which of a profile's Proposal entries may admit the caller.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum PartySelection {
    /// Any entry that holds the operation: Start, and admission to a route
    /// before any Proposal is read. The transaction still checks the party.
    Any,
    /// The entry bound to exactly this party, or to none.
    Exact(Option<ProposalParty>),
    /// The entry that governs the caller on one Proposal. An entry bound to
    /// no party governs alone. Otherwise the owner entry governs a caller who
    /// filed the Proposal, then the subject entry a caller who is its
    /// subject; the governing entry alone decides the operation and every
    /// projection. A caller who is neither is admitted by any entry holding
    /// the operation and then refused as concealed.
    Proposal { owner: bool, subject: bool },
}

/// The admission's human test: a verified person acting for no one else and
/// under no task grant. Only such a caller is ever matched as a subject.
pub(crate) fn acts_for_self(claims: &VerifiedRequestClaims) -> bool {
    claims.actor_kind() == Some(registry_platform_oidc::ActorKind::Human)
        && claims.actor_subject().is_none()
        && claims.grant().is_none()
}

pub(crate) fn select_proposal_grant<'a>(
    proposal: &'a crate::model::CompiledProposalPolicy,
    profile: &str,
    operation: ProposalOperation,
    parties: PartySelection,
) -> Option<&'a CompiledProposalPermission> {
    let entries = proposal
        .permissions
        .iter()
        .filter(|grant| grant.profile_id == profile)
        .collect::<Vec<_>>();
    let holds = |grant: &&&CompiledProposalPermission| grant.operations.contains(&operation);
    match parties {
        PartySelection::Any => entries.iter().find(holds).copied(),
        PartySelection::Exact(party) => entries
            .iter()
            .filter(|grant| grant.party == party)
            .find(holds)
            .copied(),
        PartySelection::Proposal { owner, subject } => {
            match governing_entry(&entries, owner, subject) {
                Some(grant) => holds(&&grant).then_some(grant),
                None => entries.iter().find(holds).copied(),
            }
        }
    }
}

/// The entry of one profile that governs a caller on one Proposal: the entry
/// bound to no party, else the owner entry for its owner, else the subject
/// entry for its subject.
fn governing_entry<'a>(
    entries: &[&'a CompiledProposalPermission],
    owner: bool,
    subject: bool,
) -> Option<&'a CompiledProposalPermission> {
    let party = |party| {
        entries
            .iter()
            .find(|grant| grant.party == Some(party))
            .copied()
    };
    entries
        .iter()
        .find(|grant| grant.party.is_none())
        .copied()
        .or_else(|| owner.then(|| party(ProposalParty::Owner)).flatten())
        .or_else(|| subject.then(|| party(ProposalParty::Subject)).flatten())
}

/// Whether the caller is the Proposal's subject and the subject entry that
/// governs them, in a profile they reach, does not hold `operation`. The
/// subject can already read the Proposal, so the refusal need not conceal it.
/// An owner's refusals stay concealed, as every other refusal after a
/// Proposal lookup is.
fn party_entry_lacks_operation(
    action: &CompiledAction,
    claims: &VerifiedRequestClaims,
    selected: Option<&str>,
    operation: ProposalAuthorityOperation,
    parties: PartySelection,
) -> bool {
    let (
        CompiledActionExecution::Proposal { proposal },
        ProposalAuthorityOperation::Lifecycle(operation),
        PartySelection::Proposal { owner, subject },
    ) = (&action.execution, operation, parties)
    else {
        return false;
    };
    let profiles = proposal
        .permissions
        .iter()
        .map(|grant| grant.profile_id.as_str())
        .filter(|profile| selected.is_none_or(|selected| selected == *profile))
        .filter(|profile| claims.reaches_profile(profile))
        .collect::<BTreeSet<_>>();
    profiles.into_iter().any(|profile| {
        let entries = proposal
            .permissions
            .iter()
            .filter(|grant| grant.profile_id == profile)
            .collect::<Vec<_>>();
        governing_entry(&entries, owner, subject).is_some_and(|grant| {
            grant.party == Some(ProposalParty::Subject) && !grant.operations.contains(&operation)
        })
    })
}

/// Whether the subject entry still admits the caller to read the Proposal,
/// row boundaries and the transaction check included. A subject whose
/// target has left their reach is answered as a stranger is.
async fn subject_still_reads(
    service: &HttpService,
    mutations: &crate::postgres::PostgresRecordMutationService,
    action: &CompiledAction,
    claims: &VerifiedRequestClaims,
    selected: Option<&str>,
    id: Uuid,
) -> bool {
    let Ok(reader) = authorize_checked(
        &service.registry,
        action,
        claims,
        selected,
        ProposalAuthorityOperation::Lifecycle(ProposalOperation::Get),
        Some(id),
        PartySelection::Exact(Some(ProposalParty::Subject)),
    ) else {
        return false;
    };
    mutations.proposal_visible(id, &reader).await.is_ok()
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum ProposalAdmissionError {
    Refused(FailedCheck),
    Ambiguous(Vec<String>),
}

/// Profile resolution checks the bearer before deciding whether this request
/// needs a statement. A statement never selects a different profile.
struct ProposalCandidate<'a> {
    authority: ProposalAuthority,
    source_label: Option<&'a str>,
}

impl ProposalCandidate<'_> {
    /// Only HTTP admission may explain a missing or unexpected statement.
    /// Internal checks and checks after an ID lookup see a profile refusal.
    fn into_authority(
        mut self,
        binding: Option<&PartyBinding>,
    ) -> Result<ProposalAuthority, ProposalAdmissionError> {
        self.bind(binding)
            .map_err(|_| ProposalAdmissionError::Refused(FailedCheck::AccessProfile))?;
        Ok(self.authority)
    }

    fn bind(&mut self, binding: Option<&PartyBinding>) -> Result<(), ProblemCode> {
        let actor = binding.and_then(PartyBinding::stated_actor);
        if self.source_label.is_some() != actor.is_some() {
            return Err(if actor.is_some() {
                ProblemCode::RequestActingForStatementNotAccepted
            } else {
                ProblemCode::RequestActingForStatementRequired
            });
        }
        if let Some(binding) = binding {
            let mut common = self
                .authority
                .common
                .clone()
                .with_party_binding(Some(binding.clone()));
            // Stating grants require a verified requester client, so their
            // audit context already identifies the service.
            if let (Some(actor), Some(context)) = (actor, common.audit_context()) {
                let mut context = context.clone();
                context.stated = Some(Box::new(StatedAttribution {
                    actor: actor.to_owned(),
                    source_label: self.source_label.map(str::to_owned),
                }));
                common = common.with_audit_context(Some(context));
            }
            self.authority.common = common;
        }
        Ok(())
    }
}

/// Registry metadata checks a specific grant without binding a party or
/// returning authority that could be used for a Proposal operation.
pub(super) fn check_candidate(
    registry: &CompiledRegistry,
    action: &CompiledAction,
    claims: &VerifiedRequestClaims,
    profile: &str,
    operation: ProposalAuthorityOperation,
) -> Result<(), FailedCheck> {
    authorize_checked_profile(
        registry,
        action,
        claims,
        profile,
        operation,
        None,
        PartySelection::Any,
    )
    .map(drop)
}

/// Ordinary admission cannot use statement grants.
pub(crate) fn authorize_checked(
    registry: &CompiledRegistry,
    action: &CompiledAction,
    claims: &VerifiedRequestClaims,
    selected: Option<&str>,
    operation: ProposalAuthorityOperation,
    proposal_id: Option<Uuid>,
    parties: PartySelection,
) -> Result<ProposalAuthority, ProposalAdmissionError> {
    resolve_proposal_grant(
        registry,
        action,
        claims,
        selected,
        operation,
        proposal_id,
        parties,
    )?
    .into_authority(None)
}

/// The admission of a Proposal operation. The refusal names the first check
/// that failed, for the operator only; multiple admitting profiles without a
/// default return [`ProposalAdmissionError::Ambiguous`].
fn resolve_proposal_grant<'a>(
    registry: &CompiledRegistry,
    action: &'a CompiledAction,
    claims: &VerifiedRequestClaims,
    selected: Option<&str>,
    operation: ProposalAuthorityOperation,
    proposal_id: Option<Uuid>,
    parties: PartySelection,
) -> Result<ProposalCandidate<'a>, ProposalAdmissionError> {
    let CompiledActionExecution::Proposal { proposal } = &action.execution else {
        return Err(ProposalAdmissionError::Refused(FailedCheck::Operation));
    };
    if let Some(profile) = selected {
        return authorize_checked_profile(
            registry,
            action,
            claims,
            profile,
            operation,
            proposal_id,
            parties,
        )
        .map_err(ProposalAdmissionError::Refused);
    }
    let (mut candidates, default_profile_id): (Vec<&str>, Option<&str>) = match operation {
        ProposalAuthorityOperation::Start => {
            let candidates = action
                .permissions
                .iter()
                .filter(|grant| {
                    grant.operations.contains(&Operation::Start)
                        && claims.reaches_profile(&grant.profile_id)
                })
                .map(|grant| grant.profile_id.as_str())
                .collect();
            let default = action
                .permissions
                .iter()
                .find(|grant| {
                    grant.default
                        && grant.operations.contains(&Operation::Start)
                        && claims.reaches_profile(&grant.profile_id)
                })
                .map(|grant| grant.profile_id.as_str());
            (candidates, default)
        }
        ProposalAuthorityOperation::Lifecycle(op) => {
            let candidates = proposal
                .permissions
                .iter()
                .filter(|grant| {
                    grant.operations.contains(&op) && claims.reaches_profile(&grant.profile_id)
                })
                .map(|grant| grant.profile_id.as_str())
                .collect();
            let default = proposal
                .permissions
                .iter()
                .find(|grant| {
                    grant.default
                        && grant.operations.contains(&op)
                        && claims.reaches_profile(&grant.profile_id)
                })
                .map(|grant| grant.profile_id.as_str());
            (candidates, default)
        }
    };
    candidates.sort_unstable();
    candidates.dedup();
    let mut admitted = Vec::new();
    let mut default_refusal = None;
    let mut first_refusal = None;
    for &candidate in &candidates {
        match authorize_checked_profile(
            registry,
            action,
            claims,
            candidate,
            operation,
            proposal_id,
            parties,
        ) {
            Ok(authority) => admitted.push(authority),
            Err(check) => {
                if default_profile_id == Some(candidate) {
                    default_refusal = Some((candidate, check));
                }
                if first_refusal.is_none() {
                    first_refusal = Some((candidate, check));
                }
            }
        }
    }
    if admitted.is_empty() {
        let (chosen_id, check) = default_refusal
            .or(first_refusal)
            .map(|(id, c)| (Some(id), c))
            .unwrap_or((None, FailedCheck::AccessProfile));
        if check == FailedCheck::Scope {
            if let Some(id) = chosen_id {
                match operation {
                    ProposalAuthorityOperation::Start => {
                        if let Some(grant) = action.permissions.iter().find(|g| g.profile_id == id)
                        {
                            claims.declare_scope_refusal(&grant.required_scopes, None);
                        }
                    }
                    ProposalAuthorityOperation::Lifecycle(_) => {
                        if let Some(grant) =
                            proposal.permissions.iter().find(|g| g.profile_id == id)
                        {
                            claims.declare_scope_refusal(&grant.required_scopes, None);
                        }
                    }
                }
            }
        } else {
            claims.clear_declared_scope();
        }
        return Err(ProposalAdmissionError::Refused(check));
    }
    claims.clear_declared_scope();
    if admitted.len() == 1 {
        return Ok(admitted.remove(0));
    }
    if let Some(default_id) = default_profile_id {
        if let Some(position) = admitted
            .iter()
            .position(|candidate| candidate.authority.common.access_profile() == default_id)
        {
            return Ok(admitted.remove(position));
        }
    }
    let ids = admitted
        .into_iter()
        .map(|candidate| candidate.authority.common.access_profile().to_owned())
        .collect();
    Err(ProposalAdmissionError::Ambiguous(ids))
}

fn authorize_checked_profile<'a>(
    registry: &CompiledRegistry,
    action: &'a CompiledAction,
    claims: &VerifiedRequestClaims,
    selected: &str,
    operation: ProposalAuthorityOperation,
    proposal_id: Option<Uuid>,
    parties: PartySelection,
) -> Result<ProposalCandidate<'a>, FailedCheck> {
    if !claims.reaches_profile(selected) {
        return Err(FailedCheck::AccessProfile);
    }
    let CompiledActionExecution::Proposal { proposal } = &action.execution else {
        return Err(FailedCheck::Operation);
    };
    if matches!(
        operation,
        ProposalAuthorityOperation::Lifecycle(ProposalOperation::Apply | ProposalOperation::Retry)
    ) && !external_recovery_actor_allowed(&proposal.application, Some(claims))
    {
        return Err(FailedCheck::ActorKind);
    }
    let standing_agent = (claims.actor_subject().is_some()
        || claims.actor_kind() == Some(registry_platform_oidc::ActorKind::Agent))
        && claims.grant().is_none();
    if standing_agent
        && !matches!(
            operation,
            ProposalAuthorityOperation::Start
                | ProposalAuthorityOperation::Lifecycle(ProposalOperation::Edit)
                | ProposalAuthorityOperation::Lifecycle(ProposalOperation::GetReviewContext)
        )
    {
        return Err(FailedCheck::TaskGrantMissing);
    }
    let (profile, party, targets, task_source, profile_kind, acting_for) = match operation {
        ProposalAuthorityOperation::Start => {
            let grant = action
                .permissions
                .iter()
                .find(|grant| {
                    selected == grant.profile_id && grant.operations.contains(&Operation::Start)
                })
                .ok_or(FailedCheck::AccessProfile)?;
            if !actions::valid_action_grant(grant) {
                return Err(FailedCheck::AccessProfile);
            }
            request_matches(
                grant.principal_claim.as_deref(),
                &grant.required_scopes,
                &grant.required_purposes,
                grant.actor_kind,
                &grant.requester_clients,
                claims,
                standing_agent,
            )?;
            let targets = grant
                .targets
                .iter()
                .map(|target| {
                    Some((
                        target.entity_id.clone(),
                        boundaries(&target.row_boundaries, claims)?,
                    ))
                })
                .collect::<Option<BTreeMap<_, _>>>()
                .ok_or(FailedCheck::RowBoundary)?;
            (
                grant.profile_id.as_str(),
                None,
                targets,
                grant.task_grant.as_ref(),
                grant.actor_kind,
                grant.acting_for.as_ref(),
            )
        }
        ProposalAuthorityOperation::Lifecycle(operation) => {
            let grant = select_proposal_grant(proposal, selected, operation, parties)
                .ok_or(FailedCheck::AccessProfile)?;
            if grant.acting_for.is_some()
                && (grant.actor_kind != Some(crate::contract::ActorKindSource::Service)
                    || grant.requester_clients.is_empty()
                    || grant.party != Some(ProposalParty::Owner))
            {
                return Err(FailedCheck::AccessProfile);
            }
            if standing_agent
                && operation == ProposalOperation::Edit
                && grant.party != Some(crate::model::ProposalParty::Owner)
            {
                return Err(FailedCheck::Operation);
            }
            // A standing agent edits only its caller-owned draft. The one
            // additional operation is current review-context disclosure, and
            // only a verified delegated actor may use it. CompiledRegistry is
            // also a public deserializable type, so retain the empty-client
            // refusal as a runtime defense for malformed compiled input.
            if standing_agent
                && operation == ProposalOperation::GetReviewContext
                && (claims.actor_subject().is_none() || grant.requester_clients.is_empty())
            {
                return Err(FailedCheck::Delegation);
            }
            permission_matches(grant, claims, standing_agent)?;
            if grant.review_authority.is_some()
                && (operation != ProposalOperation::GetReviewStatus
                    || claims.actor_kind() != Some(registry_platform_oidc::ActorKind::Service))
            {
                return Err(FailedCheck::ActorKind);
            }
            let targets = grant
                .targets
                .iter()
                .map(|target| {
                    Some((
                        target.entity_id.clone(),
                        boundaries(&target.row_boundaries, claims)?,
                    ))
                })
                .collect::<Option<BTreeMap<_, _>>>()
                .ok_or(FailedCheck::RowBoundary)?;
            (
                grant.profile_id.as_str(),
                grant.party,
                targets,
                grant.task_grant.as_ref(),
                grant.actor_kind,
                grant.acting_for.as_ref(),
            )
        }
    };
    let mut authority = ProposalAuthority::for_compiled(
        registry,
        &action.id,
        operation,
        claims.principal().ok_or(FailedCheck::TokenClaims)?,
        profile,
        party,
        claims.purpose(),
        targets,
    )
    .map_err(|_| FailedCheck::Operation)?;
    authority.common = authority
        .common
        .with_audit_context(crate::audit::RequestAuditContext::from_claims(claims))
        .with_verified_issuer(claims.caller_issuer())
        .map_err(|_| FailedCheck::TokenClaims)?;
    // An applicant's answers and the files they cite reach human reviewers
    // only: a verified human caller, on a profile written for humans or for
    // any kind, acting for no one else and under no task grant. A delegated
    // actor, a standing or task-granted agent and a service never receive
    // them, whatever their grant says.
    authority.person = acts_for_self(claims);
    authority.receives_review_answers = acts_for_self(claims)
        && task_source.is_none()
        && matches!(
            profile_kind,
            None | Some(crate::contract::ActorKindSource::Human)
        );
    authority.receives_form_values = authority.receives_review_answers;
    // Answering is the applicant's own act and takes the same human test.
    // The Proposal document's `asks` member follows this admission. The
    // message thread is one person's text shown to another, both ways.
    if matches!(
        operation,
        ProposalAuthorityOperation::Lifecycle(
            ProposalOperation::Answer | ProposalOperation::Message
        )
    ) && !authority.receives_review_answers
    {
        return Err(FailedCheck::ActorKind);
    }
    match (task_source, claims.grant()) {
        (None, None) => {}
        (Some(source), Some(grant)) => {
            let binding =
                bind_task_grant(&source.source_issuer, claims).map_err(|refusal| refusal.check)?;
            let bounds = grant
                .bounds()
                .breg_permissions()
                .ok_or(FailedCheck::TaskGrantScope)?;
            let operation_name = crate::mutation::proposal_operation_name(operation);
            let scope = match operation {
                ProposalAuthorityOperation::Start => {
                    let collection = format!("action:{}", action.id);
                    if !bounds.iter().any(|bound| {
                        bound.collection() == collection
                            && bound.operations().iter().any(|op| op == operation_name)
                    }) {
                        return Err(FailedCheck::TaskGrantScope);
                    }
                    None
                }
                ProposalAuthorityOperation::Lifecycle(_) => {
                    let scope = bounds
                        .iter()
                        .filter(|bound| bound.operations().iter().any(|op| op == operation_name))
                        .filter_map(|bound| {
                            let raw = bound.collection().strip_prefix("proposal:")?;
                            let id = Uuid::parse_str(raw).ok()?;
                            (id.to_string() == raw).then_some(id)
                        })
                        .collect::<BTreeSet<_>>();
                    if scope.is_empty() || proposal_id.is_some_and(|id| !scope.contains(&id)) {
                        return Err(FailedCheck::TaskGrantScope);
                    }
                    Some(scope)
                }
            };
            authority.common = authority
                .common
                .with_proposal_task_grant(binding.clone(), operation)
                .map_err(|_| FailedCheck::TaskGrantScope)?;
            authority.task_grant = Some(binding);
            authority.proposal_scope = scope;
        }
        (Some(_), None) => return Err(FailedCheck::TaskGrantMissing),
        (None, Some(_)) => return Err(FailedCheck::TaskGrantScope),
    }
    Ok(ProposalCandidate {
        authority,
        source_label: acting_for.map(|source| source.source_label.as_str()),
    })
}

pub(super) fn selected_profile(raw: Option<&str>) -> Result<Option<String>, ()> {
    let options = QueryOptions::parse(raw, false).map_err(|_| ())?;
    Ok(options.access_profile().cloned())
}

fn review_status_options(raw: Option<&str>) -> Result<(Option<String>, bool), ()> {
    review_include_options(raw, &["progress"])
        .map(|(selected, included)| (selected, !included.is_empty()))
}

/// The selected profile and the optional members a review read asks for:
/// one `include` parameter for each, each one of `allowed`, none repeated.
fn review_include_options(
    raw: Option<&str>,
    allowed: &[&'static str],
) -> Result<(Option<String>, BTreeSet<&'static str>), ()> {
    let Some(raw) = raw else {
        return Ok((None, BTreeSet::new()));
    };
    if raw.is_empty() || raw.len() > MAX_RAW_QUERY_BYTES {
        return Err(());
    }
    let mut ordinary = Vec::new();
    let mut included = BTreeSet::new();
    for pair in raw.split('&') {
        let (name, value) = pair.split_once('=').ok_or(())?;
        if percent_decode(name).map_err(|_| ())? == "include" {
            let value = percent_decode(value).map_err(|_| ())?;
            let known = allowed
                .iter()
                .copied()
                .find(|include| *include == value)
                .ok_or(())?;
            if !included.insert(known) {
                return Err(());
            }
        } else {
            ordinary.push(pair);
        }
    }
    let ordinary = (!ordinary.is_empty()).then(|| ordinary.join("&"));
    Ok((selected_profile(ordinary.as_deref())?, included))
}

fn parse_input(
    action: &CompiledAction,
    value: &Value,
) -> Result<Map<String, Value>, RequestLocation> {
    let supplied = value.as_object().ok_or_else(RequestLocation::input)?;
    let mut input = Map::new();
    for (name, value) in supplied {
        let declared = action
            .inputs
            .iter()
            .find(|input| input.api_name == *name)
            .ok_or_else(RequestLocation::input)?;
        if !(crate::data::validate_field_value(
            crate::data::FieldValue::Json(value),
            &declared.field_type,
        ) || value.is_null() && !declared.required && action.handler.is_some())
        {
            return Err(RequestLocation::action_input(&declared.api_name));
        }
        input.insert(declared.id.clone(), value.clone());
    }
    Ok(input)
}

#[derive(Debug, Eq, PartialEq)]
struct ParsedTransitionBody {
    input: Option<Map<String, Value>>,
    submission_version: Option<u32>,
    effect_digest: Option<String>,
    reason: Option<String>,
}

/// Parse a Proposal Start body, naming `/input` or `/input/<apiName>` when the
/// fixed `input` member or a declared input value is missing or malformed.
/// Unparseable or duplicate-key JSON, non-object roots, and unknown top-level
/// members stay unlocated.
fn parse_start_body(
    action: &CompiledAction,
    bytes: &[u8],
) -> Result<Map<String, Value>, Option<RequestLocation>> {
    let Value::Object(envelope) = parse_json_strict(bytes).map_err(|_| None)? else {
        return Err(None);
    };
    if envelope.keys().any(|key| key != "input") {
        return Err(None);
    }
    let raw_input = envelope
        .get("input")
        .ok_or_else(|| Some(RequestLocation::input()))?;
    parse_input(action, raw_input).map_err(Some)
}

/// Parse a Proposal transition body, naming `/input`, `/input/<apiName>`, or
/// one fixed Apply member (`/submissionVersion`, `/effectDigest`, `/reason`)
/// when that member is missing or malformed. Unparseable or duplicate-key JSON,
/// non-object roots, and unknown top-level members stay unlocated.
fn parse_transition_body(
    action: &CompiledAction,
    operation: ProposalOperation,
    bytes: &[u8],
) -> Result<ParsedTransitionBody, Option<RequestLocation>> {
    let Value::Object(mut envelope) = parse_json_strict(bytes).map_err(|_| None)? else {
        return Err(None);
    };
    let allowed = |key: &str| match operation {
        ProposalOperation::Edit | ProposalOperation::Revise | ProposalOperation::Rebase => {
            key == "input"
        }
        ProposalOperation::Apply => ProposalApplyMember::ALL
            .iter()
            .any(|member| member.name() == key),
        _ => false,
    };
    if envelope.keys().any(|key| !allowed(key)) {
        return Err(None);
    }
    let mut parsed = ParsedTransitionBody {
        input: None,
        submission_version: None,
        effect_digest: None,
        reason: None,
    };
    match operation {
        ProposalOperation::Edit | ProposalOperation::Rebase => {
            let raw_input = envelope
                .get("input")
                .ok_or_else(|| Some(RequestLocation::input()))?;
            parsed.input = Some(parse_input(action, raw_input).map_err(Some)?);
        }
        ProposalOperation::Revise => {
            if let Some(raw_input) = envelope.get("input") {
                parsed.input = Some(parse_input(action, raw_input).map_err(Some)?);
            }
        }
        ProposalOperation::Apply => {
            parsed.submission_version = Some(
                envelope
                    .get(ProposalApplyMember::SubmissionVersion.name())
                    .and_then(Value::as_u64)
                    .and_then(|v| u32::try_from(v).ok())
                    .filter(|v| *v > 0)
                    .ok_or_else(|| {
                        Some(RequestLocation::proposal_apply(
                            ProposalApplyMember::SubmissionVersion,
                        ))
                    })?,
            );
            parsed.effect_digest = Some(
                match envelope.remove(ProposalApplyMember::EffectDigest.name()) {
                    Some(Value::String(digest)) => digest,
                    _ => {
                        return Err(Some(RequestLocation::proposal_apply(
                            ProposalApplyMember::EffectDigest,
                        )));
                    }
                },
            );
            parsed.reason = match envelope.remove(ProposalApplyMember::Reason.name()) {
                Some(Value::String(reason))
                    if crate::proposal_workflow::valid_application_reason(&reason) =>
                {
                    Some(reason)
                }
                None => None,
                _ => {
                    return Err(Some(RequestLocation::proposal_apply(
                        ProposalApplyMember::Reason,
                    )));
                }
            };
        }
        _ => {}
    }
    Ok(parsed)
}

pub(super) fn json_response(value: Value, etag: Option<&str>) -> Response {
    let mut response = Json(value).into_response();
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
        .headers_mut()
        .insert(VARY, HeaderValue::from_static("authorization, accept"));
    if let Some(etag) = etag.and_then(|etag| HeaderValue::from_str(etag).ok()) {
        response.headers_mut().insert(ETAG, etag);
    }
    response
}

pub(super) async fn admitted_http_refusal(
    mutations: &crate::postgres::PostgresRecordMutationService,
    authority: &ProposalAuthority,
    method: HttpMethod,
    correlation: &RequestCorrelation,
    response: Response,
) -> Response {
    admitted_http_refusal_with(mutations, authority, method, correlation, || response).await
}

pub(super) async fn admitted_http_refusal_with(
    mutations: &crate::postgres::PostgresRecordMutationService,
    authority: &ProposalAuthority,
    method: HttpMethod,
    correlation: &RequestCorrelation,
    response: impl FnOnce() -> Response,
) -> Response {
    match mutations
        .record_proposal_http_refusal(authority, method, correlation)
        .await
    {
        Ok(()) => response(),
        Err(_) => unavailable(),
    }
}

#[allow(clippy::too_many_arguments)]
async fn known_action_refusal(
    mutations: &crate::postgres::PostgresRecordMutationService,
    action: &CompiledAction,
    claims: &VerifiedRequestClaims,
    selected: Option<&str>,
    operation: ProposalAuthorityOperation,
    method: HttpMethod,
    correlation: &RequestCorrelation,
    check: FailedCheck,
    known_party: bool,
) -> Response {
    let profile = selected.filter(|profile| match operation {
        ProposalAuthorityOperation::Start => action.permissions.iter().any(|grant| {
            grant.profile_id == *profile && grant.operations.contains(&Operation::Start)
        }),
        ProposalAuthorityOperation::Lifecycle(operation) => match &action.execution {
            CompiledActionExecution::Proposal { proposal } => proposal
                .permissions
                .iter()
                .any(|grant| grant.profile_id == *profile && grant.operations.contains(&operation)),
            _ => false,
        },
    });
    let operation_id = format!(
        "proposals.{}.{}",
        action.id,
        crate::mutation::proposal_operation_name(operation)
    );
    match mutations
        .record_action_refusal(
            &action.id,
            crate::audit::HttpRefusalAudit {
                refusal_reason: None,
                context: crate::audit::RequestAuditContext::from_claims(claims),
                method: method.into(),
                operation_id: &operation_id,
                target_record: None,
                action_id: Some(&action.id),
                principal: claims.principal(),
                caller_issuer: claims.caller_issuer(),
                selected_access_profile: profile,
                purpose_present: claims.purpose().is_some(),
                acting_for: None,
                correlation,
            },
        )
        .await
    {
        // A party of the Proposal already knows it exists, so its refusal
        // names the profile; anyone else is answered as concealed.
        Ok(()) => match operation {
            ProposalAuthorityOperation::Start => profile_not_authorized(check),
            ProposalAuthorityOperation::Lifecycle(_) if known_party => {
                profile_not_authorized(check)
            }
            ProposalAuthorityOperation::Lifecycle(_) => concealed(FailedCheck::Visibility),
        },
        Err(_) => unavailable(),
    }
}

/// Collect all route-wide Proposal authorities admitted for `operation` before
/// looking up any Proposal ID. Route-wide refusal or ambiguity does not depend
/// on any Proposal ID.
#[allow(clippy::too_many_arguments)]
async fn admitted_proposal_route_authorities(
    service: &HttpService,
    mutations: &crate::postgres::PostgresRecordMutationService,
    claims: &VerifiedRequestClaims,
    selected: Option<&str>,
    operation: ProposalOperation,
    method: HttpMethod,
    binding: Option<&PartyBinding>,
    correlation: &RequestCorrelation,
) -> Result<Vec<(ProposalAuthority, Option<ProposalAuthority>)>, Response> {
    let mut admitted = Vec::new();
    let mut first_refusal = None;
    let mut statement_refusal = None;
    let mut ambiguous_profiles = BTreeSet::new();
    'actions: for action in &service.registry.actions().actions {
        if !matches!(action.execution, CompiledActionExecution::Proposal { .. }) {
            continue;
        }
        let admission = resolve_proposal_grant(
            &service.registry,
            action,
            claims,
            selected,
            ProposalAuthorityOperation::Lifecycle(operation),
            None,
            PartySelection::Any,
        )
        .and_then(|authority| {
            if operation == ProposalOperation::Rebase {
                resolve_proposal_grant(
                    &service.registry,
                    action,
                    claims,
                    selected,
                    ProposalAuthorityOperation::Start,
                    None,
                    PartySelection::Any,
                )
                .map(|start| (authority, Some(start)))
            } else {
                Ok((authority, None))
            }
        });
        match admission {
            Ok((mut candidate, mut start)) => {
                for grant in std::iter::once(&mut candidate).chain(&mut start) {
                    if let Err(code) = grant.bind(binding) {
                        statement_refusal = Some(code);
                        continue 'actions;
                    }
                }
                admitted.push((candidate.authority, start.map(|grant| grant.authority)));
            }
            Err(ProposalAdmissionError::Ambiguous(ids)) => {
                ambiguous_profiles.extend(ids);
            }
            Err(ProposalAdmissionError::Refused(check)) => {
                first_refusal.get_or_insert(check);
            }
        }
    }
    if !admitted.is_empty() {
        return Ok(admitted);
    }
    if !ambiguous_profiles.is_empty() {
        return Err(crate::correlation::ambiguous_access_profile_response(
            ambiguous_profiles.into_iter().collect(),
        ));
    }
    let check = first_refusal.unwrap_or(FailedCheck::AccessProfile);
    Err(audited_proposal_route_refusal(
        service,
        mutations,
        claims,
        selected,
        operation,
        method,
        binding.map(|binding| binding.party),
        &[],
        correlation,
        statement_refusal.map_or_else(|| profile_not_authorized(check), fixed_problem),
    )
    .await)
}

#[allow(clippy::too_many_arguments)]
async fn audited_proposal_route_refusal(
    service: &HttpService,
    mutations: &crate::postgres::PostgresRecordMutationService,
    claims: &VerifiedRequestClaims,
    selected: Option<&str>,
    operation: ProposalOperation,
    method: HttpMethod,
    acting_for: Option<Uuid>,
    grants: &[&ProposalAuthority],
    correlation: &RequestCorrelation,
    response: Response,
) -> Response {
    // With no visible target, use the first held profile and only a label
    // shared by all held grants. If none held, all probed grants count.
    let mut statements = grants.iter().map(|authority| {
        authority
            .common
            .audit_context()
            .and_then(|context| context.stated.as_deref())
    });
    let mut stated = statements.next().flatten().cloned();
    let selected = if let Some(statement) = &mut stated {
        if !statements
            .all(|other| other.is_some_and(|other| other.source_label == statement.source_label))
        {
            statement.source_label = None;
        }
        Some(grants[0].common.access_profile())
    } else {
        selected
    };
    let selected_access_profile = selected.filter(|selected| {
        service.registry.actions().actions.iter().any(|action| {
            matches!(
                &action.execution,
                CompiledActionExecution::Proposal { proposal }
                    if proposal.permissions.iter().any(|permission| {
                        permission.profile_id == *selected
                            && permission.operations.contains(&operation)
                    })
            )
        })
    });
    let operation_id = format!("proposals.{}", operation.as_str());
    let mut context = crate::audit::RequestAuditContext::from_claims(claims);
    if let Some(context) = &mut context {
        context.stated = stated.map(Box::new);
    }
    match mutations
        .record_refusal(crate::audit::HttpRefusalAudit {
            refusal_reason: None,
            context,
            method: method.into(),
            operation_id: &operation_id,
            target_record: None,
            action_id: None,
            principal: claims.principal(),
            caller_issuer: claims.caller_issuer(),
            selected_access_profile,
            purpose_present: claims.purpose().is_some(),
            acting_for,
            correlation,
        })
        .await
    {
        Ok(()) => response,
        Err(_) => unavailable(),
    }
}

fn bind_proposal_start(
    registry: &CompiledRegistry,
    action: &CompiledAction,
    candidate: &mut ProposalCandidate<'_>,
    claims: &VerifiedRequestClaims,
    headers: &HeaderMap,
) -> Result<(), ProblemCode> {
    acting_for::mark_acting_for_handled();
    let binding = crate::acting_for::parse_party_binding(headers)
        .map_err(|_| ProblemCode::RequestActingForInvalid)?;
    candidate.bind(binding.as_ref())?;
    if let Some(binding) = binding {
        crate::acting_for::check_acting_for_applicable(
            registry,
            candidate.authority.acting_for_targets(),
            claims.actor_subject().is_some(),
        )
        .map_err(|_| ProblemCode::RequestActingForNotApplicable)?;
        if !owner_entry_takes_party(registry, action, &candidate.authority, claims) {
            return Err(ProblemCode::RequestActingForNotApplicable);
        }
        acting_for::mark_acting_for_binding(binding.party, binding.stated_actor());
    }
    Ok(())
}

/// Whether the owner of a Proposal started under `start` could use its party
/// afterwards: some owner entry on the Action, on a profile the caller
/// reaches, takes a party of the Start grant's key Record type. The compiler
/// refuses a mismatch inside one profile; this covers an owner entry the
/// contract cannot pair with the Start grant.
fn owner_entry_takes_party(
    registry: &CompiledRegistry,
    action: &CompiledAction,
    start: &ProposalAuthority,
    claims: &VerifiedRequestClaims,
) -> bool {
    let CompiledActionExecution::Proposal { proposal } = &action.execution else {
        return false;
    };
    let Some(key) =
        crate::acting_for::explain_grant(registry.entities(), start.acting_for_targets())
            .map(|grant| grant.key_record_types)
    else {
        return false;
    };
    proposal.permissions.iter().any(|grant| {
        crate::access::is_owner_entry(grant)
            && claims.reaches_profile(&grant.profile_id)
            && crate::access::takes_party_of(registry.entities(), grant.acting_for_targets(), &key)
    })
}

/// Authorize a route named by Proposal ID. Only route-wide admission may
/// report a profile error, header invalidity, route-wide non-applicability, or
/// unheld party. Once the lookup starts, a missing or inaccessible Proposal
/// gives the exact same concealed 404 refusal, including its development detail.
#[allow(clippy::too_many_arguments)]
pub(super) async fn authorize_target<'a>(
    service: &'a HttpService,
    mutations: &crate::postgres::PostgresRecordMutationService,
    id: Uuid,
    claims: &VerifiedRequestClaims,
    selected: Option<&str>,
    headers: &HeaderMap,
    operation: ProposalOperation,
    method: HttpMethod,
    correlation: &RequestCorrelation,
) -> Result<(&'a CompiledAction, ProposalAuthority), Response> {
    super::acting_for::mark_acting_for_handled();
    let binding = match crate::acting_for::parse_party_binding(headers) {
        Ok(binding) => binding,
        Err(crate::acting_for::ActingForHeaderError::Invalid) => {
            return Err(audited_proposal_route_refusal(
                service,
                mutations,
                claims,
                selected,
                operation,
                method,
                None,
                &[],
                correlation,
                super::acting_for::acting_for_invalid(),
            )
            .await);
        }
    };
    let acting_for = binding.as_ref().map(|binding| binding.party);
    let admitted = admitted_proposal_route_authorities(
        service,
        mutations,
        claims,
        selected,
        operation,
        method,
        binding.as_ref(),
        correlation,
    )
    .await?;
    let held = if let Some(party) = acting_for {
        let delegated = claims.actor_subject().is_some();
        let applicable = admitted
            .iter()
            .filter(|(authority, start)| {
                crate::acting_for::check_acting_for_applicable(
                    &service.registry,
                    authority.acting_for_targets(),
                    delegated,
                )
                .is_ok()
                    && start.as_ref().is_none_or(|start| {
                        crate::acting_for::check_acting_for_applicable(
                            &service.registry,
                            start.acting_for_targets(),
                            delegated,
                        )
                        .is_ok()
                    })
            })
            .map(|(authority, _)| authority)
            .collect::<Vec<_>>();
        if applicable.is_empty() {
            return Err(audited_proposal_route_refusal(
                service,
                mutations,
                claims,
                selected,
                operation,
                method,
                Some(party),
                &[],
                correlation,
                super::acting_for::acting_for_not_applicable(),
            )
            .await);
        }
        let held = mutations
            .held_proposal_grants(&applicable, party)
            .await
            .map_err(proposal_target_problem)?;
        if held.is_empty() {
            return Err(audited_proposal_route_refusal(
                service,
                mutations,
                claims,
                selected,
                operation,
                method,
                Some(party),
                &applicable,
                correlation,
                super::acting_for::acting_for_not_held(),
            )
            .await);
        }
        held
    } else {
        Vec::new()
    };
    let stated = binding
        .as_ref()
        .and_then(PartyBinding::stated_actor)
        .is_some();
    let conceal = async |authority: Option<&ProposalAuthority>| {
        let response = concealed(FailedCheck::Visibility);
        if let Some(authority) = authority.filter(|_| !stated) {
            return admitted_http_refusal(mutations, authority, method, correlation, response)
                .await;
        }
        audited_proposal_route_refusal(
            service,
            mutations,
            claims,
            selected,
            operation,
            method,
            acting_for,
            &held,
            correlation,
            response,
        )
        .await
    };
    let target = mutations
        .proposal_route_target(id)
        .await
        .map_err(proposal_target_problem)?;
    let Some((action, owner, subject)) = target.and_then(|(action_id, owner, subject)| {
        service
            .registry
            .actions()
            .actions
            .iter()
            .find(|action| action.id == action_id)
            // A Proposal whose Action declares no thread has no thread routes.
            .filter(|action| {
                operation != ProposalOperation::Message
                    || crate::mutation::thread_of(action).is_some()
            })
            .map(|action| (action, owner, subject))
    }) else {
        return Err(conceal(None).await);
    };
    let operation = ProposalAuthorityOperation::Lifecycle(operation);
    // Each Action resolves its own profile, even when the caller omits one.
    let route_authority = admitted
        .iter()
        .map(|(authority, _)| authority)
        .find(|authority| authority.common.action_id() == action.id);
    let parties = mutations.party_selection(claims, route_authority, &owner, subject.as_deref());
    let mut authority = match resolve_proposal_grant(
        &service.registry,
        action,
        claims,
        selected,
        operation,
        Some(id),
        parties,
    )
    .and_then(|candidate| candidate.into_authority(binding.as_ref()))
    {
        Ok(authority) => authority,
        Err(_) if stated => return Err(conceal(None).await),
        Err(error) => {
            let check = match error {
                ProposalAdmissionError::Refused(check) => check,
                ProposalAdmissionError::Ambiguous(_) => FailedCheck::AccessProfile,
            };
            return Err(known_action_refusal(
                mutations,
                action,
                claims,
                selected,
                operation,
                method,
                correlation,
                check,
                party_entry_lacks_operation(action, claims, selected, operation, parties)
                    && subject_still_reads(service, mutations, action, claims, selected, id).await,
            )
            .await);
        }
    };
    if acting_for.is_some() {
        if crate::acting_for::check_acting_for_applicable(
            &service.registry,
            authority.acting_for_targets(),
            claims.actor_subject().is_some(),
        )
        .is_err()
        {
            return Err(conceal(Some(&authority)).await);
        }
        let held = mutations
            .verify_proposal_acting_for_held(&authority)
            .await
            .map_err(proposal_target_problem)?;
        if !held {
            return Err(conceal(Some(&authority)).await);
        }
    }
    // The task-context service is admitted by the exact accepted review
    // binding, independently of any caller-owned Get in the same grant.
    if operation != ProposalAuthorityOperation::Lifecycle(ProposalOperation::GetTaskGrantContext)
        && !mutations.proposal_party_matches(&authority, &owner, subject.as_deref())
    {
        return Err(conceal(Some(&authority)).await);
    }
    if let Some(binding) = authority.common.party_binding() {
        acting_for::mark_acting_for_binding(binding.party, binding.stated_actor());
    }
    if !bind_proposal_access_reason(action, &mut authority, claims, headers) {
        return Err(admitted_http_refusal(
            mutations,
            &authority,
            method,
            correlation,
            fixed_problem(ProblemCode::RequestAccessReasonRequired),
        )
        .await);
    }
    Ok((action, authority))
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn start(
    State(service): State<Arc<HttpService>>,
    Extension(route): Extension<CompiledActionRoute>,
    Extension(correlation): Extension<RequestCorrelation>,
    Authenticated(claims): Authenticated,
    RawQuery(raw_query): RawQuery,
    headers: HeaderMap,
    body: Body,
) -> Response {
    let Some(mutations) = &service.mutations else {
        return concealed(FailedCheck::Visibility);
    };
    let Ok(selected) = selected_profile(raw_query.as_deref()) else {
        return concealed(FailedCheck::Visibility);
    };
    let Some(action) = service
        .registry
        .actions()
        .actions
        .iter()
        .find(|action| action.id == route.action_id)
    else {
        return concealed(FailedCheck::Visibility);
    };
    if route.operation != Operation::Start || route.path != action.route {
        return concealed(FailedCheck::Visibility);
    }
    let mut candidate = match resolve_proposal_grant(
        &service.registry,
        action,
        &claims,
        selected.as_deref(),
        ProposalAuthorityOperation::Start,
        None,
        PartySelection::Any,
    ) {
        Ok(authority) => authority,
        Err(ProposalAdmissionError::Ambiguous(profiles)) => {
            return crate::correlation::ambiguous_access_profile_response(profiles);
        }
        Err(ProposalAdmissionError::Refused(check)) => {
            return known_action_refusal(
                mutations,
                action,
                &claims,
                selected.as_deref(),
                ProposalAuthorityOperation::Start,
                HttpMethod::Post,
                &correlation,
                check,
                false,
            )
            .await;
        }
    };
    if let Err(code) =
        bind_proposal_start(&service.registry, action, &mut candidate, &claims, &headers)
    {
        return admitted_http_refusal(
            mutations,
            &candidate.authority,
            HttpMethod::Post,
            &correlation,
            fixed_problem(code),
        )
        .await;
    }
    let mut authority = candidate.authority;
    if !bind_proposal_access_reason(action, &mut authority, &claims, &headers) {
        return admitted_http_refusal(
            mutations,
            &authority,
            HttpMethod::Post,
            &correlation,
            fixed_problem(ProblemCode::RequestAccessReasonRequired),
        )
        .await;
    }
    if !single_content_type(&headers, "application/json") {
        return admitted_http_refusal(
            mutations,
            &authority,
            HttpMethod::Post,
            &correlation,
            unsupported_media_type(),
        )
        .await;
    }
    let key = match required_idempotency_key(&headers) {
        Ok(key) => key,
        Err(response) => {
            return admitted_http_refusal(
                mutations,
                &authority,
                HttpMethod::Post,
                &correlation,
                response,
            )
            .await;
        }
    };
    let Ok((bytes, receipt)) =
        receipts::command_body(body, action.maximum_snapshot_bytes as usize, action, true).await
    else {
        return admitted_http_refusal(
            mutations,
            &authority,
            HttpMethod::Post,
            &correlation,
            invalid_request(),
        )
        .await;
    };
    if headers.contains_key("registry-proposal-action-revision")
        && single_header(&headers, "registry-proposal-action-revision")
            != Some(action.definition_revision.as_str())
    {
        return admitted_http_refusal(
            mutations,
            &authority,
            HttpMethod::Post,
            &correlation,
            precondition_failed(),
        )
        .await;
    }
    let input = match parse_start_body(action, &bytes) {
        Ok(input) => input,
        Err(location) => {
            return admitted_http_refusal(
                mutations,
                &authority,
                HttpMethod::Post,
                &correlation,
                body_refusal(location),
            )
            .await;
        }
    };
    match mutations
        .proposal_mutation(ProposalMutationInput {
            receipt,
            action_id: &action.id,
            proposal_id: None,
            operation: ProposalAuthorityOperation::Start,
            authority: &authority,
            idempotency_key: key,
            expected_etag: None,
            input: Some(input),
            submission_version: None,
            effect_digest: None,
            reason: None,
            executor_lease: None,
            rebase_start_authority: None,
            attachment: None,
            form: None,
            answer: None,
            message: None,
            correlation: &correlation,
            human_identity: claims.human_identity(),
            claims: Some(&claims),
            access_headers: None,
        })
        .await
    {
        Ok(outcome) => exact_mutation(
            outcome.response(),
            None,
            "",
            service.field_encryption.as_deref(),
        ),
        Err(MutationError::MembershipPreconditionFailed) => {
            membership_precondition_problem(&correlation)
        }
        Err(error) => proposal_problem(error),
    }
}

pub(super) async fn get(
    State(service): State<Arc<HttpService>>,
    Path(id): Path<String>,
    Extension(correlation): Extension<RequestCorrelation>,
    Authenticated(claims): Authenticated,
    RawQuery(raw_query): RawQuery,
    headers: HeaderMap,
) -> Response {
    let Some(mutations) = &service.mutations else {
        return concealed(FailedCheck::Visibility);
    };
    let Ok(id) = Uuid::parse_str(&id) else {
        return concealed(FailedCheck::Visibility);
    };
    let Ok(selected) = selected_profile(raw_query.as_deref()) else {
        return concealed(FailedCheck::Visibility);
    };
    let (_, authority) = match authorize_target(
        &service,
        mutations,
        id,
        &claims,
        selected.as_deref(),
        &headers,
        ProposalOperation::Get,
        HttpMethod::Get,
        &correlation,
    )
    .await
    {
        Ok(admitted) => admitted,
        Err(response) => return response,
    };
    match mutations
        .proposal_document(id, &authority, &claims, &correlation)
        .await
    {
        Ok((value, etag)) => json_response(value, Some(&etag)),
        Err(MutationError::MembershipPreconditionFailed) => concealed(FailedCheck::Membership),
        Err(MutationError::PreconditionFailed) => concealed(FailedCheck::Visibility),
        Err(error) => proposal_target_problem(error),
    }
}

/// One exact submission, read under the Proposal's Get authority. A version
/// that is not canonical, never existed or is outside the caller's authority
/// is concealed like an unknown Proposal.
pub(super) async fn submission(
    State(service): State<Arc<HttpService>>,
    Path((id, version)): Path<(String, String)>,
    Extension(correlation): Extension<RequestCorrelation>,
    Authenticated(claims): Authenticated,
    RawQuery(raw_query): RawQuery,
    headers: HeaderMap,
) -> Response {
    let Some(mutations) = &service.mutations else {
        return concealed(FailedCheck::Visibility);
    };
    let Ok(id) = Uuid::parse_str(&id) else {
        return concealed(FailedCheck::Visibility);
    };
    let Some(version) = version
        .parse::<u32>()
        .ok()
        .filter(|parsed| *parsed > 0 && parsed.to_string() == version)
    else {
        return concealed(FailedCheck::Visibility);
    };
    let Ok(selected) = selected_profile(raw_query.as_deref()) else {
        return concealed(FailedCheck::Visibility);
    };
    let (_, authority) = match authorize_target(
        &service,
        mutations,
        id,
        &claims,
        selected.as_deref(),
        &headers,
        ProposalOperation::Get,
        HttpMethod::Get,
        &correlation,
    )
    .await
    {
        Ok(admitted) => admitted,
        Err(response) => return response,
    };
    let observation = if headers.contains_key("registry-proposal-status") {
        if single_header(&headers, "registry-proposal-status") != Some("submission-v1")
            || claims.principal().is_none()
        {
            return admitted_http_refusal(
                mutations,
                &authority,
                HttpMethod::Get,
                &correlation,
                invalid_request(),
            )
            .await;
        }
        Some(&claims)
    } else {
        None
    };
    match mutations
        .proposal_submission_read(id, version, &authority, &correlation, observation)
        .await
    {
        Ok(Some(value)) => json_response(value, None),
        Ok(None) => fixed_problem(ProblemCode::ProposalSubmissionExpired),
        Err(MutationError::MembershipPreconditionFailed) => concealed(FailedCheck::Membership),
        Err(MutationError::PreconditionFailed) => concealed(FailedCheck::Visibility),
        Err(error) => proposal_target_problem(error),
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn transition(
    State(service): State<Arc<HttpService>>,
    Path((id, operation)): Path<(String, String)>,
    Extension(correlation): Extension<RequestCorrelation>,
    Authenticated(claims): Authenticated,
    RawQuery(raw_query): RawQuery,
    headers: HeaderMap,
    body: Body,
) -> Response {
    let Some(mutations) = &service.mutations else {
        return concealed(FailedCheck::Visibility);
    };
    let Ok(id) = Uuid::parse_str(&id) else {
        return concealed(FailedCheck::Visibility);
    };
    let operation = match operation.as_str() {
        "edit" => ProposalOperation::Edit,
        "submit" => ProposalOperation::Submit,
        "revise" => ProposalOperation::Revise,
        "cancel" => ProposalOperation::Cancel,
        "apply" => ProposalOperation::Apply,
        "rebase" => ProposalOperation::Rebase,
        "retry" => ProposalOperation::Retry,
        _ => return concealed(FailedCheck::Operation),
    };
    let Ok(selected) = selected_profile(raw_query.as_deref()) else {
        return concealed(FailedCheck::Visibility);
    };
    let (action, authority) = match authorize_target(
        &service,
        mutations,
        id,
        &claims,
        selected.as_deref(),
        &headers,
        operation,
        HttpMethod::Post,
        &correlation,
    )
    .await
    {
        Ok(admitted) => admitted,
        Err(response) => return response,
    };
    let rebase_start_authority = if operation == ProposalOperation::Rebase {
        match resolve_proposal_grant(
            &service.registry,
            action,
            &claims,
            selected.as_deref(),
            ProposalAuthorityOperation::Start,
            None,
            PartySelection::Any,
        )
        .and_then(|start| start.into_authority(authority.common.party_binding()))
        {
            Ok(start_authority) => {
                if authority.common.party_binding().is_some()
                    && crate::acting_for::check_acting_for_applicable(
                        &service.registry,
                        start_authority.acting_for_targets(),
                        claims.actor_subject().is_some(),
                    )
                    .is_err()
                {
                    return admitted_http_refusal(
                        mutations,
                        &authority,
                        HttpMethod::Post,
                        &correlation,
                        super::acting_for::acting_for_not_applicable(),
                    )
                    .await;
                }
                Some(start_authority)
            }
            Err(_) => {
                return admitted_http_refusal(
                    mutations,
                    &authority,
                    HttpMethod::Post,
                    &correlation,
                    concealed(FailedCheck::Visibility),
                )
                .await;
            }
        }
    } else {
        None
    };
    if !single_content_type(&headers, "application/json") {
        return admitted_http_refusal(
            mutations,
            &authority,
            HttpMethod::Post,
            &correlation,
            unsupported_media_type(),
        )
        .await;
    }
    let key = match required_idempotency_key(&headers) {
        Ok(key) => key,
        Err(response) => {
            return admitted_http_refusal(
                mutations,
                &authority,
                HttpMethod::Post,
                &correlation,
                response,
            )
            .await;
        }
    };
    let Some(etag) = single_header(&headers, "if-match").filter(|etag| valid_if_match(etag)) else {
        return admitted_http_refusal(
            mutations,
            &authority,
            HttpMethod::Post,
            &correlation,
            precondition_required(),
        )
        .await;
    };
    let Ok((bytes, receipt)) =
        receipts::command_body(body, action.maximum_snapshot_bytes as usize, action, false).await
    else {
        return admitted_http_refusal(
            mutations,
            &authority,
            HttpMethod::Post,
            &correlation,
            invalid_request(),
        )
        .await;
    };
    let parsed = match parse_transition_body(action, operation, &bytes) {
        Ok(parsed) => parsed,
        Err(location) => {
            return admitted_http_refusal(
                mutations,
                &authority,
                HttpMethod::Post,
                &correlation,
                body_refusal(location),
            )
            .await;
        }
    };
    match mutations
        .proposal_mutation(ProposalMutationInput {
            receipt,
            action_id: &action.id,
            proposal_id: Some(id),
            operation: ProposalAuthorityOperation::Lifecycle(operation),
            authority: &authority,
            idempotency_key: key,
            expected_etag: Some(etag),
            input: parsed.input,
            submission_version: parsed.submission_version,
            effect_digest: parsed.effect_digest.as_deref(),
            reason: parsed.reason.as_deref(),
            executor_lease: None,
            rebase_start_authority: rebase_start_authority.as_ref(),
            attachment: None,
            form: None,
            answer: None,
            message: None,
            correlation: &correlation,
            human_identity: claims.human_identity(),
            claims: Some(&claims),
            access_headers: None,
        })
        .await
    {
        Ok(outcome) => exact_mutation(
            outcome.response(),
            None,
            "",
            service.field_encryption.as_deref(),
        ),
        Err(MutationError::ProposalGuardFailed(failure)) => {
            guard_failure_response(
                &service,
                &authority,
                &claims,
                &headers,
                &correlation,
                *failure,
            )
            .await
        }
        Err(MutationError::ProposalFieldRuleFailed(failure)) => {
            field_rule_failure_response(
                &service,
                &authority,
                &claims,
                &headers,
                &correlation,
                *failure,
            )
            .await
        }
        Err(MutationError::MembershipPreconditionFailed) => {
            membership_precondition_problem(&correlation)
        }
        Err(error) => proposal_target_problem(error),
    }
}

/// A failed field commit guard is named only when the selected profile could
/// itself read the guard field and the target Record through the ordinary GET
/// path and the guard still fails against that disclosed value, exactly the
/// disclosure rule of an immediate Action. Every other case, including a Record
/// that changed or moved out of the profile's boundaries since the transaction
/// rolled back, keeps the generic precondition refusal without a response
/// `RefusalNote` (while still counting under `action-guard` for the operator),
/// so development posture cannot turn the concealed cause into an existence
/// oracle.
async fn guard_failure_response(
    service: &HttpService,
    authority: &ProposalAuthority,
    claims: &VerifiedRequestClaims,
    headers: &HeaderMap,
    correlation: &RequestCorrelation,
    failure: crate::mutation::ProposalGuardFailure,
) -> Response {
    let concealed_guard = || {
        crate::correlation::record_refusal_check(FailedCheck::ActionGuard, correlation);
        mutation_problem(MutationError::PreconditionFailed)
    };
    let guard = &failure.guard;
    let (Some(entity), Some(boundaries)) = (
        service.registry.entities().get(&guard.entity_id),
        authority.targets.get(&guard.entity_id),
    ) else {
        return concealed_guard();
    };
    let guard_fields = guard.referenced_fields();
    let observed = super::actions::availability::observe_target(
        service,
        authority.common.access_profile(),
        claims,
        headers,
        authority.common.acting_for(),
        entity,
        &failure.record_id.to_string(),
        &guard_fields,
        boundaries,
        authority.target_membership(&guard.entity_id),
        &correlation.read_item(),
    )
    .await;
    let Ok(Some(observed)) = observed else {
        return concealed_guard();
    };
    if guard.when.is_some() {
        let Some(obs) = observe_guards_as_read(
            service,
            authority,
            claims,
            entity,
            failure.record_id,
            observed.read_boundaries,
            &[guard],
            &guard_fields,
            &failure.input,
            failure.evaluated_at,
        )
        .await
        else {
            return concealed_guard();
        };
        if obs.revision != observed.revision
            || obs.guard_fields_withheld
            || obs.guard_results.first() != Some(&false)
        {
            return concealed_guard();
        }
    } else if crate::commit_guard::guard_matches(
        guard,
        &failure.input,
        &observed.current,
        &service.registry,
        failure.evaluated_at,
    ) {
        return concealed_guard();
    }
    crate::correlation::note_refusal(
        crate::correlation::action_guard_failure_response(
            guard.reason.clone(),
            guard.label.clone(),
        ),
        FailedCheck::ActionGuard,
    )
}

/// A field rule that refused a change to an existing Record is named only when
/// the selected profile's own Record read admits that Record, at the revision
/// the rule was tested against, with every field that a conditional rule of its
/// type uses. The reach of a Proposal target may be wider than that read.
async fn field_rule_failure_response(
    service: &HttpService,
    authority: &ProposalAuthority,
    claims: &VerifiedRequestClaims,
    headers: &HeaderMap,
    correlation: &RequestCorrelation,
    failure: crate::mutation::ProposalFieldRuleFailure,
) -> Response {
    let unnamed =
        || crate::correlation::field_rule_failed_response(Box::new(failure.unnamed.clone()));
    let (Some(entity), Some(boundaries), Ok(revision)) = (
        service.registry.entities().get(&failure.entity_id),
        authority.targets.get(&failure.entity_id),
        u64::try_from(failure.record_revision),
    ) else {
        return unnamed();
    };
    let observed = super::actions::availability::observe_target(
        service,
        authority.common.access_profile(),
        claims,
        headers,
        authority.common.acting_for(),
        entity,
        &failure.record_id.to_string(),
        &failure.rule_fields,
        boundaries,
        authority.target_membership(&failure.entity_id),
        &correlation.read_item(),
    )
    .await;
    let Ok(Some(observed)) = observed else {
        return unnamed();
    };
    let Some(row) = observe_guards_as_read(
        service,
        authority,
        claims,
        entity,
        failure.record_id,
        observed.read_boundaries,
        &[],
        &failure.rule_fields,
        &Map::new(),
        correlation.request_instant(),
    )
    .await
    else {
        return unnamed();
    };
    if observed.revision != revision || row.revision != revision || row.guard_fields_withheld {
        return unnamed();
    }
    crate::correlation::field_rule_failed_response(Box::new(failure.named))
}

/// Evaluate `guards` on one target, and whether a disclosure condition
/// withholds any of `fields`, under the row boundaries of the profile's own
/// Record read. `None` means that read does not admit the Record or could not
/// run.
#[allow(clippy::too_many_arguments)]
async fn observe_guards_as_read(
    service: &HttpService,
    authority: &ProposalAuthority,
    claims: &VerifiedRequestClaims,
    entity: &crate::model::CompiledEntity,
    record_id: Uuid,
    read_boundaries: Vec<crate::postgres::RowBoundaryContext>,
    guards: &[&crate::model::CompiledCommitGuard],
    fields: &BTreeSet<String>,
    input: &Map<String, Value>,
    evaluated_at: time::OffsetDateTime,
) -> Option<crate::postgres::availability::TargetGuardObservation> {
    let mutations = service.mutations.as_ref()?;
    let read_claims = crate::postgres::ClaimContext::for_compiled(
        &service.registry,
        &entity.id,
        Some(authority.common.principal().to_owned()),
        authority.common.access_profile(),
        authority.common.purpose().map(str::to_owned),
        read_boundaries,
    )
    .map(|read_claims| {
        read_claims
            .with_audit_context(authority.common.audit_context().cloned())
            .with_party_binding(authority.common.party_binding().cloned())
    })
    .and_then(|read_claims| read_claims.with_verified_issuer(authority.common.caller_issuer()))
    .and_then(|read_claims| read_claims.with_recipients(claims.recipients().clone()))
    .ok()?;
    let mut client = mutations.pool().get().await.ok()?;
    let tx = crate::postgres::availability::begin_availability_read_transaction(
        &mut client,
        mutations.lock_key(),
        mutations.lock_timeout(),
        mutations.expected(),
        &read_claims,
    )
    .await
    .ok()?;
    let observation = crate::postgres::availability::observe_target_guards_and_row(
        tx.transaction(),
        &service.registry,
        entity,
        record_id,
        authority.common.access_profile(),
        guards,
        fields,
        &BTreeSet::new(),
        input,
        evaluated_at,
        &BTreeSet::new(),
    )
    .await;
    let _ = tx.rollback().await;
    observation.ok()?
}

/// Batch transport only: every item retains the scalar context read's current
/// authorization, Record disclosure, transaction, and paired audit admission.
pub(super) async fn review_context_batch(
    State(service): State<Arc<HttpService>>,
    Extension(correlation): Extension<RequestCorrelation>,
    Authenticated(claims): Authenticated,
    RawQuery(raw): RawQuery,
    headers: HeaderMap,
) -> Response {
    let Some(raw) = raw.filter(|raw| raw.len() <= MAX_RAW_QUERY_BYTES) else {
        return concealed(FailedCheck::Visibility);
    };
    let mut ids = None;
    let mut profile = Vec::new();
    for pair in raw.split('&') {
        let Some((key, value)) = pair.split_once('=') else {
            return concealed(FailedCheck::Visibility);
        };
        let Ok(key) = percent_decode(key) else {
            return concealed(FailedCheck::Visibility);
        };
        if key == "ids" {
            if ids.is_some() {
                return concealed(FailedCheck::Visibility);
            }
            let Ok(value) = percent_decode(value) else {
                return concealed(FailedCheck::Visibility);
            };
            ids = Some(value);
        } else {
            profile.push(pair);
        }
    }
    let Some(ids) = ids else {
        return concealed(FailedCheck::Visibility);
    };
    let ids = ids.split(',').collect::<Vec<_>>();
    let mut distinct = BTreeSet::new();
    if ids.is_empty()
        || ids.len() > 100
        || ids.iter().any(|id| {
            !matches!(Uuid::parse_str(id), Ok(value) if !value.is_nil() && value.to_string() == *id)
                || !distinct.insert(*id)
        })
    {
        return concealed(FailedCheck::Visibility);
    }
    let profile = (!profile.is_empty()).then(|| profile.join("&"));
    if selected_profile(profile.as_deref()).is_err() {
        return concealed(FailedCheck::Visibility);
    }
    // Bound the aggregate independently of each Proposal's configured context.
    let mut remaining = 8 * 1024 * 1024 - 64 * 1024;
    let mut items = Vec::with_capacity(ids.len());
    let mut concealed_items = Vec::new();
    for id in ids {
        let response = review_read(
            service.clone(),
            id.to_owned(),
            claims.clone(),
            profile.clone(),
            headers.clone(),
            ProposalOperation::GetReviewContext,
            ReviewAnswers::Omitted,
            ReviewMessages::Counts,
            correlation.clone(),
        )
        .await;
        match response.status() {
            StatusCode::OK => {
                let Ok(bytes) = bounded_body_to(response.into_body(), remaining).await else {
                    return unavailable();
                };
                remaining -= bytes.len();
                let Ok(context) = serde_json::from_slice::<Value>(&bytes) else {
                    return unavailable();
                };
                items.push(json!({"id":id,"status":"visible","context":context}));
            }
            StatusCode::NOT_FOUND => {
                concealed_items.push(response);
                items.push(json!({"id":id,"status":"concealed"}));
            }
            _ => return response,
        }
    }
    // The batch answers 200, so each concealed item records its own refusal.
    // They are recorded only once the batch answers, so a batch that ends with
    // another answer counts nothing the caller did not see.
    for response in &concealed_items {
        crate::correlation::record_noted_refusal(response, &correlation);
    }
    json_response(json!({"items":items}), None)
}

pub(super) async fn review_context(
    State(service): State<Arc<HttpService>>,
    Path(id): Path<String>,
    Extension(correlation): Extension<RequestCorrelation>,
    Authenticated(claims): Authenticated,
    RawQuery(raw): RawQuery,
    headers: HeaderMap,
) -> Response {
    review_read(
        service,
        id,
        claims,
        raw,
        headers,
        ProposalOperation::GetReviewContext,
        ReviewAnswers::Served,
        ReviewMessages::OnRequest,
        correlation,
    )
    .await
}

pub(super) async fn review_status(
    State(service): State<Arc<HttpService>>,
    Path(id): Path<String>,
    Extension(correlation): Extension<RequestCorrelation>,
    Authenticated(claims): Authenticated,
    RawQuery(raw): RawQuery,
    headers: HeaderMap,
) -> Response {
    review_read(
        service,
        id,
        claims,
        raw,
        headers,
        ProposalOperation::GetReviewStatus,
        ReviewAnswers::Omitted,
        ReviewMessages::Omitted,
        correlation,
    )
    .await
}

fn parse_task_context_body(
    body: &[u8],
) -> Result<ProposalTaskContextRequest, Option<RequestLocation>> {
    let value = parse_json_strict(body).map_err(|_| None)?;
    value.as_object().ok_or(None)?;
    let request = serde_path_to_error::deserialize(&value)
        .map_err(|error| task_context_deserialize_location(&value, &error))?;

    // Serde also accepts positional arrays for structs. Check nested objects
    // after decoding so unknown members retain their existing location rules.
    for key in ["expected", "policy"] {
        if !value[key].is_object() {
            return Err(RequestLocation::task_context_member(None, key));
        }
    }
    for key in ["subject", "contract"] {
        if !value["expected"][key].is_object() {
            let expected = RequestLocation::task_context_member(None, "expected");
            return Err(RequestLocation::task_context_member(expected.as_ref(), key));
        }
    }
    Ok(request)
}

fn task_context_deserialize_location(
    mut value: &Value,
    error: &serde_path_to_error::Error<serde_json::Error>,
) -> Option<RequestLocation> {
    let mut path = error.path().iter();
    let mut location = None;
    while let Some(object) = value.as_object() {
        let members = RequestLocation::task_context_members(location.as_ref());
        if members.is_empty() || object.keys().any(|key| !members.contains(&key.as_str())) {
            return location;
        }
        match path.next() {
            Some(serde_path_to_error::Segment::Map { key }) => {
                location = RequestLocation::task_context_member(location.as_ref(), key);
                value = object.get(key)?;
            }
            // Serde reports a missing member at its enclosing object.
            None => {
                let missing = members.iter().find(|&&name| !object.contains_key(name))?;
                return RequestLocation::task_context_member(location.as_ref(), missing);
            }
            Some(_) => break,
        }
    }
    location
}

pub(super) async fn task_grant_context(
    State(service): State<Arc<HttpService>>,
    Path(id): Path<String>,
    Extension(correlation): Extension<RequestCorrelation>,
    Authenticated(claims): Authenticated,
    RawQuery(raw): RawQuery,
    headers: HeaderMap,
    body: Body,
) -> Response {
    let Some(mutations) = &service.mutations else {
        return concealed(FailedCheck::Visibility);
    };
    let Ok(id) = Uuid::parse_str(&id) else {
        return concealed(FailedCheck::Visibility);
    };
    let Ok(selected) = selected_profile(raw.as_deref()) else {
        return concealed(FailedCheck::Visibility);
    };
    let operation = ProposalOperation::GetTaskGrantContext;
    let (action, authority) = match authorize_target(
        &service,
        mutations,
        id,
        &claims,
        selected.as_deref(),
        &headers,
        operation,
        HttpMethod::Post,
        &correlation,
    )
    .await
    {
        Ok(admitted) => admitted,
        Err(response) => return response,
    };
    if !single_content_type(&headers, "application/json") {
        return admitted_http_refusal(
            mutations,
            &authority,
            HttpMethod::Post,
            &correlation,
            unsupported_media_type(),
        )
        .await;
    }
    let Ok(bytes) = bounded_body_to(body, MAX_MUTATION_BODY_BYTES).await else {
        return admitted_http_refusal(
            mutations,
            &authority,
            HttpMethod::Post,
            &correlation,
            invalid_request(),
        )
        .await;
    };
    let request = match parse_task_context_body(&bytes) {
        Ok(request) => request,
        Err(location) => {
            return admitted_http_refusal(
                mutations,
                &authority,
                HttpMethod::Post,
                &correlation,
                body_refusal(location),
            )
            .await;
        }
    };
    if !request.valid()
        || request.expected.action_id != action.id
        || request.expected.subject.id != id.to_string()
    {
        return admitted_http_refusal(
            mutations,
            &authority,
            HttpMethod::Post,
            &correlation,
            concealed(FailedCheck::Visibility),
        )
        .await;
    }
    let selected_fields = request.fields.iter().cloned().collect::<BTreeSet<_>>();
    let CompiledActionExecution::Proposal { proposal } = &action.execution else {
        return concealed(FailedCheck::Operation);
    };
    let granted = proposal.permissions.iter().find(|permission| {
        permission.profile_id == authority.common.access_profile()
            && permission.party == authority.party
            && permission.operations.contains(&operation)
    });
    if !granted.is_some_and(|permission| {
        !selected_fields.is_empty()
            && selected_fields.is_subset(&permission.readable_context_fields)
    }) {
        return admitted_http_refusal(
            mutations,
            &authority,
            HttpMethod::Post,
            &correlation,
            concealed(FailedCheck::Visibility),
        )
        .await;
    }
    let Some(records) = review_record_authorities(
        &service.registry,
        action,
        &claims,
        &authority,
        operation,
        Some(&selected_fields),
        &headers,
    ) else {
        return admitted_http_refusal(
            mutations,
            &authority,
            HttpMethod::Post,
            &correlation,
            concealed(FailedCheck::Visibility),
        )
        .await;
    };
    match mutations
        .proposal_task_context_read(
            id,
            &authority,
            &records,
            &request,
            &selected_fields,
            &correlation,
        )
        .await
    {
        Ok((proposal, etag)) => {
            let mut response =
                json_response(json!({"request":request,"proposal":proposal}), Some(&etag));
            response.headers_mut().insert(
                axum::http::header::CACHE_CONTROL,
                axum::http::HeaderValue::from_static("no-store"),
            );
            response
        }
        Err(MutationError::MembershipPreconditionFailed) => concealed(FailedCheck::Membership),
        Err(MutationError::PreconditionFailed) => concealed(FailedCheck::Visibility),
        Err(error) => proposal_target_problem(error),
    }
}

/// Whether a review read may carry applicant answers. The batch inbox read
/// shows none, so it neither serves nor audits them; only the single-Proposal
/// review-context read does, and then only to a human reviewer.
#[derive(Clone, Copy, Eq, PartialEq)]
enum ReviewAnswers {
    Served,
    Omitted,
}

/// What a review read serves of the message thread, to a caller whose
/// profile holds `message`. The inbox batch serves counts and never text.
#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum ReviewMessages {
    /// The text and links, when the read asks with `include=messages`.
    OnRequest,
    Counts,
    Omitted,
}

#[allow(clippy::too_many_arguments)]
async fn review_read(
    service: Arc<HttpService>,
    id: String,
    claims: VerifiedRequestClaims,
    raw: Option<String>,
    headers: HeaderMap,
    operation: ProposalOperation,
    answers: ReviewAnswers,
    messages: ReviewMessages,
    correlation: RequestCorrelation,
) -> Response {
    let Some(mutations) = &service.mutations else {
        return concealed(FailedCheck::Visibility);
    };
    let Ok(id) = Uuid::parse_str(&id) else {
        return concealed(FailedCheck::Visibility);
    };
    let Ok((selected, included, thread)) = (if operation == ProposalOperation::GetReviewStatus {
        review_status_options(raw.as_deref())
            .map(|(selected, included)| (selected, included, false))
    } else if operation == ProposalOperation::GetReviewContext {
        review_include_options(raw.as_deref(), &["answers", "messages"]).map(
            |(selected, included)| {
                (
                    selected,
                    included.contains("answers"),
                    included.contains("messages"),
                )
            },
        )
    } else {
        selected_profile(raw.as_deref()).map(|selected| (selected, false, false))
    }) else {
        return concealed(FailedCheck::Visibility);
    };
    let (action, mut authority) = match authorize_target(
        &service,
        mutations,
        id,
        &claims,
        selected.as_deref(),
        &headers,
        operation,
        HttpMethod::Get,
        &correlation,
    )
    .await
    {
        Ok(admitted) => admitted,
        Err(response) => return response,
    };
    let thread_text = match messages {
        ReviewMessages::OnRequest if thread => Some(true),
        ReviewMessages::Counts => Some(false),
        _ => None,
    };
    if let Some(text) = thread_text {
        authority.review_messages = authorize(
            &service.registry,
            action,
            &claims,
            Some(authority.common.access_profile()),
            ProposalAuthorityOperation::Lifecycle(ProposalOperation::Message),
            Some(id),
            PartySelection::Exact(authority.party),
        )
        .map(|thread| {
            (
                Box::new(crate::mutation::for_same_request(thread, &authority)),
                text,
            )
        });
    }
    if answers == ReviewAnswers::Omitted || !included {
        authority.receives_review_answers = false;
    }
    let include_progress = included && operation == ProposalOperation::GetReviewStatus;
    let records = review_record_authorities(
        &service.registry,
        action,
        &claims,
        &authority,
        operation,
        None,
        &headers,
    );
    let Some(records) = records else {
        return admitted_http_refusal(
            mutations,
            &authority,
            HttpMethod::Get,
            &correlation,
            concealed(FailedCheck::Visibility),
        )
        .await;
    };
    match mutations
        .proposal_review_read(id, &authority, &records, include_progress, &correlation)
        .await
    {
        Ok((value, etag)) => json_response(value, etag.as_deref()),
        Err(MutationError::MembershipPreconditionFailed) => concealed(FailedCheck::Membership),
        Err(MutationError::PreconditionFailed) => concealed(FailedCheck::Visibility),
        Err(error) => proposal_target_problem(error),
    }
}

/// The complete context's ordinary Record authority is shared by JSON display
/// and document downloads. A saved link must not bypass current disclosure.
pub(crate) fn review_record_authorities(
    registry: &CompiledRegistry,
    action: &CompiledAction,
    claims: &VerifiedRequestClaims,
    authority: &ProposalAuthority,
    operation: ProposalOperation,
    selected_fields: Option<&BTreeSet<String>>,
    headers: &HeaderMap,
) -> Option<BTreeMap<String, ProposalRecordReadAuthority>> {
    let mut records = BTreeMap::new();
    if matches!(
        operation,
        ProposalOperation::GetReviewContext | ProposalOperation::GetTaskGrantContext
    ) {
        let CompiledActionExecution::Proposal { proposal } = &action.execution else {
            return None;
        };
        let Some(mapping) = &proposal.review_context else {
            return None;
        };
        for (field, source) in &mapping.fields {
            if selected_fields.is_some_and(|selected| !selected.contains(field)) {
                continue;
            }
            use crate::contract::ProposalContextValueSource;
            let target = match source {
                ProposalContextValueSource::Input { .. }
                | ProposalContextValueSource::AdditionalForm { .. }
                | ProposalContextValueSource::Additions { .. }
                | ProposalContextValueSource::Document { .. } => continue,
                ProposalContextValueSource::Record { input, .. } => {
                    let input = action
                        .inputs
                        .iter()
                        .find(|declared| declared.id == *input)?;
                    let crate::contract::FieldTypeSource::Reference { target, .. } =
                        &input.field_type
                    else {
                        return None;
                    };
                    target
                }
                ProposalContextValueSource::Changes { record_type, .. } => record_type,
            };
            let record = record_read_authority(registry, target, claims, authority, headers)?;
            records.insert(target.clone(), record);
        }
    }
    Some(records)
}

/// The caller's ordinary Record Get authority on each Record type the Action
/// may target. A plain download of a file someone else attached reads each
/// frozen target under it; a type the caller cannot read is left out, and a
/// target of that type refuses the download.
pub(crate) fn target_record_authorities(
    registry: &CompiledRegistry,
    action: &CompiledAction,
    claims: &VerifiedRequestClaims,
    authority: &ProposalAuthority,
    headers: &HeaderMap,
) -> BTreeMap<String, ProposalRecordReadAuthority> {
    action
        .target_uses
        .iter()
        .map(|target| &target.entity_id)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .filter_map(|target| {
            record_read_authority(registry, target, claims, authority, headers)
                .map(|record| (target.clone(), record))
        })
        .collect()
}

fn record_read_authority(
    registry: &CompiledRegistry,
    target: &str,
    claims: &VerifiedRequestClaims,
    authority: &ProposalAuthority,
    headers: &HeaderMap,
) -> Option<ProposalRecordReadAuthority> {
    let entity = registry.entities().get(target)?;
    let profile = entity
        .access_profiles
        .get(authority.common.access_profile())?;
    if !profile.operations.contains(&Operation::Get)
        || authorize_profile_claims(profile, claims).is_err()
    {
        return None;
    }
    let Ok(task_grant) = task_grant_binding(profile, claims) else {
        return None;
    };
    let row_boundaries = boundaries(&profile.row_boundaries, claims)?;
    let Ok(mut context) = crate::postgres::ClaimContext::for_compiled(
        registry,
        target,
        claims.principal().map(str::to_owned),
        authority.common.access_profile(),
        claims.purpose().map(str::to_owned),
        row_boundaries,
    )
    .and_then(|context| context.with_verified_issuer(claims.caller_issuer()))
    .and_then(|context| context.with_recipients(claims.recipients().clone())) else {
        return None;
    };
    if let Some(binding) = authority.common.party_binding() {
        context = context.with_party_binding(Some(binding.clone()));
        acting_for::mark_acting_for_binding(binding.party, binding.stated_actor());
    }
    if let Some(binding) = task_grant {
        let Ok(bound) = context.with_task_grant(binding) else {
            return None;
        };
        context = bound;
    }
    // A refused forwarded attribution or a missing required reason refuses
    // the read value-free, before any Record is touched.
    let mut access = AuthorizedRequestContext::new(
        claims.principal().map(str::to_owned),
        claims.purpose().map(str::to_owned),
        authority.common.access_profile().to_owned(),
        Vec::new(),
    )
    .with_audit_context(claims)
    .with_access_reason_requirement(profile.require_access_reason);
    access.bind_access_attribution(entity, headers).ok()?;
    Some(ProposalRecordReadAuthority {
        fields: profile.readable_fields.iter().cloned().collect(),
        context,
        access,
    })
}

#[derive(Debug)]
enum ProposalListRefusal {
    Ambiguous(Vec<String>),
    Profile(FailedCheck),
    Statement(ProblemCode),
}

fn proposal_list_authorities(
    registry: &CompiledRegistry,
    claims: &VerifiedRequestClaims,
    selected: Option<&str>,
    binding: Option<&PartyBinding>,
) -> Result<Vec<ProposalAuthority>, ProposalListRefusal> {
    // When no Proposal action admits the caller, the first Proposal action's
    // refusal names the check. A registry with none refuses on the profile.
    let mut first_refusal = None;
    let mut statement_refusal = None;
    let mut ambiguous_profiles = BTreeSet::new();
    let mut authorities = Vec::new();
    for action in &registry.actions().actions {
        if !matches!(action.execution, CompiledActionExecution::Proposal { .. }) {
            continue;
        }
        let resolve = |profile: Option<&str>, parties| {
            resolve_proposal_grant(
                registry,
                action,
                claims,
                profile,
                ProposalAuthorityOperation::Lifecycle(ProposalOperation::List),
                None,
                parties,
            )
        };
        match resolve(selected, PartySelection::Any) {
            Ok(mut candidate) => {
                if let Err(code) = candidate.bind(binding) {
                    statement_refusal = Some(code);
                    continue;
                }
                let authority = candidate.authority;
                // A profile's other party entry lists the Proposals it
                // governs, under its own projection.
                if let Some(party) = authority.party {
                    let other = match party {
                        ProposalParty::Owner => ProposalParty::Subject,
                        ProposalParty::Subject => ProposalParty::Owner,
                    };
                    if let Ok(sibling) = resolve(
                        Some(authority.common.access_profile()),
                        PartySelection::Exact(Some(other)),
                    )
                    .and_then(|grant| grant.into_authority(binding))
                    {
                        authorities.push(sibling);
                    }
                }
                authorities.push(authority);
            }
            Err(ProposalAdmissionError::Ambiguous(ids)) => {
                ambiguous_profiles.extend(ids);
            }
            Err(ProposalAdmissionError::Refused(check)) => {
                first_refusal.get_or_insert(check);
            }
        }
    }
    if !ambiguous_profiles.is_empty() {
        return Err(ProposalListRefusal::Ambiguous(
            ambiguous_profiles.into_iter().collect(),
        ));
    }
    if authorities.is_empty() {
        if let Some(code) = statement_refusal {
            return Err(ProposalListRefusal::Statement(code));
        }
        return Err(ProposalListRefusal::Profile(
            first_refusal.unwrap_or(FailedCheck::AccessProfile),
        ));
    }
    Ok(authorities)
}

pub(super) async fn list(
    State(service): State<Arc<HttpService>>,
    Extension(correlation): Extension<RequestCorrelation>,
    Authenticated(claims): Authenticated,
    RawQuery(raw_query): RawQuery,
    headers: HeaderMap,
) -> Response {
    let Some(mutations) = &service.mutations else {
        return concealed(FailedCheck::Visibility);
    };
    let refuse = async |selected: Option<&str>, party, response| {
        audited_proposal_route_refusal(
            &service,
            mutations,
            &claims,
            selected,
            ProposalOperation::List,
            HttpMethod::Get,
            party,
            &[],
            &correlation,
            response,
        )
        .await
    };
    acting_for::mark_acting_for_handled();
    let binding = match crate::acting_for::parse_party_binding(&headers) {
        Ok(binding) => binding,
        Err(_) => return refuse(None, None, acting_for::acting_for_invalid()).await,
    };
    let acting_for = binding.as_ref().map(|binding| binding.party);
    let selected = match proposal_admission_profile(raw_query.as_deref()) {
        Ok(selected) => selected,
        Err(()) => {
            return refuse(
                None,
                None,
                profile_not_authorized(FailedCheck::AccessProfile),
            )
            .await;
        }
    };
    let selected = selected.as_deref();
    let mut authorities =
        match proposal_list_authorities(&service.registry, &claims, selected, binding.as_ref()) {
            Ok(authorities) => authorities,
            Err(ProposalListRefusal::Ambiguous(ids)) => {
                return crate::correlation::ambiguous_access_profile_response(ids);
            }
            Err(ProposalListRefusal::Profile(check)) => {
                return refuse(selected, None, profile_not_authorized(check)).await;
            }
            Err(ProposalListRefusal::Statement(code)) => {
                return refuse(selected, acting_for, fixed_problem(code)).await;
            }
        };
    if acting_for.is_some() {
        authorities.retain(|authority| {
            crate::acting_for::check_acting_for_applicable(
                &service.registry,
                authority.acting_for_targets(),
                claims.actor_subject().is_some(),
            )
            .is_ok()
        });
        // Audit a list whose admitted grants cannot be narrowed to the named party.
        if authorities.is_empty() {
            return refuse(
                selected,
                acting_for,
                acting_for::acting_for_not_applicable(),
            )
            .await;
        }
    }
    if authorities.iter().any(|authority| {
        service
            .registry
            .actions()
            .actions
            .iter()
            .find(|action| action.id == authority.common.action_id())
            .is_some_and(|action| {
                proposal_requires_access_reason(action, authority.common.access_profile())
            })
    }) && crate::subject_access_log::access_reason(&headers).is_err()
    {
        return refuse(
            selected,
            acting_for,
            fixed_problem(ProblemCode::RequestAccessReasonRequired),
        )
        .await;
    }
    let query = match parse_proposal_list_query(raw_query.as_deref()) {
        Ok(query) => query,
        Err(QueryParseError::InvalidAt("top")) => {
            return invalid_query_at_with_detail(
                "query",
                "The Proposal list takes `limit` for its page size; `top` is not accepted.",
            );
        }
        Err(QueryParseError::Invalid) => return invalid_query_at("query"),
        Err(error) => return error.problem(),
    };
    let titles = query.include_targets.then_some(ProposalTargetRead {
        service: &service,
        headers: &headers,
        claims: &claims,
    });
    // Whether a title read can be narrowed depends on the caller's grants,
    // so this refusal is audited like the one above.
    if acting_for.is_some()
        && titles
            .as_ref()
            .is_some_and(|titles| titles.refuses_acting_for(&authorities))
    {
        return refuse(
            selected,
            acting_for,
            acting_for::acting_for_not_applicable(),
        )
        .await;
    }
    if let Some(binding) = binding {
        acting_for::mark_acting_for_binding(binding.party, binding.stated_actor());
    }
    match mutations
        .list_proposals(&authorities, &query, &claims, &correlation, titles)
        .await
    {
        Ok(value) => json_response(value, None),
        Err(error) => proposal_problem(error),
    }
}

fn proposal_admission_profile(raw: Option<&str>) -> Result<Option<String>, ()> {
    let Some(raw) = raw else { return Ok(None) };
    if raw.len() > MAX_RAW_QUERY_BYTES {
        return Err(());
    }
    let mut selected = None;
    for pair in raw.split('&') {
        let Some((name, value)) = pair.split_once('=') else {
            if percent_decode(pair).ok().as_deref() == Some("accessProfile") {
                return Err(());
            }
            continue;
        };
        let Ok(name) = percent_decode(name) else {
            continue;
        };
        if name != "accessProfile" {
            continue;
        }
        let value = percent_decode(value).map_err(|_| ())?;
        if !strict_query::valid_config_identifier(&value) || selected.replace(value).is_some() {
            return Err(());
        }
    }
    Ok(selected)
}

fn proposal_list_parameter(name: &str) -> Option<&'static str> {
    match name {
        "accessProfile" => Some("accessProfile"),
        "id" => Some("id"),
        "include" => Some("include"),
        "action" => Some("action"),
        "owner" => Some("owner"),
        "state" => Some("state"),
        "turn" => Some("turn"),
        "pendingManualApplication" => Some("pendingManualApplication"),
        "target" => Some("target"),
        "cursor" => Some("cursor"),
        "limit" => Some("limit"),
        _ => None,
    }
}

fn proposal_list_error(name: &str) -> QueryParseError {
    proposal_list_parameter(name).map_or(QueryParseError::Invalid, QueryParseError::InvalidAt)
}

fn parse_proposal_list_query(raw: Option<&str>) -> Result<ProposalListQuery, QueryParseError> {
    let mut query = ProposalListQuery {
        limit: 50,
        ..Default::default()
    };
    let Some(raw) = raw else { return Ok(query) };
    if raw.is_empty() || raw.len() > MAX_RAW_QUERY_BYTES {
        return Err(QueryParseError::Invalid);
    }
    let mut seen = BTreeSet::new();
    for pair in raw.split('&') {
        let (name, value) = pair.split_once('=').ok_or(QueryParseError::Invalid)?;
        let name = percent_decode(name).map_err(|_| QueryParseError::Invalid)?;
        if name == "top" {
            return Err(QueryParseError::InvalidAt("top"));
        }
        let value = percent_decode(value).map_err(|_| proposal_list_error(&name))?;
        if name == "id" {
            let id = Uuid::parse_str(&value).map_err(|_| QueryParseError::InvalidAt("id"))?;
            if query.ids.len() == 100 || !query.ids.insert(id) {
                return Err(QueryParseError::InvalidAt("id"));
            }
            continue;
        }
        if !seen.insert(name.clone()) {
            return Err(proposal_list_error(&name));
        }
        match name.as_str() {
            "accessProfile" => {
                if !strict_query::valid_config_identifier(&value) {
                    return Err(QueryParseError::InvalidAt("accessProfile"));
                }
            }
            "include" if value == "targets" => query.include_targets = true,
            "action" => query.action = Some(value),
            "owner" if value == "caller" => query.owner = Some(value),
            "state"
                if ["draft", "submitted", "applied", "cancelled", "rejected"]
                    .contains(&value.as_str()) =>
            {
                query.state = Some(value)
            }
            "turn" if ["party", "official", "nobody"].contains(&value.as_str()) => {
                query.turn = Some(value)
            }
            "pendingManualApplication" if value == "true" || value == "false" => {
                query.pending_manual_application = value == "true";
            }
            "target" => {
                query.target = Some(
                    Uuid::parse_str(&value).map_err(|_| QueryParseError::InvalidAt("target"))?,
                );
            }
            "cursor" => {
                query.after = Some(
                    Uuid::parse_str(&value).map_err(|_| QueryParseError::InvalidAt("cursor"))?,
                );
            }
            "limit" => {
                query.limit = value
                    .parse::<usize>()
                    .ok()
                    .filter(|limit| (1..=100).contains(limit))
                    .ok_or(QueryParseError::InvalidAt("limit"))?;
            }
            _ if proposal_list_parameter(&name).is_some() => {
                return Err(proposal_list_error(&name));
            }
            _ => return Err(QueryParseError::Invalid),
        }
    }
    if !query.ids.is_empty() && !seen.contains("limit") {
        query.limit = query.ids.len();
    }
    Ok(query)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stating_owner() -> (crate::contract::RegistryProject, VerifiedRequestClaims) {
        use crate::contract::{ActingForSource, ActorKindSource};
        use registry_platform_oidc::ActorKind;

        let mut project = crate::contract::parse_project_yaml(include_bytes!(
            "../../../../products/breg/examples/household-head/registry.yaml"
        ))
        .unwrap();
        let profile = project
            .access_profiles
            .iter_mut()
            .find(|p| p.id == "household-head")
            .unwrap();
        profile.actor_kind = Some(ActorKindSource::Service);
        profile.requester_clients = ["client".to_owned()].into();
        let marker = Some(ActingForSource {
            source_label: "applications".into(),
        });
        for grant in &mut profile.permissions.entities {
            grant.acting_for = marker.clone();
        }
        profile.permissions.actions[0].acting_for = Some(ActingForSource {
            source_label: "filing".into(),
        });
        profile.permissions.proposals[0].acting_for = marker;
        let claims = VerifiedRequestClaims::authenticated(
            "sub",
            "service",
            ["registry:households:act".to_owned()].into(),
            None,
            BTreeMap::new(),
        )
        .unwrap()
        .with_contextual_authority(
            Some(ActorKind::Service),
            Some("client".into()),
            None,
            None,
            BTreeMap::new(),
        )
        .unwrap();
        (project, claims)
    }

    fn assert_stated_audit(authority: &ProposalAuthority, label: &str) {
        let stated = authority
            .common
            .audit_context()
            .and_then(|context| context.stated.as_deref())
            .expect("admitted statement");
        assert!(stated.actor == "actor");
        assert!(stated.source_label.as_deref() == Some(label));
    }

    #[test]
    fn proposal_list_preserves_the_stated_owner_on_explicit_and_implicit_profiles() {
        let (project, claims) = stating_owner();
        let registry =
            crate::compile_project(&project, &[], crate::CompileProfile::Authoring).unwrap();
        let binding = PartyBinding::stated(Uuid::from_u128(42), "actor");
        for selected in [Some("household-head"), None] {
            for missing in [None, Some(&PartyBinding::direct(binding.party))] {
                assert!(matches!(
                    proposal_list_authorities(&registry, &claims, selected, missing),
                    Err(ProposalListRefusal::Statement(
                        ProblemCode::RequestActingForStatementRequired
                    ))
                ));
            }
            let authorities =
                proposal_list_authorities(&registry, &claims, selected, Some(&binding))
                    .expect("eligible owner can list");
            assert_eq!(authorities.len(), 1);
            let owner = &authorities[0];
            assert_eq!(owner.party, Some(ProposalParty::Owner));
            assert!(owner.common.party_binding() == Some(&binding));
            assert!(owner.common.principal() == claims.principal().unwrap());
            assert_stated_audit(owner, "applications");
            assert!(!owner.person);
        }
    }

    #[test]
    fn proposal_list_never_uses_a_statement_to_choose_a_profile() {
        use crate::contract::{ActionExecutionSource, ProposalSubjectSource};

        let (mut project, claims) = stating_owner();
        let ActionExecutionSource::Proposal { proposal } = &mut project.actions[0].execution else {
            panic!("expected Proposal action");
        };
        proposal.subject = Some(ProposalSubjectSource {
            input: "programme".into(),
            field: None,
        });
        let mut ordinary = project
            .access_profiles
            .iter()
            .find(|p| p.id == "household-head")
            .unwrap()
            .clone();
        ordinary.id = "ordinary".into();
        ordinary.actor_kind = None;
        ordinary.permissions.entities.clear();
        ordinary.permissions.actions.clear();
        ordinary.permissions.proposals[0].acting_for = None;
        let mut subject = ordinary.permissions.proposals[0].clone();
        subject.party = Some(ProposalParty::Subject);
        subject.operations = [ProposalOperation::Get, ProposalOperation::List].into();
        ordinary.permissions.proposals.push(subject);
        project
            .entities
            .iter_mut()
            .find_map(|entity| entity.membership.as_mut())
            .unwrap()
            .profiles
            .insert(ordinary.id.clone());
        project.access_profiles.push(ordinary);
        let registry =
            crate::compile_project(&project, &[], crate::CompileProfile::Authoring).unwrap();
        let binding = PartyBinding::stated(Uuid::from_u128(42), "actor");
        for request in [None, Some(&binding)] {
            assert!(matches!(
                proposal_list_authorities(&registry, &claims, None, request),
                Err(ProposalListRefusal::Ambiguous(ids)) if ids.len() == 2
            ));
            assert!(matches!(
                proposal_list_authorities(&registry, &person(), Some("household-head"), request),
                Err(ProposalListRefusal::Profile(_))
            ));
        }
        assert!(matches!(
            proposal_list_authorities(&registry, &claims, Some("ordinary"), Some(&binding)),
            Err(ProposalListRefusal::Statement(
                ProblemCode::RequestActingForStatementNotAccepted
            ))
        ));
        let direct = PartyBinding::direct(binding.party);
        let ordinary =
            proposal_list_authorities(&registry, &claims, Some("ordinary"), Some(&direct)).unwrap();
        assert_eq!(ordinary.len(), 2);
        for party in [ProposalParty::Owner, ProposalParty::Subject] {
            assert!(ordinary.iter().any(|grant| grant.party == Some(party)
                && grant.common.party_binding() == Some(&direct)
                && !grant.person));
        }
    }

    #[tokio::test]
    async fn derived_owner_get_requires_the_bound_statement_and_keeps_the_service_principal() {
        use tower::ServiceExt;

        let (project, claims) = stating_owner();
        let registry =
            crate::compile_project(&project, &[], crate::CompileProfile::Authoring).unwrap();
        let party = Uuid::from_u128(42);
        let app = Router::new()
            .route(
                "/",
                axum::routing::get(move |headers: HeaderMap| async move {
                    let get = |id, parties| {
                        authorize(
                            &registry,
                            &registry.actions().actions[0],
                            &claims,
                            Some("household-head"),
                            ProposalAuthorityOperation::Lifecycle(ProposalOperation::Get),
                            id,
                            parties,
                        )
                    };
                    let owner = PartySelection::Proposal {
                        owner: true,
                        subject: false,
                    };
                    let id = Some(Uuid::from_u128(1));
                    assert!(get(id, owner).is_none());
                    let mut start = resolve_proposal_grant(
                        &registry,
                        &registry.actions().actions[0],
                        &claims,
                        None,
                        ProposalAuthorityOperation::Start,
                        None,
                        PartySelection::Any,
                    )
                    .unwrap();
                    bind_proposal_start(
                        &registry,
                        &registry.actions().actions[0],
                        &mut start,
                        &claims,
                        &headers,
                    )
                    .unwrap();
                    assert_stated_audit(&start.authority, "filing");
                    // Discovery and Record links perform a route-wide Get check.
                    assert!(get(None, PartySelection::Any).is_none());
                    let authority = get(id, owner).expect("bound owner Get");
                    assert_stated_audit(&authority, "applications");
                    assert!(authority.common.principal() == claims.principal().unwrap());
                    assert!(
                        authority.common.party_binding() == start.authority.common.party_binding()
                    );
                    assert!(authority
                        .common
                        .party_binding()
                        .is_some_and(|binding| binding.party == party
                            && binding.stated_actor() == Some("actor")));
                    assert!(!authority.person && !authority.receives_review_answers);
                    StatusCode::OK
                }),
            )
            .layer(middleware::from_fn(acting_for::enforce_acting_for_header));
        let response = app
            .oneshot(
                axum::http::Request::get("/")
                    .header(crate::acting_for::ACTING_FOR_HEADER, party.to_string())
                    .header(ACTING_FOR_ACTOR_HEADER, "actor")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }

    fn person() -> VerifiedRequestClaims {
        VerifiedRequestClaims::authenticated_with_actor_kind(
            "sub",
            "subject-canary",
            BTreeSet::new(),
            None,
            BTreeMap::new(),
            registry_platform_oidc::ActorKind::Human,
        )
        .unwrap()
    }

    #[test]
    fn only_a_person_acting_for_themselves_passes_the_human_test() {
        assert!(acts_for_self(&person()));
        // A delegated token carries the subject's principal for someone
        // else: an agent or application acting in their name.
        let delegated = person()
            .with_contextual_authority(
                Some(registry_platform_oidc::ActorKind::Human),
                None,
                Some("delegated-actor".to_owned()),
                None,
                BTreeMap::new(),
            )
            .unwrap();
        assert!(!acts_for_self(&delegated));
        for kind in [
            registry_platform_oidc::ActorKind::Agent,
            registry_platform_oidc::ActorKind::Service,
        ] {
            let claims = person()
                .with_contextual_authority(Some(kind), None, None, None, BTreeMap::new())
                .unwrap();
            assert!(!acts_for_self(&claims), "{kind:?}");
        }
    }
}

#[cfg(test)]
mod request_location_tests {
    use super::*;
    use crate::compiler::{compile_project, CompileProfile};
    use crate::contract::parse_project_yaml;

    const PROJECT: &str = r#"
apiVersion: id.registrystack.org/formats/breg/project/v1
kind: BRegProject
project: {id: proposal-locations, version: "1", defaultLanguage: en, canonicalBaseIri: https://proposal-locations.example.test}
datasets: {test-dataset: {}}
recordTypes:
  item:
    primaryDataset: test-dataset
    route: items
    mutationMode: mutable
    classification: restricted
    fields:
      - {id: label, type: string, maximumLength: 40, required: true, classification: restricted}
actions:
  correct-label:
    execution:
      mode: proposal
      proposal:
        review: {type: none}
        application: {mode: manual}
        retention: {mode: operator-erase}
    inputs:
      - {id: target, type: reference, target: item, required: true, classification: restricted}
      - {id: value, type: string, maximumLength: 40, required: true, classification: restricted}
      - {id: change-note, type: string, maximumLength: 64, required: false, classification: internal}
    plan:
      type: fixed
      effects:
        - id: updated
          target: {fromInput: target}
          operation: patch
          set: {label: {fromInput: value}}
accessProfiles:
  clerk:
    default: true
    principalClaim: sub
    requiredScopes: [item.propose]
    requiredPurposes: [item-review]
    permissions:
      actions:
        - action: correct-label
          operations: [start]
          targets: [{recordType: item, rowBoundaries: unrestricted}]
          results: [updated]
      proposals:
        - action: correct-label
          operations: [get, edit, submit, revise, cancel, apply, rebase, retry]
          party: owner
          readableInputs: [target, value, change-note]
          targets: [{recordType: item, rowBoundaries: unrestricted}]
"#;

    fn proposal_action() -> CompiledAction {
        let project = parse_project_yaml(PROJECT.as_bytes()).expect("valid proposal test project");
        let registry = compile_project(&project, &[], CompileProfile::Authoring)
            .expect("compiled test project");
        registry.actions().actions[0].clone()
    }

    #[test]
    fn start_and_input_transitions_locate_fixed_and_declared_input_faults() {
        let action = proposal_action();
        let overlong = format!(r#"{{"input":{{"value":"{}"}}}}"#, "v".repeat(41));

        let valid_start = parse_start_body(
            &action,
            br#"{"input":{"value":"New label","changeNote":"Fixed typo"}}"#,
        )
        .expect("valid start body");
        assert_eq!(valid_start.get("value"), Some(&json!("New label")));
        assert_eq!(valid_start.get("change-note"), Some(&json!("Fixed typo")));

        let cases = [
            ("missing input", "{}", Some(RequestLocation::input())),
            (
                "input array",
                r#"{"input":["shape-array-canary"]}"#,
                Some(RequestLocation::input()),
            ),
            (
                "input string",
                r#"{"input":"shape-str-canary"}"#,
                Some(RequestLocation::input()),
            ),
            (
                "input null",
                r#"{"input":null}"#,
                Some(RequestLocation::input()),
            ),
            (
                "unknown nested key",
                r#"{"input":{"unknownNestedKeyCanary":"nested-val-canary"}}"#,
                Some(RequestLocation::input()),
            ),
            (
                "kebab logical id stays at input container",
                r#"{"input":{"change-note":"kebab-val-canary"}}"#,
                Some(RequestLocation::input()),
            ),
            (
                "invalid target reference",
                r#"{"input":{"target":"bad-uuid-canary"}}"#,
                Some(RequestLocation::action_input("target")),
            ),
            (
                "invalid value type",
                r#"{"input":{"value":["bad-value-canary"]}}"#,
                Some(RequestLocation::action_input("value")),
            ),
            (
                "overlong value",
                overlong.as_str(),
                Some(RequestLocation::action_input("value")),
            ),
            (
                "invalid camel apiName",
                r#"{"input":{"changeNote":42}}"#,
                Some(RequestLocation::action_input("changeNote")),
            ),
            ("malformed json", "{malformed-canary", None),
            ("duplicate key", r#"{"input":{},"input":{}}"#, None),
            ("non-object root", r#"["non-object-canary"]"#, None),
            (
                "unknown envelope key alone",
                r#"{"extraOnlyCanary":1}"#,
                None,
            ),
            (
                "unknown envelope key beside input",
                r#"{"input":{},"extraTopKeyCanary":1}"#,
                None,
            ),
        ];

        for (label, body, expected) in cases {
            assert_eq!(
                parse_start_body(&action, body.as_bytes()),
                Err(expected.clone()),
                "start: {label}"
            );
            for op in [ProposalOperation::Edit, ProposalOperation::Rebase] {
                assert_eq!(
                    parse_transition_body(&action, op, body.as_bytes()),
                    Err(expected.clone()),
                    "{op:?}: {label}"
                );
            }
            if label != "missing input" {
                assert_eq!(
                    parse_transition_body(&action, ProposalOperation::Revise, body.as_bytes()),
                    Err(expected),
                    "revise: {label}"
                );
            }
        }

        // Revise preserves omission of `input`.
        let omitted = parse_transition_body(&action, ProposalOperation::Revise, b"{}")
            .expect("revise allows omitted input");
        assert_eq!(omitted.input, None);

        // Submit/Cancel/Retry allow empty object and leave unknown envelope keys unlocated.
        for op in [
            ProposalOperation::Submit,
            ProposalOperation::Cancel,
            ProposalOperation::Retry,
        ] {
            assert_eq!(
                parse_transition_body(&action, op, b"{}"),
                Ok(ParsedTransitionBody {
                    input: None,
                    submission_version: None,
                    effect_digest: None,
                    reason: None,
                }),
                "{op:?}: empty object"
            );
            assert_eq!(
                parse_transition_body(&action, op, br#"{"extraKeyCanary":1}"#),
                Err(None),
                "{op:?}: extra key"
            );
        }
    }

    #[test]
    fn apply_transition_locates_members_in_order_and_accepts_mismatched_digest_string() {
        let action = proposal_action();
        let overlong_reason = json!({
            "submissionVersion": 1,
            "effectDigest": "sha256:any",
            "reason": format!("overlong-reason-canary-{}", "r".repeat(4096)),
        })
        .to_string();

        // Any JSON string effectDigest parses cleanly so downstream 412 semantics stay unchanged.
        let valid = parse_transition_body(
            &action,
            ProposalOperation::Apply,
            br#"{"submissionVersion":2,"effectDigest":"mismatched-digest-canary","reason":"Approved"}"#,
        )
        .expect("apply accepts string digest and valid reason");
        assert_eq!(valid.submission_version, Some(2));
        assert_eq!(
            valid.effect_digest.as_deref(),
            Some("mismatched-digest-canary")
        );
        assert_eq!(valid.reason.as_deref(), Some("Approved"));

        let version_loc = Some(RequestLocation::proposal_apply(
            ProposalApplyMember::SubmissionVersion,
        ));
        let digest_loc = Some(RequestLocation::proposal_apply(
            ProposalApplyMember::EffectDigest,
        ));
        let reason_loc = Some(RequestLocation::proposal_apply(ProposalApplyMember::Reason));

        let cases = [
            (
                "empty object prefers submissionVersion",
                "{}",
                version_loc.clone(),
            ),
            (
                "all invalid prefers submissionVersion",
                r#"{"submissionVersion":0,"effectDigest":123,"reason":42}"#,
                version_loc.clone(),
            ),
            (
                "missing submissionVersion",
                r#"{"effectDigest":"sha256:abc"}"#,
                version_loc.clone(),
            ),
            (
                "zero submissionVersion",
                r#"{"submissionVersion":0,"effectDigest":"sha256:abc"}"#,
                version_loc.clone(),
            ),
            (
                "string submissionVersion",
                r#"{"submissionVersion":"1","effectDigest":"sha256:abc"}"#,
                version_loc.clone(),
            ),
            (
                "null submissionVersion",
                r#"{"submissionVersion":null,"effectDigest":"sha256:abc"}"#,
                version_loc.clone(),
            ),
            (
                "overflow submissionVersion",
                r#"{"submissionVersion":4294967296,"effectDigest":"sha256:abc"}"#,
                version_loc.clone(),
            ),
            (
                "negative submissionVersion",
                r#"{"submissionVersion":-1,"effectDigest":"sha256:abc"}"#,
                version_loc,
            ),
            (
                "invalid effectDigest precedes invalid reason",
                r#"{"submissionVersion":1,"effectDigest":123,"reason":42}"#,
                digest_loc.clone(),
            ),
            (
                "missing effectDigest",
                r#"{"submissionVersion":1}"#,
                digest_loc.clone(),
            ),
            (
                "null effectDigest",
                r#"{"submissionVersion":1,"effectDigest":null}"#,
                digest_loc.clone(),
            ),
            (
                "array effectDigest",
                r#"{"submissionVersion":1,"effectDigest":["digest-canary"]}"#,
                digest_loc,
            ),
            (
                "non-string reason",
                r#"{"submissionVersion":1,"effectDigest":"sha256:abc","reason":42}"#,
                reason_loc.clone(),
            ),
            (
                "null reason",
                r#"{"submissionVersion":1,"effectDigest":"sha256:abc","reason":null}"#,
                reason_loc.clone(),
            ),
            (
                "nul-byte reason",
                r#"{"submissionVersion":1,"effectDigest":"sha256:abc","reason":"bad\u0000canary"}"#,
                reason_loc.clone(),
            ),
            ("overlong reason", overlong_reason.as_str(), reason_loc),
            ("malformed json", "{malformed-apply-canary", None),
            (
                "duplicate key",
                r#"{"submissionVersion":1,"submissionVersion":2,"effectDigest":"sha256:abc"}"#,
                None,
            ),
            ("non-object root", r#"["non-object-apply-canary"]"#, None),
            (
                "unknown envelope key alone",
                r#"{"extraApplyCanary":"extra-val"}"#,
                None,
            ),
            (
                "unknown envelope key beside valid apply members",
                r#"{"submissionVersion":1,"effectDigest":"sha256:abc","extraApplyCanary":"extra-val"}"#,
                None,
            ),
        ];

        for (label, body, expected) in cases {
            assert_eq!(
                parse_transition_body(&action, ProposalOperation::Apply, body.as_bytes()),
                Err(expected),
                "apply: {label}"
            );
        }
    }

    #[test]
    fn task_context_rejects_positional_objects_but_accepts_field_arrays() {
        let digest = format!("sha256:{}", "a".repeat(64));
        let id = Uuid::new_v4();
        let subject = json!({
            "source": "source", "subjectType": "proposal", "id": id,
            "version": "1", "digest": digest,
        });
        let contract = json!({
            "id": "urn:registry:breg:review-context:test", "revision": digest, "schemaDigest": digest,
        });
        let expected = json!({"actionId": "change", "subject": subject, "contract": contract});
        let policy = json!({"id": "review", "version": "1", "digest": digest});
        let valid = json!({
            "expected": expected, "requestId": id, "taskId": id, "taskRevision": 1,
            "policy": policy, "purpose": "review", "fields": ["name"],
        });
        let parse = |value: &Value| parse_task_context_body(&serde_json::to_vec(value).unwrap());
        assert!(parse(&valid).unwrap().valid());
        for (path, positional) in [
            ("", json!([expected, id, id, 1, policy, "review", ["name"]])),
            ("/expected", json!(["change", subject, contract])),
            (
                "/expected/subject",
                json!(["source", "proposal", id, "1", digest]),
            ),
            (
                "/expected/contract",
                json!([contract["id"], digest, digest]),
            ),
            ("/policy", json!(["review", "1", digest])),
        ] {
            let mut body = valid.clone();
            *body.pointer_mut(path).unwrap() = positional;
            let location = parse(&body).expect_err("positional object");
            assert_eq!(
                location.as_ref().map(RequestLocation::as_str),
                (!path.is_empty()).then_some(path)
            );
        }
    }

    #[tokio::test]
    async fn body_refusal_renders_located_and_unlocated_proposal_problems_without_canaries() {
        let action = proposal_action();
        let cases = [
            (
                "located input",
                parse_start_body(&action, br#"{"input":{"changeNote":42}}"#).unwrap_err(),
                Some("/input/changeNote"),
                "change-note",
            ),
            (
                "located apply member",
                parse_transition_body(&action, ProposalOperation::Apply, b"{}").unwrap_err(),
                Some("/submissionVersion"),
                "submissionVersion-canary",
            ),
            (
                "unlocated extra key",
                parse_start_body(
                    &action,
                    br#"{"input":{},"extraKeyCanary":"extra-value-canary"}"#,
                )
                .unwrap_err(),
                None,
                "extraKeyCanary",
            ),
        ];

        for (label, location, expected_path, canary) in cases {
            let response = body_refusal(location);
            assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{label}");
            let bytes = to_bytes(response.into_body(), 16 * 1024).await.unwrap();
            let problem = parse_json_strict(&bytes).unwrap();
            assert_eq!(problem["code"], "request.invalid", "{label}");
            assert_eq!(problem["detail"], "The request is invalid.", "{label}");
            assert_eq!(
                problem.get("fieldPath"),
                expected_path.map(Value::from).as_ref(),
                "{label}"
            );
            assert!(
                !problem.to_string().contains(canary),
                "{label}: problem echoed canary"
            );
        }
    }
}
