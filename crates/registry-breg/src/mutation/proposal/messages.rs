// SPDX-License-Identifier: Apache-2.0
//! The Proposal message thread: the write inside the Proposal transaction and
//! the `messages` member each caller's Message admission may read.
use super::*;
use crate::proposal_messages::{self, NewMessage, Side};

impl MutationTransaction {
    /// The no-Get reviewer receives an exact review response from the same
    /// transaction as the write. Replay rechecks current disclosure before
    /// returning the held bytes.
    pub(super) async fn message_review_receipt(
        &self,
        tx: &Transaction<'_>,
        registry: &CompiledRegistry,
        action: &CompiledAction,
        document: &ProposalDocument,
        input: &ProposalMutationInput<'_>,
    ) -> Result<Option<Value>, MutationError> {
        let claims = input.claims.ok_or(MutationError::InvalidRequest)?;
        let admit = |operation| {
            crate::api::proposals::authorize(
                registry,
                action,
                claims,
                Some(input.authority.common.access_profile()),
                ProposalAuthorityOperation::Lifecycle(operation),
                Some(document.proposal_id),
                self.party_selection(document, input.authority),
            )
        };
        if admit(ProposalOperation::Get).is_some() {
            return Ok(None);
        }
        let Some(mut review) = admit(ProposalOperation::GetReviewContext) else {
            return Ok(None);
        };
        review.receives_review_answers = false;
        review.review_messages = Some((Box::new(input.authority.clone()), true));
        self.authorize_proposal_review_read(tx, registry, document, &review)
            .await?;
        let records = crate::api::proposals::review_record_authorities(
            registry,
            action,
            claims,
            &review,
            ProposalOperation::GetReviewContext,
            None,
        )
        .ok_or(MutationError::PreconditionFailed)?;
        self.proposal_review_value(tx, registry, document, &review, &records, None, None)
            .await
            .map(Some)
    }

    /// Append one message under the Proposal's state row lock. The thread
    /// opens at the first Submit and closes when the Proposal ends; a package
    /// block leaves it open.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn commit_message(
        &self,
        tx: &Transaction<'_>,
        action: &CompiledAction,
        document: &ProposalDocument,
        workflow: &crate::proposal_workflow::ProposalWorkflow,
        authority: &ProposalAuthority,
        actor: &str,
        text: &str,
    ) -> Result<Uuid, MutationError> {
        let thread = thread_of(action).ok_or(MutationError::PreconditionFailed)?;
        if !matches!(
            workflow.state(),
            ProposalState::Draft | ProposalState::Submitted
        ) || !proposal_messages::opened(tx, &document.action_id, document.proposal_id).await?
        {
            return Err(MutationError::PreconditionFailed);
        }
        proposal_messages::append(
            tx,
            NewMessage {
                action_id: &document.action_id,
                proposal_id: document.proposal_id,
                submission_version: document.header.submission_version,
                side: Side::of(authority.party),
                party_role: authority.party,
                sent_by: actor,
                text,
                maximum_count: thread.maximum_count,
            },
        )
        .await
    }

    /// Move the caller's side of the thread forward through `through`, under
    /// the Proposal's state row lock. A move advances an open Proposal's
    /// revision, so the turn and every ETag follow; it emits no event.
    pub(crate) async fn record_messages_read(
        &self,
        tx: &Transaction<'_>,
        document: &ProposalDocument,
        authority: &ProposalAuthority,
        through: Uuid,
    ) -> Result<bool, MutationError> {
        let moved = proposal_messages::mark_read(
            tx,
            &document.action_id,
            document.proposal_id,
            Side::of(authority.party),
            through,
        )
        .await?;
        if moved && matches!(document.header.state.as_str(), "draft" | "submitted") {
            let workflow =
                proposal_store::load(tx, &document.action_id, document.proposal_id, false).await?;
            let previous = i64::try_from(workflow.workflow_revision().get())
                .map_err(|_| MutationError::Unavailable)?;
            let actor = self.proposal_actor_of(&authority.common)?;
            let workflow = workflow
                .record_message(transition_context(&actor)?)
                .map_err(workflow_error)?
                .into_workflow();
            proposal_store::save(
                tx,
                &document.action_id,
                document.proposal_id,
                previous,
                &workflow,
            )
            .await?;
        }
        Ok(moved)
    }

    /// The `messages` member for a caller admitted to `message` on this
    /// Proposal. With `items` it carries the newest messages and the thread's
    /// links; without, only the counts a list or an inbox shows. Only a person
    /// acting for themselves reads the thread.
    pub(crate) async fn proposal_messages_member(
        &self,
        tx: &Transaction<'_>,
        action: &CompiledAction,
        document: &ProposalDocument,
        authority: &ProposalAuthority,
        items: bool,
    ) -> Result<Option<Value>, MutationError> {
        let Some(thread) = thread_of(action) else {
            return Ok(None);
        };
        if !authority.receives_review_answers {
            return Ok(None);
        }
        let side = Side::of(authority.party);
        let summary =
            proposal_messages::summary(tx, &document.action_id, document.proposal_id, side).await?;
        let mut member = summary.to_json();
        if !items {
            return Ok(Some(member));
        }
        let reader = self.proposal_actor_of(&authority.common)?;
        member["items"] = Value::Array(
            proposal_messages::page(
                tx,
                &document.action_id,
                document.proposal_id,
                None,
                proposal_messages::DOCUMENT_ITEMS,
                &reader,
            )
            .await?
            .into_iter()
            .map(|(_, item)| item)
            .collect(),
        );
        let refusal = match document.header.state.as_str() {
            "applied" => Some(LinkRefusal::AlreadyApplied),
            "rejected" => Some(LinkRefusal::ReviewRejected),
            "cancelled" => Some(LinkRefusal::WrongState),
            _ if !proposal_messages::opened(tx, &document.action_id, document.proposal_id)
                .await? =>
            {
                Some(LinkRefusal::WrongState)
            }
            _ if summary.count >= i64::from(thread.maximum_count) => {
                Some(LinkRefusal::LimitReached)
            }
            _ => None,
        };
        let revision = document.header.workflow_revision as u64;
        let path = format!("/v1/proposals/{}/messages", document.proposal_id);
        let profile = authority.common.access_profile();
        member["links"] = json!({
            "message":{"method":"POST","path":path,"accessProfile":profile,"operation":"message",
                "ifMatch":self.proposal_etag(document, authority)?,
                "availability":ProposalAvailability::new(revision, refusal)},
            "markRead":{"method":"POST","path":format!("{path}/read"),"accessProfile":profile,"operation":"message",
                "availability":ProposalAvailability::new(revision, None)},
            "list":{"method":"GET","path":path,"accessProfile":profile,"operation":"message",
                "availability":ProposalAvailability::new(revision, None)},
        });
        Ok(Some(member))
    }

    /// The `messages` member of a Proposal document, when the caller's
    /// profile holds `message` on it.
    pub(super) async fn public_messages(
        &self,
        tx: &Transaction<'_>,
        registry: &CompiledRegistry,
        action: &CompiledAction,
        document: &ProposalDocument,
        claims: &crate::api::VerifiedRequestClaims,
        current: &ProposalAuthority,
    ) -> Result<Option<Value>, MutationError> {
        if thread_of(action).is_none() {
            return Ok(None);
        }
        let Some(authority) = crate::api::proposals::authorize(
            registry,
            action,
            claims,
            Some(current.common.access_profile()),
            ProposalAuthorityOperation::Lifecycle(ProposalOperation::Message),
            Some(document.proposal_id),
            self.party_selection(document, current),
        ) else {
            return Ok(None);
        };
        if !link_readable(
            self.check_proposal_document(tx, registry, document, &authority, false)
                .await,
        )? {
            return Ok(None);
        }
        let items =
            current.operation != ProposalAuthorityOperation::Lifecycle(ProposalOperation::List);
        self.proposal_messages_member(tx, action, document, &authority, items)
            .await
    }
}

/// The thread an Action declares, if any.
pub(crate) fn thread_of(action: &CompiledAction) -> Option<crate::model::CompiledProposalMessages> {
    match &action.execution {
        CompiledActionExecution::Proposal { proposal } => proposal.messages,
        CompiledActionExecution::Immediate => None,
    }
}
