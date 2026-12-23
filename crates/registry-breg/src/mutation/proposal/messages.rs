// SPDX-License-Identifier: Apache-2.0
//! The Proposal message thread: the write inside the Proposal transaction and
//! the `messages` member each caller's Message admission may read.
use super::*;
use crate::contract::ProposalContextValueSource;
use crate::idempotency::StoredMutationResult;
use crate::postgres::GuardedTransaction;
use crate::proposal_messages::{self, NewMessage, Side};

impl MutationTransaction {
    pub(super) async fn replay_proposal_disclosure(
        &self,
        guarded: &mut GuardedTransaction<'_>,
        registry: &CompiledRegistry,
        action: &CompiledAction,
        document: &ProposalDocument,
        input: &ProposalMutationInput<'_>,
        stored: &StoredMutationResult,
    ) -> Result<ProposalReadDisclosure, MutationError> {
        let StoredResultMetadata::Proposal { thread_side, .. } = &stored.metadata else {
            return Err(MutationError::Unavailable);
        };
        let held: Value = serde_json::from_slice(stored.response.body())
            .map_err(|_| MutationError::Unavailable)?;
        let disclosure = ProposalReadDisclosure::for_value(&held);
        if input.message.is_some() {
            check_receipt_side(*thread_side, Side::of(input.authority.party))?;
            self.authorize_message_receipt(guarded, registry, action, document, input, &held)
                .await?;
        } else if let Some(path) = receipt_thread_items_path(&held) {
            let claims = input.claims.ok_or(MutationError::IdempotencyConflict)?;
            let authority = self
                .public_message_authority(
                    guarded,
                    registry,
                    action,
                    document,
                    claims,
                    input.authority,
                )
                .await?
                .ok_or(MutationError::IdempotencyConflict)?;
            check_receipt_side(*thread_side, Side::of(authority.party))?;
            self.check_message_receipt_items(
                guarded.transaction(),
                document,
                &authority,
                &held,
                path,
            )
            .await?;
        }
        Ok(disclosure)
    }

    /// The no-Get reviewer receives an exact review response from the same
    /// transaction as the write. Replay rechecks current disclosure before
    /// returning the held bytes.
    pub(super) async fn message_review_receipt(
        &self,
        guarded: &mut GuardedTransaction<'_>,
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
            .map(|authority| super::for_same_request(authority, input.authority))
        };
        if admit(ProposalOperation::Get).is_some() {
            return Ok(None);
        }
        let Some(mut review) = admit(ProposalOperation::GetReviewContext) else {
            return Ok(None);
        };
        // Between review rounds, or after the Action changed, no review
        // context is readable: the reviewer is answered with the thread.
        if !review_context_readable(guarded.transaction(), registry, action, document).await? {
            return self
                .proposal_messages_member(
                    guarded.transaction(),
                    action,
                    document,
                    input.authority,
                    true,
                )
                .await;
        }
        review.receives_review_answers = false;
        review.review_messages = Some((Box::new(input.authority.clone()), true));
        self.authorize_proposal_review_read(guarded, registry, document, &review)
            .await?;
        let no_headers = axum::http::HeaderMap::new();
        let records = crate::api::proposals::review_record_authorities(
            registry,
            action,
            claims,
            &review,
            ProposalOperation::GetReviewContext,
            None,
            input.access_headers.unwrap_or(&no_headers),
        )
        .ok_or(MutationError::PreconditionFailed)?;
        self.proposal_review_value(
            guarded,
            registry,
            document,
            &review,
            &records,
            None,
            None,
            input.correlation,
        )
        .await
        .map(Some)
    }

    async fn authorize_message_receipt(
        &self,
        guarded: &mut GuardedTransaction<'_>,
        registry: &CompiledRegistry,
        action: &CompiledAction,
        document: &ProposalDocument,
        input: &ProposalMutationInput<'_>,
        held: &Value,
    ) -> Result<(), MutationError> {
        let shape = message_receipt_shape(held).ok_or(MutationError::IdempotencyConflict)?;
        // The exact key binding has already matched the selected profile.
        // Reuse its current read path for the shape of the held response.
        let current = if shape == MessageReceiptShape::Thread {
            // Message authority still covers the thread when a review resumes.
            self.proposal_messages_member(
                guarded.transaction(),
                action,
                document,
                input.authority,
                true,
            )
            .await?
        } else {
            match self
                .message_review_receipt(guarded, registry, action, document, input)
                .await?
            {
                Some(review_or_thread) => Some(review_or_thread),
                None if shape == MessageReceiptShape::Proposal => Some(
                    self.proposal_public_value(
                        guarded,
                        registry,
                        document,
                        input.claims,
                        input.authority,
                        input.correlation.request_instant(),
                    )
                    .await?,
                ),
                None => None,
            }
        };
        let tx = guarded.transaction();
        let current = current.ok_or(MutationError::IdempotencyConflict)?;
        let context_fields = match &action.execution {
            CompiledActionExecution::Proposal { proposal } => proposal
                .review_context
                .as_ref()
                .map(|context| &context.fields),
            CompiledActionExecution::Immediate => None,
        };
        if !message_receipt_projection_allows(held, &current, context_fields) {
            return Err(MutationError::IdempotencyConflict);
        }
        if shape == MessageReceiptShape::Proposal {
            self.check_message_receipt_ask_binding(tx, registry, document, held)
                .await?;
        }
        let path = receipt_thread_items_path(held).ok_or(MutationError::IdempotencyConflict)?;
        if !current.pointer(path).is_some_and(Value::is_array) {
            return Err(MutationError::IdempotencyConflict);
        }
        self.check_message_receipt_items(tx, document, input.authority, held, path)
            .await
    }

    async fn check_message_receipt_items(
        &self,
        tx: &Transaction<'_>,
        document: &ProposalDocument,
        authority: &ProposalAuthority,
        held: &Value,
        path: &str,
    ) -> Result<(), MutationError> {
        if !authority.receives_review_answers {
            return Err(MutationError::IdempotencyConflict);
        }
        let held_items = held
            .pointer(path)
            .and_then(Value::as_array)
            .filter(|items| items.len() <= proposal_messages::DOCUMENT_ITEMS as usize)
            .ok_or(MutationError::IdempotencyConflict)?;
        if held_items.is_empty() {
            return Ok(());
        }
        // A held page can outlive the newest-items window. Check its exact
        // items against the live thread, including items whose detail was erased.
        let reader = self.proposal_actor_of(&authority.common)?;
        if proposal_messages::receipt_items_match(
            tx,
            &document.action_id,
            document.proposal_id,
            held_items,
            &reader,
        )
        .await?
        {
            Ok(())
        } else {
            Err(MutationError::IdempotencyConflict)
        }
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
        if thread_of(action).is_none() {
            return Ok(None);
        }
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
        member["links"] = self
            .proposal_message_links(tx, action, document, authority)
            .await?;
        Ok(Some(member))
    }

    /// The thread alone, for a caller answered without a Proposal document
    /// while no review context is readable; `None` when one is.
    pub(crate) async fn proposal_thread_view(
        &self,
        tx: &Transaction<'_>,
        registry: &CompiledRegistry,
        action: &CompiledAction,
        document: &ProposalDocument,
        authority: &ProposalAuthority,
    ) -> Result<Option<Value>, MutationError> {
        if review_context_readable(tx, registry, action, document).await? {
            return Ok(None);
        }
        self.proposal_messages_member(tx, action, document, authority, true)
            .await
    }

    /// The thread's message, mark-read and list links for this caller, with
    /// the write's condition and availability.
    pub(crate) async fn proposal_message_links(
        &self,
        tx: &Transaction<'_>,
        action: &CompiledAction,
        document: &ProposalDocument,
        authority: &ProposalAuthority,
    ) -> Result<Value, MutationError> {
        let thread = thread_of(action).ok_or(MutationError::PreconditionFailed)?;
        let side = Side::of(authority.party);
        let refusal = match document.header.state.as_str() {
            "applied" => Some(LinkRefusal::AlreadyApplied),
            "rejected" => Some(LinkRefusal::Rejected),
            "cancelled" => Some(LinkRefusal::WrongState),
            _ if !proposal_messages::opened(tx, &document.action_id, document.proposal_id)
                .await? =>
            {
                Some(LinkRefusal::WrongState)
            }
            _ if proposal_messages::count(tx, &document.action_id, document.proposal_id, side)
                .await?
                >= i64::from(thread.maximum_count) =>
            {
                Some(LinkRefusal::LimitReached)
            }
            _ => None,
        };
        let revision = document.header.workflow_revision as u64;
        let path = format!("/v1/proposals/{}/messages", document.proposal_id);
        let profile = authority.common.access_profile();
        Ok(json!({
            "message":{"method":"POST","path":path,"accessProfile":profile,"operation":"message",
                "ifMatch":self.proposal_etag(document, authority)?,
                "availability":ProposalAvailability::new(revision, refusal)},
            "markRead":{"method":"POST","path":format!("{path}/read"),"accessProfile":profile,"operation":"message",
                "availability":ProposalAvailability::new(revision, None)},
            "list":{"method":"GET","path":path,"accessProfile":profile,"operation":"message",
                "availability":ProposalAvailability::new(revision, None)},
        }))
    }

    /// The `messages` member of a Proposal document, when the caller's
    /// profile holds `message` on it.
    pub(super) async fn public_messages(
        &self,
        guarded: &mut crate::postgres::GuardedTransaction<'_>,
        registry: &CompiledRegistry,
        action: &CompiledAction,
        document: &ProposalDocument,
        claims: &crate::api::VerifiedRequestClaims,
        current: &ProposalAuthority,
    ) -> Result<Option<(Value, Side)>, MutationError> {
        let Some(authority) = self
            .public_message_authority(guarded, registry, action, document, claims, current)
            .await?
        else {
            return Ok(None);
        };
        let items =
            current.operation != ProposalAuthorityOperation::Lifecycle(ProposalOperation::List);
        let value = self
            .proposal_messages_member(guarded.transaction(), action, document, &authority, items)
            .await?;
        Ok(value.map(|value| (value, Side::of(authority.party))))
    }

    async fn public_message_authority(
        &self,
        guarded: &mut crate::postgres::GuardedTransaction<'_>,
        registry: &CompiledRegistry,
        action: &CompiledAction,
        document: &ProposalDocument,
        claims: &crate::api::VerifiedRequestClaims,
        current: &ProposalAuthority,
    ) -> Result<Option<ProposalAuthority>, MutationError> {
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
        )
        .map(|authority| super::for_same_request(authority, current)) else {
            return Ok(None);
        };
        if !link_readable(
            self.check_proposal_document_guarded(guarded, registry, document, &authority, false)
                .await,
        )? {
            return Ok(None);
        }
        Ok(Some(authority))
    }
}

fn check_receipt_side(original: Option<Side>, current: Side) -> Result<(), MutationError> {
    if original == Some(current) {
        Ok(())
    } else {
        Err(MutationError::IdempotencyConflict)
    }
}

pub(super) fn hold_proposal_response(
    status: u16,
    mut value: Value,
    headers: BTreeMap<PermittedResponseHeader, Vec<u8>>,
    thread_side: Option<Side>,
) -> Result<(HeldResponse, ProposalReadDisclosure), MutationError> {
    if let Some(path) = receipt_thread_items_path(&value) {
        if thread_side.is_none() || !value.pointer(path).is_some_and(Value::is_array) {
            return Err(MutationError::Unavailable);
        }
    } else if thread_side.is_some() {
        return Err(MutationError::Unavailable);
    }
    let receipt = if message_receipt_shape(&value) == Some(MessageReceiptShape::Review) {
        if let Some(full) = HeldResponse::from_json_if_fits(status, &value, headers.clone())? {
            full
        } else {
            // A reviewer can fetch the review context independently. The
            // write's existing thread-only outcome fits the receipt limit.
            value = value
                .pointer_mut("/context/messages")
                .filter(|thread| message_receipt_shape(thread) == Some(MessageReceiptShape::Thread))
                .ok_or(MutationError::Unavailable)?
                .take();
            HeldResponse::from_json(status, &value, headers)?
        }
    } else {
        HeldResponse::from_json(status, &value, headers)?
    };
    Ok((receipt, ProposalReadDisclosure::for_value(&value)))
}

/// The thread an Action declares, if any.
pub(crate) fn thread_of(action: &CompiledAction) -> Option<crate::model::CompiledProposalMessages> {
    match &action.execution {
        CompiledActionExecution::Proposal { proposal } => proposal.messages,
        CompiledActionExecution::Immediate => None,
    }
}

/// Whether a review context can be read for this Proposal now: it has a
/// frozen submission, and neither the Action nor its review context schema has
/// changed since it was written.
pub(crate) async fn review_context_readable(
    tx: &Transaction<'_>,
    registry: &CompiledRegistry,
    action: &CompiledAction,
    document: &ProposalDocument,
) -> Result<bool, MutationError> {
    if action.definition_revision != document.current_action_revision() {
        return Ok(false);
    }
    let workflow =
        proposal_store::load(tx, &document.action_id, document.proposal_id, false).await?;
    let Some(frozen) = workflow.current_proposal() else {
        return Ok(false);
    };
    let contract = crate::compiler::review_context::compile_schema(registry, action)
        .map_err(|_| MutationError::Unavailable)?;
    Ok(super::context_schema_current(frozen, contract.as_ref()))
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum MessageReceiptShape {
    Proposal,
    Review,
    Thread,
}

fn receipt_thread_items_path(value: &Value) -> Option<&'static str> {
    if value.get("messages").is_some() {
        Some("/messages/items")
    } else if value.pointer("/context/messages").is_some() {
        Some("/context/messages/items")
    } else if message_receipt_shape(value) == Some(MessageReceiptShape::Thread) {
        Some("/items")
    } else {
        None
    }
}

fn message_receipt_shape(value: &Value) -> Option<MessageReceiptShape> {
    if let Some(context) = value.get("context") {
        context.is_object().then_some(MessageReceiptShape::Review)
    } else if value.get("id").is_some() && value.get("state").is_some() {
        Some(MessageReceiptShape::Proposal)
    } else if value.get("count").and_then(Value::as_u64).is_some()
        && value.get("items").is_some_and(Value::is_array)
    {
        Some(MessageReceiptShape::Thread)
    } else {
        None
    }
}

fn message_receipt_projection_allows(
    held: &Value,
    current: &Value,
    context_fields: Option<&BTreeMap<String, ProposalContextValueSource>>,
) -> bool {
    let Some(shape) = message_receipt_shape(held) else {
        return false;
    };
    if message_receipt_shape(current) != Some(shape) {
        return false;
    }
    match shape {
        MessageReceiptShape::Review => {
            // The context contract includes each mapped form's compiled
            // digest. The review envelope binds the frozen submission and
            // the live fields have already checked current disclosure.
            held.as_object().is_some_and(|held| {
                held.iter().all(|(name, value)| match name.as_str() {
                    "revision" | "reviewable" => true,
                    "context" => value.as_object().is_some_and(|context| {
                        context.iter().all(|(name, value)| {
                            let live = &current["context"][name];
                            match name.as_str() {
                                "messages" => live.is_object(),
                                "additionalForms" => projection_contains(value, live),
                                "fields" => context_fields.is_some_and(|sources| {
                                    review_fields_visible(value, live, sources)
                                }),
                                _ => current["context"]
                                    .get(name)
                                    .is_some_and(|live| held_json_matches(value, live)),
                            }
                        })
                    }),
                    _ => current
                        .get(name)
                        .is_some_and(|live| held_json_matches(value, live)),
                })
            })
        }
        MessageReceiptShape::Proposal => held.as_object().is_some_and(|held| {
            held.iter().all(|(name, value)| match name.as_str() {
                // Lifecycle observations and link conditions are part of
                // the original response. Using any link requires fresh admission.
                "actionRevision"
                | "submittedActionRevision"
                | "submissionVersion"
                | "revision"
                | "state"
                | "effectDigest"
                | "applicationStatus"
                | "blockedReason"
                | "status"
                | "turn"
                | "links" => true,
                "messages" => current[name].is_object(),
                "asks" => current.get(name).is_some_and(|live| {
                    public_asks_visible(value, live)
                        && held
                            .get("submissionVersion")
                            .zip(current.get("submissionVersion"))
                            .is_some_and(|(version, live)| held_json_matches(version, live))
                }),
                "additionalForms" | "attachments" | "additions" => current
                    .get(name)
                    .is_some_and(|live| public_member_contains(name, value, live)),
                _ => current
                    .get(name)
                    .is_some_and(|live| held_json_matches(value, live)),
            })
        }),
        // The current Message grant covers the whole thread. The caller
        // checks the items independently of the current page and counters.
        MessageReceiptShape::Thread => true,
    }
}

fn public_asks_visible(held: &Value, current: &Value) -> bool {
    let (Some(held), Some(current)) = (held.as_array(), current.as_array()) else {
        return false;
    };
    held.iter().all(|ask| {
        let Some(id) = ask.get("id").and_then(Value::as_str) else {
            return false;
        };
        let mut matches = current
            .iter()
            .filter(|live| live.get("id").and_then(Value::as_str) == Some(id));
        let Some(live) = matches.next() else {
            return false;
        };
        matches.next().is_none()
            && ask.as_object().is_some_and(|fields| {
                fields.iter().all(|(name, value)| {
                    matches!(name.as_str(), "state" | "links")
                        || live
                            .get(name)
                            .is_some_and(|live| held_json_matches(value, live))
                })
            })
    })
}

fn public_member_contains(name: &str, held: &Value, current: &Value) -> bool {
    let mut held = held.clone();
    let mut current = current.clone();
    for member in [&mut held, &mut current] {
        if let Some(descriptors) = member.as_object_mut() {
            for descriptor in descriptors.values_mut() {
                match name {
                    "attachments" => {
                        remove_file_observations(descriptor);
                        if let Some(value) = descriptor.get_mut("value") {
                            remove_file_observations(value);
                        }
                    }
                    "additions" => {
                        remove_file_observations(descriptor);
                        if let Some(items) =
                            descriptor.get_mut("items").and_then(Value::as_array_mut)
                        {
                            for item in items {
                                remove_file_observations(item);
                            }
                        }
                    }
                    _ => remove_link_conditions(descriptor),
                }
            }
        }
    }
    projection_contains(&held, &current)
}

fn remove_file_observations(descriptor: &mut Value) {
    // Metadata must still be visible. A held verification observation or
    // promoted link grants no access to the file when used later.
    if let Some(descriptor) = descriptor.as_object_mut() {
        descriptor.remove("verificationStatus");
        descriptor.remove("links");
    }
}

fn remove_link_conditions(descriptor: &mut Value) {
    // Visit only API link containers. Authored input can also use these keys.
    if let Some(links) = descriptor.get_mut("links").and_then(Value::as_object_mut) {
        for link in links.values_mut().filter_map(Value::as_object_mut) {
            link.remove("ifMatch");
            link.remove("availability");
        }
    }
}

fn review_fields_visible(
    held: &Value,
    current: &Value,
    sources: &BTreeMap<String, ProposalContextValueSource>,
) -> bool {
    held.as_object().is_some_and(|fields| {
        fields.iter().all(|(name, value)| {
            let Some(live) = current.get(name) else {
                return false;
            };
            match sources.get(name) {
                Some(
                    ProposalContextValueSource::AdditionalForm { .. }
                    | ProposalContextValueSource::Additions { .. },
                ) => projection_contains(value, live),
                Some(_) => held_json_matches(value, live),
                None => false,
            }
        })
    })
}

fn projection_contains(held: &Value, current: &Value) -> bool {
    match (held, current) {
        (Value::Object(held), Value::Object(current)) => held.iter().all(|(key, value)| {
            current
                .get(key)
                .is_some_and(|live| projection_contains(value, live))
        }),
        (Value::Array(held), Value::Array(current)) => {
            // A response can contain rows to which the live projection has
            // since appended. Every retained row must still appear in full.
            let mut current = current.iter();
            held.iter()
                .all(|entry| current.any(|live| held_json_matches(entry, live)))
        }
        _ => held_json_matches(held, current),
    }
}

fn held_json_matches(held: &Value, current: &Value) -> bool {
    match (held, current) {
        (Value::Object(held), Value::Object(current)) => {
            held.len() == current.len()
                && held.iter().all(|(name, value)| {
                    current
                        .get(name)
                        .is_some_and(|live| held_json_matches(value, live))
                })
        }
        (Value::Array(held), Value::Array(current)) => {
            held.len() == current.len()
                && held
                    .iter()
                    .zip(current)
                    .all(|(value, live)| held_json_matches(value, live))
        }
        (Value::Number(_), Value::Number(_)) => {
            // HeldResponse stores canonical JSON. Compare numbers in the same
            // representation as the parsed receipt, including integral floats.
            canonicalize_json(current)
                .ok()
                .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
                .is_some_and(|normalized| normalized == *held)
        }
        _ => held == current,
    }
}

#[cfg(test)]
mod receipt_tests {
    use super::*;

    #[test]
    fn message_receipt_requires_the_retained_review_projection() {
        let sources = BTreeMap::from([
            (
                "record".to_owned(),
                ProposalContextValueSource::Record {
                    input: "record".to_owned(),
                    field: "name".to_owned(),
                },
            ),
            (
                "form".to_owned(),
                ProposalContextValueSource::AdditionalForm {
                    form: "example".to_owned(),
                },
            ),
        ]);
        let held = json!({
            "id":"proposal", "actionId":"review", "actionRevision":"a1",
            "submissionVersion":1, "effectDigest":"effect-1", "revision":4,
            "reviewable":true, "subject":{"id":"proposal","version":"1"},
            "context":{
                "reference":"round-1", "contract":{"schemaDigest":"contract-1"},
                "fields":{"record":"visible", "form":[{"id":"entry", "input":{"value":7}}]},
                "messages":{"count":1,"unread":1,"items":[]}
            }
        });
        let mut current = held.clone();
        current["revision"] = json!(5);
        current["reviewable"] = json!(false);
        current["context"]["messages"]["unread"] = json!(0);
        current["context"]["fields"]["form"]
            .as_array_mut()
            .unwrap()
            .push(json!({"id":"next-entry","input":{"value":8}}));
        assert!(message_receipt_projection_allows(
            &held,
            &current,
            Some(&sources)
        ));

        assert!(!message_receipt_projection_allows(
            &held,
            &json!({"count":1,"unread":0,"items":[]}),
            Some(&sources),
        ));
        for path in [
            "/submissionVersion",
            "/subject/version",
            "/effectDigest",
            "/context/fields/form",
            "/context/fields/record",
            "/context/messages",
        ] {
            let mut narrower = current.clone();
            *narrower.pointer_mut(path).unwrap() = Value::Null;
            assert!(
                !message_receipt_projection_allows(&held, &narrower, Some(&sources)),
                "{path}"
            );
        }
        let mut successor = current.clone();
        successor["context"]["contract"]["schemaDigest"] = json!("contract-2");
        assert!(!message_receipt_projection_allows(
            &held,
            &successor,
            Some(&sources)
        ));
        current["context"]["fields"]["form"] = json!([]);
        assert!(!message_receipt_projection_allows(
            &held,
            &current,
            Some(&sources)
        ));
    }

    #[test]
    fn message_receipt_rechecks_the_proposal_disclosure_and_keeps_thread_observations() {
        let held = json!({
            "id": "proposal",
            "state": "submitted",
            "revision": 4,
            "input": {"value": 7},
            "messages": {"count": 1, "unread": 1, "items": []}
        });
        let mut current = held.clone();
        current["revision"] = json!(5);
        current["messages"]["unread"] = json!(0);
        assert!(message_receipt_projection_allows(&held, &current, None));
        current.as_object_mut().unwrap().remove("input");
        assert!(!message_receipt_projection_allows(&held, &current, None));
        assert!(message_receipt_projection_allows(
            &held["messages"],
            &current["messages"],
            None,
        ));
    }

    #[test]
    fn message_receipt_accepts_new_link_conditions_with_the_same_projection() {
        let link = |condition, revision| {
            json!({
                "method": "POST", "operation": "add", "path": "/forms/example",
                "accessProfile": "owner", "ifMatch": condition,
                "availability": ProposalAvailability::new(revision, None)
            })
        };
        let held = json!({
            "id": "proposal",
            "state": "submitted",
            "additionalForms": {
                "example": {
                    "items": [{"id": "entry", "input": {"links": {"ifMatch": "data"}}}],
                    "links": {"add": link("old", 4)},
                }
            },
            "messages": {"items": []}
        });
        let mut current = held.clone();
        current["additionalForms"]["example"]["links"]["add"] = link("current", 5);
        assert!(message_receipt_projection_allows(&held, &current, None));

        let mut changed_path = current.clone();
        changed_path["additionalForms"]["example"]["links"]["add"]["path"] = json!("/forms/other");
        assert!(!message_receipt_projection_allows(
            &held,
            &changed_path,
            None
        ));
        current["additionalForms"]["example"]["items"][0]["input"]["links"]["ifMatch"] =
            json!("different data");
        assert!(!message_receipt_projection_allows(&held, &current, None));
    }

    #[test]
    fn message_replay_requires_proof_of_the_original_thread_side() {
        for side in [Side::Party, Side::Official] {
            assert!(check_receipt_side(Some(side), side).is_ok());
            assert!(check_receipt_side(None, side).is_err());
        }
        assert!(check_receipt_side(Some(Side::Official), Side::Party).is_err());
        assert!(check_receipt_side(Some(Side::Party), Side::Official).is_err());

        let thread = json!({"count": 0, "unread": 0, "items": []});
        for value in [
            json!({"id": "proposal", "state": "draft", "messages": thread}),
            json!({"context": {"messages": thread}}),
            thread,
        ] {
            assert!(hold_proposal_response(200, value.clone(), BTreeMap::new(), None).is_err());
            assert!(hold_proposal_response(200, value, BTreeMap::new(), Some(Side::Party)).is_ok());
        }
    }

    #[test]
    fn message_receipt_matches_ask_identity_and_retained_values_through_answer_progress() {
        let question = json!({
            "id": "ask-one", "text": "Explain the date", "wants": ["answer"],
            "askedAt": "2026-01-05T00:00:00Z", "state": "open", "links": {}
        });
        let mut held = json!({
            "id": "proposal", "state": "submitted", "submissionVersion": 1,
            "asks": [question], "messages": {"items": []}
        });
        let mut current = held.clone();
        let questions = current["asks"].as_array_mut().unwrap();
        questions[0]["state"] = json!("answered");
        questions[0]["answer"] = json!({"text": "Observed date", "additions": ["file-one"],
            "formEntries": ["entry-one"], "answeredAt": "2026-01-05T00:01:00Z"});
        questions[0].as_object_mut().unwrap().remove("links");
        questions.insert(0, json!({"id": "ask-two", "text": "Confirm the address"}));
        assert!(message_receipt_projection_allows(&held, &current, None));

        let mut next_submission = current.clone();
        next_submission["submissionVersion"] = json!(2);
        assert!(!message_receipt_projection_allows(
            &held,
            &next_submission,
            None
        ));

        let mut duplicate = current.clone();
        duplicate["asks"]
            .as_array_mut()
            .unwrap()
            .push(current["asks"][1].clone());
        assert!(!message_receipt_projection_allows(&held, &duplicate, None));

        held["asks"][0]["answer"] = current["asks"][1]["answer"].clone();
        assert!(message_receipt_projection_allows(&held, &current, None));
        for (path, replacement) in [
            ("/asks/1/id", json!("ask-three")),
            ("/asks/1/text", json!("Explain the time")),
            ("/asks/1/wants", json!(["document"])),
            ("/asks/1/answer/text", json!("Different date")),
            ("/asks/1/answer/additions", json!(["file-two"])),
            ("/asks/1/answer/formEntries", json!(["entry-two"])),
            ("/asks", json!([])),
        ] {
            let mut narrower = current.clone();
            *narrower.pointer_mut(path).unwrap() = replacement;
            assert!(
                !message_receipt_projection_allows(&held, &narrower, None),
                "{path}"
            );
        }
    }

    #[test]
    fn message_receipt_retains_file_observations_only_while_metadata_is_visible() {
        let held = json!({
            "id": "proposal", "state": "submitted",
            "attachments": {"proof": {"id": "proof", "value": {
                "submissionVersion": 1, "sha256": "digest", "verificationStatus": "pending"
            }, "links": {"upload": {"method": "PATCH"}}}},
            "additions": {"support": {"id": "support", "items": [{
                "id": "file-one", "submissionVersion": 1, "sha256": "another-digest",
                "verificationStatus": "pending", "links": {}
            }], "links": {}}},
            "messages": {"items": []}
        });
        let mut current = held.clone();
        current["attachments"]["proof"]["value"]["verificationStatus"] = json!("verified");
        current["attachments"]["proof"]["links"] = json!({"download": {"method": "GET"}});
        current["additions"]["support"]["items"][0]["verificationStatus"] = json!("verified");
        current["additions"]["support"]["items"][0]["links"] =
            json!({"download": {"method": "GET"}});
        assert!(message_receipt_projection_allows(&held, &current, None));

        let mut erased = current.clone();
        erased["attachments"]["proof"]
            .as_object_mut()
            .unwrap()
            .remove("value");
        assert!(!message_receipt_projection_allows(&held, &erased, None));
        let mut replaced = current.clone();
        replaced["additions"]["support"]["items"][0]["sha256"] = json!("replacement-digest");
        assert!(!message_receipt_projection_allows(&held, &replaced, None));
        current["additions"]["support"]["items"] = json!([]);
        assert!(!message_receipt_projection_allows(&held, &current, None));
    }

    #[test]
    fn reviewer_message_receipt_bounds_the_complete_canonical_envelope() {
        let thread = json!({"count": 1, "unread": 0, "items": [], "links": {}});
        let mut review = json!({"context": {
            "fields": {"summary": "Résumé", "note": "\\n"},
            "messages": thread,
        }});
        let framing = canonicalize_json(&review).unwrap().len();
        let remaining = crate::idempotency::MAX_HELD_BODY_BYTES - framing;
        review["context"]["fields"]["note"] = json!(format!("\\n{}", "a".repeat(remaining)));
        let (held, _) =
            hold_proposal_response(200, review.clone(), BTreeMap::new(), Some(Side::Official))
                .unwrap();
        assert_eq!(held.body().len(), crate::idempotency::MAX_HELD_BODY_BYTES);
        assert_eq!(held.body(), canonicalize_json(&review).unwrap());

        review["context"]["fields"]["note"] = json!(format!("\\n{}", "a".repeat(remaining + 1)));
        let (held, _) =
            hold_proposal_response(200, review, BTreeMap::new(), Some(Side::Official)).unwrap();
        assert_eq!(held.body(), canonicalize_json(&thread).unwrap());
    }

    #[test]
    fn message_receipt_compares_numbers_as_they_appear_in_held_json() {
        let current = json!({
            "id": "proposal", "state": "submitted",
            "input": {"value": 7.0}, "messages": {"items": []}
        });
        let held = HeldResponse::from_json(200, &current, BTreeMap::new()).unwrap();
        let held: Value = serde_json::from_slice(held.body()).unwrap();
        assert!(held["input"]["value"].is_u64());
        assert!(message_receipt_projection_allows(&held, &current, None));

        let mut changed = current;
        changed["input"]["value"] = json!(7.5);
        assert!(!message_receipt_projection_allows(&held, &changed, None));
    }
}
