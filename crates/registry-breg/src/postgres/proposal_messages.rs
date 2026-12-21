// SPDX-License-Identifier: Apache-2.0

//! Reading a Proposal's message thread page by page, and one side marking
//! it read. A write is an ordinary Proposal command.
use super::*;
use crate::model::CompiledAction;
use crate::proposal_messages;
use crate::proposal_store::ProposalDocument;

impl PostgresRecordMutationService {
    /// One page of the thread, newest first. `before` is the cursor the
    /// previous page returned.
    pub(crate) async fn proposal_messages_page(
        &self,
        id: Uuid,
        authority: &ProposalAuthority,
        before: Option<i64>,
        limit: i64,
        correlation: &crate::correlation::RequestCorrelation,
    ) -> Result<Value, MutationError> {
        let method = crate::model::HttpMethod::Get;
        let _attempt = self
            .coordinator
            .begin_proposal_read_audit(authority, method, correlation)
            .await?;
        let deadline = tokio::time::Instant::now() + self.action_timeout;
        let client = self
            .admitted_proposal_read_client(authority, method, correlation, deadline)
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
            self.coordinator
                .authorize_proposal_document_guarded(
                    &mut guarded,
                    &self.registry,
                    &document,
                    authority,
                )
                .await?;
            let tx = guarded.transaction();
            let reader = self.coordinator.proposal_actor_of(&authority.common)?;
            let mut page =
                proposal_messages::page(tx, &document.action_id, id, before, limit + 1, &reader)
                    .await?;
            let more = page.len() as i64 > limit;
            page.truncate(limit as usize);
            let mut value =
                json!({"items":page.iter().map(|(_, item)| item.clone()).collect::<Vec<_>>()});
            // The page carries the thread's links, so a reader with no
            // document to start from still has the write's condition.
            value["links"] = self
                .coordinator
                .proposal_message_links(tx, self.thread_action(&document)?, &document, authority)
                .await?;
            if more {
                if let Some((position, _)) = page.last() {
                    value["nextCursor"] = json!(position.to_string());
                }
            }
            guarded
                .commit()
                .await
                .map_err(|_| MutationError::Unavailable)?;
            self.coordinator
                .finish_proposal_read_audit(
                    authority,
                    method,
                    Some(&document),
                    page.len(),
                    Some(MESSAGES_REFERENCE),
                    correlation,
                )
                .await?;
            Ok(value)
        })
        .await;
        self.finish_message_request(guard, result, authority, method, correlation)
            .await
    }

    /// Move the caller's side of the thread forward through `through`. A
    /// move advances the Proposal revision and emits no event; repeating it
    /// changes nothing. With `thread_view`, a caller answered without a
    /// Proposal document receives the thread when no review context is
    /// readable.
    pub(crate) async fn proposal_mark_messages_read(
        &self,
        id: Uuid,
        authority: &ProposalAuthority,
        through: Uuid,
        thread_view: bool,
        correlation: &crate::correlation::RequestCorrelation,
    ) -> Result<Option<Value>, MutationError> {
        let method = crate::model::HttpMethod::Post;
        let _attempt = self
            .coordinator
            .begin_proposal_read_audit(authority, method, correlation)
            .await?;
        let deadline = tokio::time::Instant::now() + self.action_timeout;
        let client = self
            .admitted_proposal_read_client(authority, method, correlation, deadline)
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
            self.coordinator
                .authorize_proposal_document_guarded(
                    &mut guarded,
                    &self.registry,
                    &document,
                    authority,
                )
                .await?;
            let tx = guarded.transaction();
            let moved = self
                .coordinator
                .record_messages_read(tx, &document, authority, through)
                .await?;
            let view = if thread_view {
                let document =
                    proposal_store::load_document(tx, id, proposal_store::DocumentLock::None)
                        .await?;
                self.coordinator
                    .proposal_thread_view(
                        tx,
                        &self.registry,
                        self.thread_action(&document)?,
                        &document,
                        authority,
                    )
                    .await?
            } else {
                None
            };
            guarded
                .commit()
                .await
                .map_err(|_| MutationError::Unavailable)?;
            self.coordinator
                .finish_proposal_read_audit(
                    authority,
                    method,
                    Some(&document),
                    usize::from(moved),
                    view.as_ref().map(|_| MESSAGES_REFERENCE),
                    correlation,
                )
                .await?;
            Ok(view)
        })
        .await;
        self.finish_message_request(guard, result, authority, method, correlation)
            .await
    }

    fn thread_action(&self, document: &ProposalDocument) -> Result<&CompiledAction, MutationError> {
        self.registry
            .actions()
            .actions
            .iter()
            .find(|action| action.id == document.action_id)
            .ok_or(MutationError::PreconditionFailed)
    }

    async fn finish_message_request<T>(
        &self,
        mut guard: QueryCancellationGuard,
        result: Result<Result<T, MutationError>, tokio::time::error::Elapsed>,
        authority: &ProposalAuthority,
        method: crate::model::HttpMethod,
        correlation: &crate::correlation::RequestCorrelation,
    ) -> Result<T, MutationError> {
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
                .record_proposal_refusal(authority, method, correlation)
                .await?;
        }
        result
    }
}

/// The audit marker of a read that served message text.
const MESSAGES_REFERENCE: &str = "proposal-messages";
