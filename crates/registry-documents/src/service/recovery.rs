// SPDX-License-Identifier: Apache-2.0

//! Operator actions: replay or discard one dead-lettered content
//! verification job, erasure job, or hook delivery.
//!
//! Only a profile the item's policy lists in `recoveryProfiles` acts. A
//! caller that cannot read the item is answered as for a missing one; an
//! operator that reads it without recovery authority is refused as not
//! authorized. The request names the generation the operator read, and the
//! action is refused at any other.
//!
//! Every action writes its journal request entry, naming the operator's
//! keyed reference, the action, the item, the generation, and a keyed
//! reference to the reason, before it reads or changes anything, and is
//! refused as unavailable when that entry cannot be written. Its response
//! entry follows the commit. A replay runs through the dispatcher's or the
//! shared hook delivery's generation-checked replay, which journals its own
//! change, so a job is replayed under the same refusals as the
//! `documentsctl` replay. A discard is final: a verification job is ended
//! here, in the transaction that records the idempotency key; a hook
//! delivery through the shared discard. An owed erasure is never discarded.
//!
//! The idempotency key is scoped to the caller, the action, and the item,
//! and held under a transaction lock for the whole action, so a command
//! repeated under its key answers the item as it stands and changes
//! nothing, and another body under the key is refused. A replay that
//! committed when its key could not be recorded leaves the key free, so a
//! repeat then answers `operator.generation-mismatch`, as it does when
//! another operator acted in between. The key records a
//! digest of the body with the reason replaced by its keyed reference, so
//! neither the journal nor the key keeps the reason, which may name a
//! person, other than as that reference.

use registry_documents_core::{
    Caller, ErasureJobView, HookDeliveryView, OperatorActionRequest, ProblemCode,
    VerificationJobView, WorkState,
};
use registry_platform_authcommon::FailedCheck;
use registry_platform_hooks::delivery::DeliveryError;
use registry_platform_yaml::LocalId;
use serde::Serialize;
use serde_json::{json, Value};
use uuid::Uuid;

use super::{
    key_digest, record_key, replay, request_digest, unavailable, DocumentService, OperatorScope,
    Replay, ServiceError,
};
use crate::audit::OPERATOR_ACTION_EVENT;
use crate::erasure::ErasureStore;
use crate::replay::{ReplayError, ReplayRefusal};
use crate::verification::{Graces, VerificationStore};

/// One piece of dispatched work an operator acts on.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum WorkItem {
    /// The verification job of a version, under its current verifier
    /// binding.
    Verification(Uuid),
    /// The erasure job of a version.
    Erasure(Uuid),
    /// One hook delivery of one captured event.
    Hook {
        event_id: Uuid,
        delivery_id: LocalId,
    },
}

impl WorkItem {
    const fn family(&self) -> &'static str {
        match self {
            Self::Verification(_) => "verification-job",
            Self::Erasure(_) => "erasure-job",
            Self::Hook { .. } => "hook-delivery",
        }
    }

    /// The idempotency operation of `action` on this item.
    fn operation(&self, action: OperatorAction) -> String {
        let item = match self {
            Self::Verification(version_id) | Self::Erasure(version_id) => version_id.to_string(),
            Self::Hook {
                event_id,
                delivery_id,
            } => format!("{event_id}/{delivery_id}"),
        };
        format!("operator.{}.{}:{item}", self.family(), action.as_str())
    }

    /// The id an idempotency key records as its resource.
    const fn resource(&self) -> Uuid {
        match self {
            Self::Verification(id) | Self::Erasure(id) => *id,
            Self::Hook { event_id, .. } => *event_id,
        }
    }

    /// The members that name this item in a journal entry.
    fn name_in(&self, record: &mut Value) {
        match self {
            Self::Verification(version_id) | Self::Erasure(version_id) => {
                record["versionId"] = json!(version_id.to_string());
            }
            Self::Hook {
                event_id,
                delivery_id,
            } => {
                record["eventId"] = json!(event_id.to_string());
                record["deliveryId"] = json!(delivery_id.as_str());
            }
        }
    }
}

/// What an operator does to a dead-lettered item.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OperatorAction {
    /// Return it to pending at attempt zero under the next generation.
    Replay,
    /// End it for good; its row and attempt count stay.
    Discard,
}

impl OperatorAction {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Replay => "replay",
            Self::Discard => "discard",
        }
    }

    const fn outcome(self) -> &'static str {
        match self {
            Self::Replay => "replayed",
            Self::Discard => "discarded",
        }
    }
}

/// An action's body as its idempotency key records it: the generation and
/// the keyed reference to the reason, never the reason text.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RecordedAction<'a> {
    expected_generation: u64,
    reason_reference: &'a str,
}

/// An item as an operator reads it after acting on it.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(untagged)]
pub enum WorkView {
    Verification(VerificationJobView),
    Erasure(ErasureJobView),
    Hook(HookDeliveryView),
}

impl WorkView {
    fn policy_id(&self) -> &LocalId {
        match self {
            Self::Verification(view) => &view.policy_id,
            Self::Erasure(view) => &view.policy_id,
            Self::Hook(view) => &view.policy_id,
        }
    }

    const fn state(&self) -> WorkState {
        match self {
            Self::Verification(view) => view.state,
            Self::Erasure(view) => view.state,
            Self::Hook(view) => view.state,
        }
    }

    const fn generation(&self) -> u64 {
        match self {
            Self::Verification(view) => view.generation,
            Self::Erasure(view) => view.generation,
            Self::Hook(view) => view.generation,
        }
    }

    /// Why an action at `expected` cannot apply to this item as it stands:
    /// another generation first, so a lost race always names the winner's,
    /// then a state other than dead-lettered.
    fn conflict(&self, expected: u64) -> Option<ServiceError> {
        if self.generation() != expected {
            Some(ServiceError::GenerationMismatch {
                current: self.generation(),
            })
        } else if self.state() != WorkState::DeadLettered {
            Some(ProblemCode::OperatorNotDeadLettered.into())
        } else {
            None
        }
    }
}

impl DocumentService {
    /// Act on `item` for `caller`, under the idempotency key `key`, and
    /// answer the item as it stands after.
    pub async fn act(
        &self,
        caller: &Caller,
        scope: &OperatorScope,
        key: &str,
        item: &WorkItem,
        action: OperatorAction,
        request: &OperatorActionRequest,
    ) -> Result<WorkView, ServiceError> {
        let actor = self.actor_reference(caller)?;
        let reason = self
            .audit
            .reason_reference(&request.reason)
            .map_err(|error| unavailable("audit reason reference", &error))?;
        let mut record = json!({
            "event": OPERATOR_ACTION_EVENT,
            "actor": actor,
            "profile": caller.profile_id,
            "action": action.as_str(),
            "family": item.family(),
            "expectedGeneration": request.expected_generation,
            "reasonReference": reason,
        });
        item.name_in(&mut record);
        let audit = self.begin(OPERATOR_ACTION_EVENT, record).await?;
        let recorded = RecordedAction {
            expected_generation: request.expected_generation,
            reason_reference: &reason,
        };
        let result = self
            .act_inner(caller, scope, key, item, action, &recorded)
            .await;
        let success = match &result {
            Ok((view, repeated)) => json!({
                "event": OPERATOR_ACTION_EVENT,
                "outcome": if *repeated { "repeated" } else { action.outcome() },
                "generation": view.generation(),
            }),
            Err(_) => Value::Null,
        };
        Self::finish(audit, OPERATOR_ACTION_EVENT, &result, success).await?;
        result.map(|(view, _)| view)
    }

    /// The item and whether the command was a repeat under its key.
    async fn act_inner(
        &self,
        caller: &Caller,
        scope: &OperatorScope,
        key: &str,
        item: &WorkItem,
        action: OperatorAction,
        request: &RecordedAction<'_>,
    ) -> Result<(WorkView, bool), ServiceError> {
        let view = self.work_view(scope, item).await?;
        let policy = self
            .policy(view.policy_id().as_str())
            .ok_or_else(|| ServiceError::concealed(FailedCheck::Visibility))?;
        if !policy.recovery_profiles.contains(&caller.profile_id) {
            // The caller reads the item, so hiding it would be inconsistent.
            return Err(ServiceError::not_authorized(FailedCheck::Operation));
        }
        if matches!(
            (item, action),
            (WorkItem::Erasure(_), OperatorAction::Discard)
        ) {
            return Err(ProblemCode::OperatorErasureDiscardRefused.into());
        }
        let days = i32::try_from(self.settings.idempotency_days)
            .map_err(|error| unavailable("idempotency retention", &error))?;
        let key = key_digest(caller, &item.operation(action), key);
        let digest = request_digest(request)?;
        let expected = request.expected_generation;
        let generation = i64::try_from(expected).map_err(|_| ProblemCode::RequestUnprocessable)?;
        let mut client = self.client().await?;
        let transaction = client
            .transaction()
            .await
            .map_err(|error| unavailable("operator action transaction", &error))?;
        self.store
            .fence(&transaction)
            .await
            .map_err(|error| unavailable("operator action package admission", &error))?;
        if let Replay::Repeat(_) = replay(&transaction, &key, &digest).await? {
            return Ok((self.work_view(scope, item).await?, true));
        }
        if let Some(conflict) = view.conflict(expected) {
            return Err(conflict);
        }
        match (item, action) {
            (WorkItem::Verification(version_id), OperatorAction::Replay) => {
                let replayed = crate::verification::replay(
                    &self.store,
                    self.verification_store(),
                    *version_id,
                    generation,
                )
                .await;
                if let Err(error) = replayed {
                    return Err(self.replay_refusal(scope, item, expected, error).await);
                }
            }
            (WorkItem::Erasure(version_id), OperatorAction::Replay) => {
                let erasure = ErasureStore::new(
                    self.store.clone(),
                    self.jobs.schema().to_owned(),
                    self.audit.clone(),
                );
                let replayed =
                    crate::erasure::replay(&self.store, erasure, *version_id, generation).await;
                if let Err(error) = replayed {
                    return Err(self.replay_refusal(scope, item, expected, error).await);
                }
            }
            (WorkItem::Verification(version_id), OperatorAction::Discard) => {
                let discarded = crate::verification::discard(&transaction, *version_id, generation)
                    .await
                    .map_err(|error| unavailable("verification discard", &error))?;
                if !discarded {
                    return Err(self.refusal_after(scope, item, expected, None).await);
                }
            }
            (WorkItem::Erasure(_), OperatorAction::Discard) => {
                return Err(ProblemCode::OperatorErasureDiscardRefused.into());
            }
            (
                WorkItem::Hook {
                    event_id,
                    delivery_id,
                },
                action,
            ) => {
                if !self.hook_recoverable(*event_id, delivery_id).await? {
                    return Err(ProblemCode::OperatorNotRecoverable.into());
                }
                let deliveries = self
                    .hooks
                    .delivery_service(self.store.clone(), self.audit.clone());
                let done = match action {
                    OperatorAction::Replay => {
                        deliveries
                            .replay(*event_id, delivery_id.as_str(), generation)
                            .await
                    }
                    OperatorAction::Discard => {
                        deliveries
                            .discard(*event_id, delivery_id.as_str(), generation)
                            .await
                    }
                };
                if let Err(error) = done {
                    return Err(self.refusal_after(scope, item, expected, Some(error)).await);
                }
            }
        }
        record_key(&transaction, &key, &digest, item.resource(), days).await?;
        transaction
            .commit()
            .await
            .map_err(|error| unavailable("operator action commit", &error))?;
        Ok((self.work_view(scope, item).await?, false))
    }

    /// `item` as `scope` reads it, or the not-found every hidden item
    /// answers.
    async fn work_view(
        &self,
        scope: &OperatorScope,
        item: &WorkItem,
    ) -> Result<WorkView, ServiceError> {
        Ok(match item {
            WorkItem::Verification(version_id) => {
                WorkView::Verification(self.verification_job(scope, *version_id).await?)
            }
            WorkItem::Erasure(version_id) => {
                WorkView::Erasure(self.erasure_job(scope, *version_id).await?)
            }
            WorkItem::Hook {
                event_id,
                delivery_id,
            } => WorkView::Hook(
                self.hook_delivery(scope, *event_id, delivery_id.clone())
                    .await?,
            ),
        })
    }

    /// The verification job store a replay runs through, journaling to
    /// this service's audit destination.
    fn verification_store(&self) -> VerificationStore {
        VerificationStore::new(
            self.store.clone(),
            self.jobs.schema().to_owned(),
            self.audit.clone(),
            Graces::of(&self.project),
            self.hooks.clone(),
        )
    }

    /// The answer to a job replay that was refused or did not finish.
    async fn replay_refusal(
        &self,
        scope: &OperatorScope,
        item: &WorkItem,
        expected: u64,
        error: ReplayError,
    ) -> ServiceError {
        match error {
            ReplayError::Refused(ReplayRefusal::RemovalRequested { .. }) => {
                ProblemCode::OperatorNotRecoverable.into()
            }
            ReplayError::Refused(ReplayRefusal::NotFound) => {
                ServiceError::concealed(FailedCheck::Visibility)
            }
            ReplayError::Refused(
                ReplayRefusal::NotDeadLettered { .. }
                | ReplayRefusal::StaleGeneration { .. }
                | ReplayRefusal::Changed,
            ) => self.refusal_after(scope, item, expected, None).await,
            ReplayError::Failed(failure) => unavailable("operator replay", &failure),
            ReplayError::Store(error) => unavailable("operator replay", &error),
            ReplayError::Dispatch(error) => unavailable("operator replay", &error),
        }
    }

    /// The answer to an action that changed nothing, read from the item as
    /// it stands now: another generation or state when someone else moved
    /// it, and an outage when it is still as the request named it. The
    /// outage is logged with `cause`, the value-free refusal of a hook
    /// action when it gave one.
    async fn refusal_after(
        &self,
        scope: &OperatorScope,
        item: &WorkItem,
        expected: u64,
        cause: Option<DeliveryError>,
    ) -> ServiceError {
        match self.work_view(scope, item).await {
            Ok(view) => view.conflict(expected).unwrap_or_else(|| match cause {
                Some(cause) => unavailable(
                    "operator action",
                    &format!("the item is unchanged but the action did not complete: {cause}"),
                ),
                None => unavailable(
                    "operator action",
                    &"the item is unchanged but the action did not complete",
                ),
            }),
            Err(error) => error,
        }
    }

    /// Whether a hook delivery can still be replayed or discarded: it was
    /// captured for operator replay and its payload is still held.
    async fn hook_recoverable(
        &self,
        event_id: Uuid,
        delivery_id: &LocalId,
    ) -> Result<bool, ServiceError> {
        let client = self.client().await?;
        let row = client
            .query_opt(
                "SELECT delivery.operator_replay
                        AND outbox.payload IS NOT NULL
                        AND outbox.payload_expires_at > now()
                   FROM registry_webhook_deliveries AS delivery
                   JOIN registry_outbox AS outbox ON outbox.event_id = delivery.event_id
                  WHERE delivery.event_id = $1 AND delivery.compiled_delivery_id = $2",
                &[&event_id, &delivery_id.as_str()],
            )
            .await
            .map_err(|error| unavailable("hook delivery read", &error))?;
        match row {
            Some(row) => row
                .try_get(0)
                .map_err(|error| unavailable("hook delivery decode", &error)),
            None => Err(ServiceError::concealed(FailedCheck::Visibility)),
        }
    }
}
