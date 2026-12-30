// SPDX-License-Identifier: Apache-2.0

//! Operator actions: replay or discard one dead-lettered content
//! verification job, erasure job, or hook delivery.
//!
//! Only a profile the item's policy lists in `recoveryProfiles` acts, and
//! under a policy the project no longer declares only one that every declared
//! policy lists there, while the version the item is about is held. A caller
//! that cannot read the item is answered as for a missing one; an
//! operator that reads it without recovery authority is refused as not
//! authorized. The request names the generation the operator read, and the
//! action is refused at any other.
//!
//! Every action writes its journal request entry, naming the operator's
//! keyed reference, the action, the item, the generation, the reason code,
//! and the operator reference when one is given, before it reads or changes
//! anything, and is refused as unavailable when that entry cannot be
//! written. Its response entry follows the commit and names the reason code
//! and operator reference again. The code is chosen from a closed list and
//! the reference is a bounded token with no whitespace, which refuses a
//! sentence but not separator-joined words or an identifier, so the journal records both in clear and
//! operators name a ticket or change with the reference, never a person. A replay runs through the dispatcher's or the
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
//! another operator acted in between. A replay or discard that committed
//! when its own dispatcher or hook delivery audit response could not be
//! written is journaled with its outcome, records the key, and is answered
//! unavailable. One whose commit the database did not confirm is journaled
//! unfinished and records no key. The key records a
//! digest of the generation, the reason code, and the operator reference, so
//! another reason code or operator reference under the key is another body.
//!
//! An erasure that finishes after an action was admitted changes no answer:
//! the item is read back, and a command repeated under its key is answered,
//! as it stands, also when its version is no longer held.

use registry_documents_core::{
    Caller, ErasureJobView, HookDeliveryView, OperatorActionRequest, ProblemCode,
    VerificationJobView, WorkState,
};
use registry_platform_authcommon::FailedCheck;
use registry_platform_hooks::delivery::DeliveryError;
use registry_platform_yaml::LocalId;
use serde::Serialize;
use serde_json::{json, Value};
use tokio_postgres::error::Severity;
use uuid::Uuid;

use super::{
    key_digest, record_key, replay, request_digest, unavailable, DocumentService, OperatorScope,
    Replay, ServiceError, Spending,
};
use crate::audit::OPERATOR_ACTION_EVENT;
use crate::erasure::ErasureStore;
use crate::hooks::HookActionFailure;
use crate::replay::{OperatorReason, ReplayError, ReplayFailure, ReplayRefusal, Replayed};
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

/// How an action's change ended, when it was not refused.
enum Change {
    /// It committed. `Some` is the problem its caller is answered with,
    /// when the change stands but its own audit response was not written.
    Committed(Option<ServiceError>),
    /// The database did not confirm whether it committed.
    Unknown(ServiceError),
}

/// What an action did, apart from what its caller is answered.
struct Acted {
    /// `repeated`, the action's own outcome, or `unfinished` when whether
    /// the change committed is unknown.
    outcome: &'static str,
    /// The generation the item stands at after the action, when known.
    generation: Option<u64>,
    /// The item as it stands, or the problem the caller is answered with
    /// although the action committed or may have.
    answer: Result<WorkView, ServiceError>,
}

impl Acted {
    /// An action whose change may or may not have committed, answered with
    /// `problem`.
    const fn unfinished(problem: ServiceError) -> Self {
        Self {
            outcome: "unfinished",
            generation: None,
            answer: Err(problem),
        }
    }

    /// The action's journal response entry: its outcome, the generation,
    /// the reason, and the problem the caller was answered with, if any.
    fn record(&self, reason: &OperatorReason) -> Value {
        let mut record = json!({
            "event": OPERATOR_ACTION_EVENT,
            "outcome": self.outcome,
        });
        if let Some(generation) = self.generation {
            record["generation"] = json!(generation);
        }
        reason.name_in(&mut record);
        if let Err(problem) = &self.answer {
            record["code"] = json!(problem.problem().code());
        }
        record
    }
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
        let mut record = json!({
            "event": OPERATOR_ACTION_EVENT,
            "actor": actor,
            "profile": caller.profile_id,
            "action": action.as_str(),
            "family": item.family(),
            "expectedGeneration": request.expected_generation,
        });
        item.name_in(&mut record);
        let reason = request.reason();
        reason.name_in(&mut record);
        let audit = self.begin(OPERATOR_ACTION_EVENT, record).await?;
        let result = self
            .act_inner(caller, scope, key, item, action, request)
            .await;
        let success = match &result {
            Ok(acted) => acted.record(&reason),
            Err(_) => Value::Null,
        };
        Self::finish(audit, OPERATOR_ACTION_EVENT, &result, success).await?;
        result.and_then(|acted| acted.answer)
    }

    /// What the action did, or the refusal of an action that changed
    /// nothing. Once the change may have committed, the answer is `Ok`
    /// whatever the caller is told, so the journal records what committed
    /// and never a refusal.
    async fn act_inner(
        &self,
        caller: &Caller,
        scope: &OperatorScope,
        key: &str,
        item: &WorkItem,
        action: OperatorAction,
        request: &OperatorActionRequest,
    ) -> Result<Acted, ServiceError> {
        let view = match self.work_view(scope, item).await {
            Ok(view) => view,
            Err(hidden) => {
                let repeated = self
                    .repeated_since_erased(caller, scope, key, item, action, request)
                    .await?;
                return repeated.ok_or(hidden);
            }
        };
        // The caller reads the item, so every later read answers it, also
        // when an erasure finishes in between.
        let scope = &scope.for_read_back();
        let recoverable = match self.document_policies().get(view.policy_id()) {
            Some(policy) => policy.recovery_profiles.contains(&caller.profile_id),
            None => self.recovers_every_policy(caller),
        };
        if !recoverable {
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
            drop(transaction);
            drop(client);
            return Ok(self.repeated(scope, item).await);
        }
        if let Some(conflict) = view.conflict(expected) {
            return Err(conflict);
        }
        let change = match (item, action) {
            (WorkItem::Verification(version_id), OperatorAction::Replay) => {
                let replayed = crate::verification::replay(
                    &self.store,
                    self.verification_store()
                        .with_replay_reason(request.reason()),
                    *version_id,
                    generation,
                )
                .await;
                self.job_replay_change(scope, item, expected, replayed)
                    .await?
            }
            (WorkItem::Erasure(version_id), OperatorAction::Replay) => {
                let erasure = ErasureStore::new(
                    self.store.clone(),
                    self.jobs.schema().to_owned(),
                    self.audit.clone(),
                )
                .with_replay_reason(request.reason());
                let replayed =
                    crate::erasure::replay(&self.store, erasure, *version_id, generation).await;
                self.job_replay_change(scope, item, expected, replayed)
                    .await?
            }
            (WorkItem::Verification(version_id), OperatorAction::Discard) => {
                let discarded = crate::verification::discard(&transaction, *version_id, generation)
                    .await
                    .map_err(|error| unavailable("verification discard", &error))?;
                if !discarded {
                    drop(transaction);
                    drop(client);
                    return Err(self.refusal_after(scope, item, expected, None).await);
                }
                Change::Committed(None)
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
                if !Self::hook_recoverable_in(&*transaction, *event_id, delivery_id).await? {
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
                match done {
                    Ok(_) => Change::Committed(None),
                    Err(failure @ HookActionFailure::Unaudited) => {
                        Change::Committed(Some(unavailable("operator action", &failure)))
                    }
                    Err(failure @ HookActionFailure::OutcomeUnknown) => {
                        Change::Unknown(unavailable("operator action", &failure))
                    }
                    Err(HookActionFailure::Refused(cause)) => {
                        return Err(self.refusal_after(scope, item, expected, Some(cause)).await);
                    }
                }
            }
        };
        // A change whose commit is unknown records no key, so a repeat
        // under it reads the item as it stands and acts again only at the
        // generation it names.
        let failed = match change {
            Change::Committed(failed) => failed,
            Change::Unknown(error) => return Ok(Acted::unfinished(error)),
        };
        // Every change but a verification discard committed on its own
        // connection above; a verification discard commits with the key.
        let committed_alone = !matches!(
            (item, action),
            (WorkItem::Verification(_), OperatorAction::Discard)
        );
        let done = |answer| Acted {
            outcome: action.outcome(),
            generation: Some(expected + 1),
            answer,
        };
        let recorded = record_key(
            &transaction,
            &key,
            &digest,
            Spending::Created(item.resource()),
            days,
        )
        .await;
        let committed = match recorded {
            Ok(()) => transaction.commit().await.map_err(|error| {
                let rolled_back = error
                    .as_db_error()
                    .is_some_and(|error| error.parsed_severity() == Some(Severity::Error));
                (unavailable("operator action commit", &error), rolled_back)
            }),
            // The key failed before the commit, so a discard rolled back
            // with it.
            Err(error) => {
                drop(transaction);
                Err((error, true))
            }
        };
        drop(client);
        match committed {
            Ok(()) => Ok(done(match failed {
                Some(problem) => Err(problem),
                None => self.work_view(scope, item).await,
            })),
            Err((error, _)) if committed_alone => Ok(done(Err(failed.unwrap_or(error)))),
            Err((error, rolled_back)) => {
                self.probe_discard(scope, item, expected, error, rolled_back)
                    .await
            }
        }
    }

    /// Whether every declared policy lists `caller` in `recoveryProfiles`,
    /// which acting on work under an undeclared policy takes.
    fn recovers_every_policy(&self, caller: &Caller) -> bool {
        self.document_policies()
            .values()
            .all(|policy| policy.recovery_profiles.contains(&caller.profile_id))
    }

    /// The answer to a command that already ran under its key: `item` as it
    /// stands now, through `scope`.
    async fn repeated(&self, scope: &OperatorScope, item: &WorkItem) -> Acted {
        let answer = self.work_view(scope, item).await;
        Acted {
            outcome: "repeated",
            generation: answer.as_ref().ok().map(WorkView::generation),
            answer,
        }
    }

    /// The answer to a command `caller` repeats under its key on an item
    /// `scope` no longer reads because its version was erased since. `None`
    /// when the command never ran, so the item is a missing one.
    async fn repeated_since_erased(
        &self,
        caller: &Caller,
        scope: &OperatorScope,
        key: &str,
        item: &WorkItem,
        action: OperatorAction,
        request: &OperatorActionRequest,
    ) -> Result<Option<Acted>, ServiceError> {
        if !scope.covers_undeclared() || !self.recovers_every_policy(caller) {
            return Ok(None);
        }
        let key = key_digest(caller, &item.operation(action), key);
        let digest = request_digest(request)?;
        let mut client = self.client().await?;
        let transaction = client
            .transaction()
            .await
            .map_err(|error| unavailable("operator action transaction", &error))?;
        self.store
            .fence(&transaction)
            .await
            .map_err(|error| unavailable("operator action package admission", &error))?;
        let ran = replay(&transaction, &key, &digest).await?;
        drop(transaction);
        drop(client);
        Ok(match ran {
            Replay::Fresh => None,
            Replay::Repeat(_) => Some(self.repeated(&scope.for_read_back(), item).await),
        })
    }

    /// What a verification discard whose commit did not succeed did. Only
    /// the job expired at the next generation shows that it committed, and
    /// only a rollback the database reported shows that it did not: a
    /// commit whose connection failed may still become visible after the
    /// read, so every other case is unfinished.
    async fn probe_discard(
        &self,
        scope: &OperatorScope,
        item: &WorkItem,
        expected: u64,
        error: ServiceError,
        rolled_back: bool,
    ) -> Result<Acted, ServiceError> {
        match self.work_view(scope, item).await {
            Ok(view) if view.state() == WorkState::Expired && view.generation() == expected + 1 => {
                Ok(Acted {
                    outcome: OperatorAction::Discard.outcome(),
                    generation: Some(expected + 1),
                    answer: Err(error),
                })
            }
            _ if rolled_back => Err(error),
            _ => Ok(Acted::unfinished(error)),
        }
    }

    /// How a job replay that returned `replayed` ended. It committed, with
    /// the problem its caller is answered with when the dispatcher's audit
    /// response was not written, or its commit is unknown, or it was refused
    /// and changed nothing.
    async fn job_replay_change(
        &self,
        scope: &OperatorScope,
        item: &WorkItem,
        expected: u64,
        replayed: Result<Replayed, ReplayError>,
    ) -> Result<Change, ServiceError> {
        match replayed {
            Ok(_) => Ok(Change::Committed(None)),
            Err(ReplayError::Failed(failure @ ReplayFailure::Unaudited { .. })) => Ok(
                Change::Committed(Some(unavailable("operator replay", &failure))),
            ),
            Err(ReplayError::Failed(failure @ ReplayFailure::OutcomeUnknown { .. })) => {
                Ok(Change::Unknown(unavailable("operator replay", &failure)))
            }
            Err(error) => Err(self.replay_refusal(scope, item, expected, error).await),
        }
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
            // An unaudited or unknown replay is told apart before this.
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
    async fn hook_recoverable_in<C: tokio_postgres::GenericClient>(
        client: &C,
        event_id: Uuid,
        delivery_id: &LocalId,
    ) -> Result<bool, ServiceError> {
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
