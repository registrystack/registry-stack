// SPDX-License-Identifier: Apache-2.0
//! BReg controls the legal state and the caller-specific promoted operation.
//! The returned representation must also be the exact successor of the
//! original producer. In particular, a higher revision is not a receipt.
use super::*;
use registry_breg_client::BRegProposalState as State;

pub(super) fn transition(verb: Verb, prior: State, version: u32) -> Option<(State, u32)> {
    use State::*;
    use Verb::*;
    Some(match (verb, prior) {
        (Edit | Rebase, Draft) => (Draft, version),
        (Submit, Draft) | (Add | Answer | Retry, Submitted) => (Submitted, version),
        (Message, Draft | Submitted) => (prior, version),
        (Revise | Rebase, Submitted) => (Draft, version.checked_add(1)?),
        (Cancel, Draft | Submitted) => (Cancelled, version),
        (Apply, Submitted) => (Applied, version),
        _ => return None,
    })
}

use registry_breg_client::{
    BRegProposalAskState as Ask, BRegProposalLink, BRegProposalPartyRole as Party,
};

/// Additional conditions for a single send. Neither a thread nor an ask is
/// selected by index, and a valid identifier never substitutes for a link.
pub(super) fn authorize<'a>(
    command: &proposal::Command,
    held: &Handle,
    item: &'a BRegProposal,
    values: &Value,
) -> Result<&'a BRegProposalLink> {
    let verb = command.command;
    require(
        item.id() == held.id
            && item.revision() == held.revision
            && held.revision < MAX_REVISION
            && item.submission_version() == held.version
            && item.effect_digest() == held.effect.as_ref().map(ContentDigest::as_str)
            && transition(verb, item.state(), held.version).is_some(),
    )?;
    if item.state() == State::Submitted {
        require(held.effect.is_some())?;
    }
    let link = match verb {
        Verb::Retry if item.party_role().is_some() => return Err(Error::Denied),
        Verb::Submit if item.party_role() != Some(Party::Owner) => return Err(Error::Denied),
        Verb::Apply if !wait::ready(item) => return Err(Error::Denied),
        Verb::Add => {
            let slot = item
                .addition_slot(command.slot.as_ref().ok_or(Error::Invalid)?.as_str())
                .ok_or(Error::Denied)?;
            let content_type = command
                .content_type
                .as_ref()
                .ok_or(Error::Invalid)?
                .as_str();
            let content = values["content"].as_str().ok_or(Error::Invalid)?;
            require(
                !content.is_empty()
                    && content.len() as u64 <= slot.maximum_bytes()
                    && slot.content_types().iter().any(|t| t == content_type)
                    && slot.items().len() < slot.maximum_count() as usize,
            )?;
            slot.link("add")
        }
        Verb::Answer => {
            let mut asks = item.asks().iter().filter(|a| a.state == Ask::Open);
            let ask = asks.next().ok_or(Error::Denied)?;
            require(asks.next().is_none() && ask.answer.is_none() && values["askId"] == ask.id)?;
            ask.links.get("answer")
        }
        Verb::Message => item
            .messages()
            .and_then(|thread| thread.links.get("message")),
        _ => item.link(verb.as_str()),
    }
    .ok_or(Error::Denied)?;
    if link.operation() != verb.as_str()
        || !link
            .availability()
            .is_some_and(|a| a.available && a.observed_revision == held.revision)
    {
        return Err(Error::Denied);
    }
    Ok(link)
}

/// Only an authenticated BReg command receipt may reach this check.
/// In particular, never call this with a GET after a lost response.
pub(super) fn successor(
    verb: Verb,
    original: Option<(&Handle, State)>,
    receipt: &BRegProposal,
) -> Result<()> {
    check_id(receipt.id())?;
    let Some((held, prior)) = original else {
        return require(
            verb == Verb::Start
                && receipt.revision() == 1
                && receipt.state() == State::Draft
                && receipt.submission_version() == 1
                && receipt.application().is_none()
                && receipt.effect_digest().is_none(),
        );
    };
    let (state, version) = transition(verb, prior, held.version).ok_or(Error::Invalid)?;
    require(
        receipt.id() == held.id
            && held.revision.checked_add(1) == Some(receipt.revision())
            && receipt.submission_version() == version
            && receipt.state() == state,
    )?;
    let effect = receipt.effect_digest();
    match state {
        State::Draft => require(effect.is_none() && receipt.application().is_none()),
        State::Submitted if verb == Verb::Submit => {
            ContentDigest::parse(effect.ok_or(Error::Invalid)?).map_err(crate::invalid_review)?;
            require(receipt.application().is_none())
        }
        State::Applied => {
            let app = receipt.application().ok_or(Error::Invalid)?;
            check_id(&app.application_id)?;
            require(
                app.submission_version == version
                    && Some(app.effect_digest.as_str()) == effect
                    && held.effect.as_ref().map(ContentDigest::as_str) == effect,
            )
        }
        State::Submitted | State::Cancelled => require(
            held.effect.as_ref().map(ContentDigest::as_str) == effect
                && receipt.application().is_none(),
        ),
        State::Rejected => Err(Error::Invalid),
    }
}

use registry_breg_client::{
    BRegActionBinding, BRegActionInvocationRequest, BRegIdempotencyKey, BRegPreparedProposal,
    BRegProposalAnswerRequest, BRegProposalDisposition,
};

enum Authorized {
    Start(Box<BRegActionBinding>, Box<BRegActionInvocationRequest>),
    Transition(BRegPreparedProposal),
    Addition {
        item: Box<BRegProposal>,
        slot: String,
        content_type: String,
        content: String,
    },
}

/// Inert bytes are compared before any dispatch. A freshly authorized
/// operation with a different target, condition or representation is never
/// substituted for the one that was reserved.
pub(super) struct Reviewed {
    pub(super) bytes: String,
    key: BRegIdempotencyKey,
    operation: Authorized,
    prior: Option<State>,
}

impl Commands {
    pub(super) async fn review(
        &self,
        request: &Invocation,
        client: &BaseRegistryClient,
        meta: &BRegMetadata,
        get: &BRegProposalGetBinding,
        held: Option<&Handle>,
    ) -> Result<Reviewed> {
        let cmd = self.export.proposal.as_ref().ok_or(Error::Incompatible)?;
        let key = BRegIdempotencyKey::parse(&request.operation_key)
            .map_err(|_invalid_idempotency_key| Error::Invalid)?;
        let values = &request.call["values"];
        let inputs = inputs(cmd, values);
        if cmd.command == Verb::Start {
            require(held.is_none())?;
            let action = meta
                .select_action(self.config.action.as_str(), &self.profile)
                .map_err(crate::no_register_grant)?;
            let call = BRegActionInvocationRequest::new(&action, inputs, None)
                .map_err(crate::invalid_action)?;
            let raw = client
                .prepare_action(&action, &call, &key)
                .map_err(breg_error)?;
            return Ok(Reviewed {
                bytes: String::from_utf8(raw.as_bytes().to_vec())
                    .map_err(|_non_utf8_reserved_action| Error::Invalid)?,
                key,
                operation: Authorized::Start(Box::new(action), Box::new(call)),
                prior: None,
            });
        }
        let held = held.ok_or(Error::Invalid)?;
        let limit = u64::from(self.config.maximum_bytes.get());
        let current = client
            .with_maximum_response_bytes(limit)
            .map_err(|_invalid_proposal_byte_limit| Error::Invalid)?
            .get_proposal(get, &held.id)
            .await
            .map_err(breg_error)?;
        let item = current.value;
        self.check_owner(&item)?;
        let prior = Some(item.state());
        authorize(cmd, held, &item, values)?;
        if cmd.command == Verb::Apply {
            let remaining = wait::remaining(limit, current.metadata.response_bytes())?;
            let proof = client
                .with_maximum_response_bytes(remaining)
                .map_err(|_invalid_observation_byte_limit| Error::Invalid)?
                .observe_proposal_submission(get, item.action_id(), &held.id, held.version)
                .await
                .map_err(breg_error)?
                .value;
            wait::check_observation(held, &item, &proof)?;
            require(proof.disposition == BRegProposalDisposition::ReadyToApply)?;
        }
        let text = |field: &str| {
            values[field]
                .as_str()
                .filter(|s| !s.trim().is_empty())
                .map(str::to_owned)
                .ok_or(Error::Invalid)
        };
        // These are arguments to the client preparer. BReg selects the
        // actual promoted path and encodes the conditional request. The
        // caller cannot supply a path, condition or credential here.
        let mut addition = None;
        let frozen = match cmd.command {
            Verb::Start => return Err(Error::Invalid),
            Verb::Message => client.prepare_proposal_message(&item, &text("text")?, &key),
            Verb::Answer => {
                let ask = text("askId")?;
                check_id(&ask)?;
                let answer = BRegProposalAnswerRequest {
                    text: Some(text("text")?),
                    additions: Vec::new(),
                    form_entries: Vec::new(),
                };
                client.prepare_proposal_answer(&item, &ask, &answer, &key)
            }
            Verb::Add => {
                let slot = cmd.slot.as_ref().ok_or(Error::Invalid)?.to_string();
                let content_type = cmd.content_type.as_ref().ok_or(Error::Invalid)?.to_string();
                let content = text("content")?;
                let prepared = client.prepare_proposal_addition(
                    &item,
                    &slot,
                    &content_type,
                    content.as_bytes(),
                    &key,
                );
                // The prepared descriptor pins the exact content digest. Use
                // only the reviewed bytes on the separately promoted upload.
                addition = Some(Authorized::Addition {
                    item: Box::new(item),
                    slot,
                    content_type,
                    content,
                });
                prepared
            }
            verb => {
                let body = match verb {
                    Verb::Revise if inputs.is_empty() => json!({}),
                    Verb::Edit | Verb::Rebase | Verb::Revise => json!({"input":inputs}),
                    Verb::Apply => {
                        json!({"submissionVersion":held.version,"effectDigest":held.effect})
                    }
                    Verb::Submit | Verb::Retry | Verb::Cancel => json!({}),
                    _ => return Err(Error::Invalid),
                };
                client.prepare_proposal(&item, verb.as_str(), body, &key)
            }
        }
        .map_err(breg_error)?;
        let bytes = String::from_utf8(frozen.as_bytes().to_vec())
            .map_err(|_non_utf8_reserved_proposal| Error::Invalid)?;
        let operation = addition.unwrap_or(Authorized::Transition(frozen));
        Ok(Reviewed {
            bytes,
            key,
            operation,
            prior,
        })
    }

    pub(super) fn committed(
        &self,
        request: &Invocation,
        held: Option<&Handle>,
        prior: Option<State>,
        receipt: &BRegProposal,
    ) -> Result<Observation> {
        self.check_owner(receipt)?;
        let verb = self.export.proposal.as_ref().ok_or(Error::Invalid)?.command;
        require(held.is_some() == prior.is_some())?;
        successor(verb, held.zip(prior), receipt)?;
        let output = json!({"status":"committed","proposalId":receipt.id(),"revision":receipt.revision(),
            "submissionVersion":receipt.submission_version()});
        let mut evidence = json!({"state":receipt.state(),"effectDigest":receipt.effect_digest()});
        if let Some(app) = receipt.application() {
            evidence["applicationId"] = json!(app.application_id);
        }
        self.confirm(request, output, evidence)
    }
}

#[derive(Debug)]
pub(super) enum SendError {
    Problem(registry_breg_client::BRegProblemCode),
    Denied,
    Unknown,
}
impl SendError {
    fn from_client(error: registry_breg_client::BaseRegistryClientError) -> Self {
        if error.is_outcome_unknown() {
            return Self::Unknown;
        }
        if matches!(error.status(), Some(401 | 403)) {
            return Self::Denied;
        }
        match error.problem_code() {
            Some(code) if Some(code.status()) == error.status() => Self::Problem(code),
            _ => Self::Unknown,
        }
    }
}

impl Reviewed {
    /// This method only submits an already authorized operation. It is
    /// never a recovery mechanism for a prior attempt.
    pub(super) async fn send(
        self,
        client: &BaseRegistryClient,
    ) -> std::result::Result<BRegProposal, SendError> {
        let key = &self.key;
        let result = match self.operation {
            Authorized::Start(action, call) => client.start_proposal(&action, &call, key).await,
            Authorized::Transition(frozen) => client.execute_proposal(&frozen).await,
            Authorized::Addition {
                item,
                slot,
                content_type,
                content,
            } => {
                client
                    .add_proposal_addition(&item, &slot, &content_type, content.as_bytes(), key)
                    .await
            }
        };
        result
            .map(|response| response.value)
            .map_err(SendError::from_client)
    }
}

pub(super) fn inputs(cmd: &proposal::Command, values: &Value) -> serde_json::Map<String, Value> {
    cmd.inputs
        .iter()
        .filter_map(|(api, field)| {
            values
                .get(field.as_str())
                .map(|value| (api.to_string(), value.clone()))
        })
        .collect()
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Reservation {
    scope: ContentDigest,
    actor: ContentDigest,
    pub(super) command: String,
    pub(super) prior: Option<State>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    caller: Option<ContentDigest>,
}

impl Commands {
    fn scope(
        &self,
        request: &Invocation,
        held: Option<&Handle>,
        actor: &ContentDigest,
        prior: Option<State>,
        bytes: &str,
    ) -> Result<ContentDigest> {
        digest(&json!({
            "process":self.process,"step":request.step,"run":request.run,"operation":request.operation,
            "key":request.operation_key,"destination":request.destination,"audience":request.audience,
            "serviceRole":request.service_role,"purpose":self.export.purpose,"profile":self.profile,"bindingRevision":request.binding_revision,
            "registry":self.config.source,"registryRevision":self.config.registry_revision,
            "actionRevision":self.config.definition_revision,"command":self.export.proposal,
            "call":request.call,"actor":actor,"handle":held,"prior":prior,"bytes":bytes,
        }))
    }

    pub(super) fn reserve(
        &self,
        request: &Invocation,
        held: Option<&Handle>,
        auth: &Authority,
        checked: &Reviewed,
    ) -> Result<Value> {
        let actor = auth.actor.as_ref().ok_or(Error::Incompatible)?;
        let caller = auth.caller.as_ref().ok_or(Error::Incompatible)?;
        require(
            checked.key.as_str() == request.operation_key
                && held.is_some() == checked.prior.is_some(),
        )?;
        // A BReg prepared command is essential for read-only lookup
        // and for prevention. Never admit a dispatchable link by itself.
        if held.is_some() {
            BRegPreparedProposal::from_slice(checked.bytes.as_bytes())
                .map_err(|_invalid_reserved_proposal| Error::Incompatible)?;
        }
        let scope = self.scope(request, held, actor, checked.prior, &checked.bytes)?;
        Ok(serde_json::to_value(Reservation {
            scope,
            actor: actor.clone(),
            command: checked.bytes.clone(),
            prior: checked.prior,
            caller: Some(caller.clone()),
        })?)
    }

    /// The reservation of a first command with these bytes.
    #[cfg(test)]
    pub(super) fn reserved(
        &self,
        request: &Invocation,
        bytes: &str,
        caller: &ContentDigest,
    ) -> Result<Value> {
        Ok(serde_json::to_value(Reservation {
            scope: self.scope(request, None, caller, None, bytes)?,
            actor: caller.clone(),
            command: bytes.to_owned(),
            prior: None,
            caller: Some(caller.clone()),
        })?)
    }

    pub(super) fn reservation(
        &self,
        request: &Invocation,
        held: Option<&Handle>,
        auth: &Authority,
    ) -> Result<Reservation> {
        let actor = auth.actor.as_ref().ok_or(Error::Incompatible)?;
        let saved: Reservation = serde_json::from_value(request.protected["prepared"].clone())?;
        require(
            &saved.actor == actor
                && held.is_some() == saved.prior.is_some()
                && !saved.command.is_empty()
                && saved.scope == self.scope(request, held, actor, saved.prior, &saved.command)?,
        )?;
        Ok(saved)
    }

    /// Whether this is the reserved command, but of another account. The
    /// party and the owner rule of that account cannot be read with this one.
    pub(super) fn other_account(
        &self,
        request: &Invocation,
        held: Option<&Handle>,
        caller: &Caller,
    ) -> Result<bool> {
        if !caller.changed(request) {
            return Ok(false);
        }
        let saved: Reservation = serde_json::from_value(request.protected["prepared"].clone())?;
        let scope = self.scope(request, held, &saved.actor, saved.prior, &saved.command)?;
        require(saved.scope == scope)?;
        Ok(true)
    }

    pub(super) async fn dispatch(
        &self,
        request: &Invocation,
        held: Option<&Handle>,
        auth: &Authority,
    ) -> Result<Observation> {
        let saved = self.reservation(request, held, auth)?;
        let checked = self
            .review(request, &auth.client, &auth.meta, &auth.get, held)
            .await?;
        require(checked.bytes == saved.command && checked.prior == saved.prior)?;
        let client = auth
            .client
            .with_maximum_response_bytes(u64::from(self.config.maximum_bytes.get()))
            .map_err(|_invalid_receipt_byte_limit| Error::Invalid)?;
        let prior = checked.prior;
        match checked.send(&client).await {
            Ok(receipt) => Ok(self
                .committed(request, held, prior, &receipt)
                .unwrap_or(Observation::Unknown)),
            Err(SendError::Denied) => Ok(Observation::Denied),
            Err(SendError::Problem(code)) => {
                let Some(candidate) = receipt::Refusal::candidate(code) else {
                    return Ok(Observation::Unknown);
                };
                // The operation has been sent once. A failed precondition
                // alone is insufficient. Prevent late work on exactly that
                // key, or surface an earlier commit, or hold unresolved.
                self.receipt(request, Mode::Dispatch, held, auth, Some(candidate))
                    .await
            }
            Err(SendError::Unknown) => Ok(Observation::Unknown),
        }
    }
}
