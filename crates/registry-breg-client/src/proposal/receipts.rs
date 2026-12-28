// SPDX-License-Identifier: Apache-2.0
//! Single-exchange recovery for an original, explicitly keyed command.
use super::*;
use serde_json::{json, Map};

/// Absence is an observation only. A late first arrival can still commit.
#[derive(Debug)]
pub enum BRegProposalSettlement {
    Committed(Box<BRegProposal>),
    Absent,
    Prevented,
}

impl BaseRegistryClient {
    /// Read a Start receipt without invoking the Action.
    pub async fn observe_proposal_start_receipt(
        &self,
        action: &BRegActionBinding,
        prepared: &BRegPreparedAction,
        inputs: &Map<String, Value>,
        key: &BRegIdempotencyKey,
    ) -> Result<BRegComplete<BRegProposalSettlement>, BaseRegistryClientError> {
        self.proposal_start_receipt(action, prepared, inputs, key, false)
            .await
    }

    /// Return the original Start receipt or spend the key before a late Start.
    pub async fn settle_proposal_start_receipt(
        &self,
        action: &BRegActionBinding,
        prepared: &BRegPreparedAction,
        inputs: &Map<String, Value>,
        key: &BRegIdempotencyKey,
    ) -> Result<BRegComplete<BRegProposalSettlement>, BaseRegistryClientError> {
        self.proposal_start_receipt(action, prepared, inputs, key, true)
            .await
    }

    async fn proposal_start_receipt(
        &self,
        action: &BRegActionBinding,
        prepared: &BRegPreparedAction,
        inputs: &Map<String, Value>,
        key: &BRegIdempotencyKey,
        settle: bool,
    ) -> Result<BRegComplete<BRegProposalSettlement>, BaseRegistryClientError> {
        if !action.proposal_settlement || action.mode() != BRegActionMode::Proposal {
            return Err(refusal());
        }
        self.recover_action(action, prepared, inputs, key)?;
        let link = BRegProposalLink {
            method: "POST".into(),
            path: action.invoke_path().into(),
            access_profile: action.access_profile().into(),
            if_match: None,
            operation: "start".into(),
            availability: None,
        };
        let request = json!({"actionId":action.action_identifier(),"actionRevision":action.definition_revision(),
            "command":{"input":inputs}});
        self.read_command_receipt(&link, key, settle, request, |held| {
            held.action_id() == action.action_identifier()
                && held.action_revision() == action.definition_revision()
                && held.state() == BRegProposalState::Draft
                && held.submission_version() == 1
                && held.revision() == 1
        })
        .await
    }

    /// Read the original receipt. Restoring evidence does not authorize another send.
    pub async fn observe_proposal_receipt(
        &self,
        binding: &BRegProposalGetBinding,
        attempt: &BRegPreparedProposal,
        key: &BRegIdempotencyKey,
    ) -> Result<BRegComplete<BRegProposalSettlement>, BaseRegistryClientError> {
        self.proposal_receipt(binding, attempt, key, false).await
    }

    /// Under the original key, recover the committed command or permanently
    /// prevent it. An error is unresolved and never authorizes a new key.
    pub async fn settle_proposal_receipt(
        &self,
        binding: &BRegProposalGetBinding,
        attempt: &BRegPreparedProposal,
        key: &BRegIdempotencyKey,
    ) -> Result<BRegComplete<BRegProposalSettlement>, BaseRegistryClientError> {
        self.proposal_receipt(binding, attempt, key, true).await
    }

    async fn proposal_receipt(
        &self,
        binding: &BRegProposalGetBinding,
        attempt: &BRegPreparedProposal,
        key: &BRegIdempotencyKey,
        settle: bool,
    ) -> Result<BRegComplete<BRegProposalSettlement>, BaseRegistryClientError> {
        let held = attempt.decode()?;
        if binding.source != self.source_binding()
            || held.source != binding.source
            || held.link.access_profile != binding.profile
            || held.key != key.as_str()
        {
            return Err(refusal());
        }
        let command = crate::strict_json::from_slice(held.body.as_bytes())
            .map_err(|_may_quote_private_command| refusal())?;
        let request = json!({"actionId":held.action_id,"actionRevision":held.action_revision,
            "revision":held.revision,"submissionVersion":held.submission_version,"command":command});
        self.read_command_receipt(&held.link, key, settle, request, |result| {
            transition_successor(&held, result)
        })
        .await
    }

    async fn read_command_receipt(
        &self,
        link: &BRegProposalLink,
        key: &BRegIdempotencyKey,
        settle: bool,
        request: Value,
        matches: impl FnOnce(&BRegProposal) -> bool,
    ) -> Result<BRegComplete<BRegProposalSettlement>, BaseRegistryClientError> {
        let intent = if settle {
            "settleReceipt"
        } else {
            "observeReceipt"
        };
        let body = serde_json::to_vec(&json!({(intent):request}))
            .map_err(|_may_quote_private_command| refusal())?;
        let raw = self
            .proposal_observation_exchange(link, Some((body, key)))
            .await?;
        let invalid = || invalid_response(&raw.metadata);
        let value = crate::strict_json::from_slice(raw.value.as_bytes())
            .map_err(|_may_quote_private_reply| invalid())?;
        let value = if value == json!({"settlement":"prevented"}) {
            BRegProposalSettlement::Prevented
        } else if !settle && value == json!({"settlement":"absent"}) {
            BRegProposalSettlement::Absent
        } else {
            if value.get("settlement").is_some() {
                return Err(invalid());
            }
            let proposal = BRegProposal::from_response(raw.value.as_bytes())
                .map_err(|_invalid_owner_proposal| invalid())?;
            if !matches(&proposal) || proposal.discloses_application_actor() {
                return Err(invalid());
            }
            BRegProposalSettlement::Committed(Box::new(
                proposal
                    .bind_profile(self.source_binding(), &link.access_profile)
                    .map_err(|_untrusted_profile| invalid())?,
            ))
        };
        Ok(BRegComplete {
            value,
            metadata: raw.metadata,
        })
    }
}

impl BaseRegistryClient {
    /// Prepare receipt evidence for an upload. Retain the digest and size only.
    /// Use add_proposal_addition with the same original bytes for the send.
    pub fn prepare_proposal_addition(
        &self,
        proposal: &BRegProposal,
        slot: &str,
        content_type: &str,
        bytes: &[u8],
        key: &BRegIdempotencyKey,
    ) -> Result<BRegPreparedProposal, BaseRegistryClientError> {
        let slot = proposal.addition_slot(slot).ok_or_else(refusal)?;
        if bytes.is_empty()
            || bytes.len() as u64 > slot.maximum_bytes()
            || slot.items().len() >= slot.maximum_count() as usize
            || !slot
                .content_types()
                .iter()
                .any(|media| media == content_type)
        {
            return Err(refusal());
        }
        let link = slot.link("add").ok_or_else(refusal)?;
        let mut prepared=self.prepare_proposal_link(proposal,link,json!({
            "contentType":content_type,"byteSize":bytes.len(),"sha256":additions::addition_digest(bytes)
        }),key)?;
        prepared.executable = false;
        Ok(prepared)
    }

    pub fn prepare_proposal_form_entry(
        &self,
        proposal: &BRegProposal,
        form_id: &str,
        input: &Map<String, Value>,
        key: &BRegIdempotencyKey,
    ) -> Result<BRegPreparedProposal, BaseRegistryClientError> {
        let link = proposal
            .additional_forms
            .get(form_id)
            .and_then(|f| f.links.get("add"))
            .ok_or_else(refusal)?;
        self.prepare_proposal_link(proposal, link, json!({"input":input}), key)
    }

    pub fn prepare_proposal_answer(
        &self,
        proposal: &BRegProposal,
        ask_id: &str,
        body: &BRegProposalAnswerRequest,
        key: &BRegIdempotencyKey,
    ) -> Result<BRegPreparedProposal, BaseRegistryClientError> {
        let ask = proposal
            .asks
            .iter()
            .find(|ask| ask.id == ask_id)
            .ok_or_else(refusal)?;
        let link = ask.links.get("answer").ok_or_else(refusal)?;
        if ask.state != BRegProposalAskState::Open
            || ask.answer.is_some()
            || !asks::valid_answer(
                body.text.as_deref(),
                &body.additions,
                &body.form_entries,
                &ask.wants,
            )
        {
            return Err(refusal());
        }
        self.prepare_proposal_link(
            proposal,
            link,
            serde_json::to_value(body).map_err(|_may_quote_action_inputs| refusal())?,
            key,
        )
    }

    pub fn prepare_proposal_message(
        &self,
        proposal: &BRegProposal,
        text: &str,
        key: &BRegIdempotencyKey,
    ) -> Result<BRegPreparedProposal, BaseRegistryClientError> {
        let link = proposal
            .messages()
            .and_then(|t| t.links.get("message"))
            .ok_or_else(refusal)?;
        self.prepare_proposal_link(proposal, link, json!({"text":text}), key)
    }
}

/// Restored command bytes are inert. In particular a path supplied in them is
/// never promoted as an arbitrary POST endpoint, even for a receipt-only call.
pub(super) fn check_saved(
    data: &PreparedEvidence,
    body: &Value,
) -> Result<(), BaseRegistryClientError> {
    let link = &data.link;
    if !identifier(&data.action_id)
        || data.submission_version == 0
        || link.method != "POST"
        || link.availability.as_ref().is_some_and(|a| !a.available)
        || data
            .frozen_effect
            .as_deref()
            .is_some_and(|value| !digest(value))
    {
        return Err(refusal());
    }
    let tail = link
        .path
        .strip_prefix(&format!("/v1/proposals/{}/", data.proposal_id))
        .ok_or_else(refusal)?;
    let op = link.operation.as_str();
    if matches!(op, "message" | "answer" | "add") {
        if data.body.len() > 16_384
            || !body.is_object()
            || (data.state == BRegProposalState::Submitted) != data.frozen_effect.is_some()
        {
            return Err(refusal());
        }
        let valid = match op {
            "message" => {
                tail == "messages"
                    && body.as_object().is_some_and(|o| o.len() == 1)
                    && body["text"].as_str().is_some_and(messages::valid_text)
            }
            "add" if tail.starts_with("additions/") => {
                tail.strip_prefix("additions/").is_some_and(identifier)
                    && body.as_object().is_some_and(|o| o.len() == 3)
                    && body["contentType"].as_str().is_some_and(|t| !t.is_empty())
                    && body["byteSize"].as_u64().is_some_and(|size| size > 0)
                    && body["sha256"]
                        .as_str()
                        .is_some_and(|value| digest(&format!("sha256:{value}")))
            }
            "add" => {
                tail.strip_prefix("additional-forms/")
                    .is_some_and(identifier)
                    && body.as_object().is_some_and(|o| o.len() == 1)
                    && body["input"]
                        .as_object()
                        .is_some_and(|o| (1..=16).contains(&o.len()))
            }
            "answer" => {
                tail.strip_prefix("asks/")
                    .and_then(|path| path.strip_suffix("/answer"))
                    .is_some_and(canonical_proposal_id)
                    && serde_json::from_value::<BRegProposalAnswerRequest>(body.clone()).is_ok_and(
                        |answer| {
                            asks::valid_answer(
                                answer.text.as_deref(),
                                &answer.additions,
                                &answer.form_entries,
                                &[],
                            )
                        },
                    )
            }
            _ => false,
        };
        return valid.then_some(()).ok_or_else(refusal);
    }
    if tail != op
        || data.frozen_effect.is_some()
        || op == "apply"
            && body["submissionVersion"].as_u64() != Some(u64::from(data.submission_version))
    {
        return Err(refusal());
    }
    validate_body(op, body)
}

pub(super) fn matches_extra(data: &PreparedEvidence, result: &BRegProposal) -> bool {
    let operation = data.link.operation.as_str();
    if !matches!(operation, "message" | "answer" | "add") {
        return true;
    }
    if result.effect_digest != data.frozen_effect {
        return false;
    }
    let Ok(body) = crate::strict_json::from_slice(data.body.as_bytes()) else {
        return false;
    };
    match operation {
        "message" => result
            .messages
            .as_ref()
            .and_then(|thread| thread.items.as_ref())
            .and_then(|items| items.first())
            .is_some_and(|item| item.mine && item.text.as_deref() == body["text"].as_str()),
        "add" if data.link.path.contains("/additions/") => data
            .link
            .path
            .rsplit('/')
            .next()
            .and_then(|id| result.addition_slot(id))
            .is_some_and(|slot| {
                slot.items().is_empty()
                    || slot.items().iter().any(|item| {
                        body["sha256"] == item.sha256()
                            && body["byteSize"] == item.byte_size()
                            && body["contentType"] == item.content_type()
                    })
            }),
        "add" => data
            .link
            .path
            .rsplit('/')
            .next()
            .and_then(|id| result.additional_forms.get(id))
            .is_some_and(|form| {
                result.form_entry_id().is_some_and(|id| {
                    form.items.as_ref().is_none_or(|entries| {
                        entries.iter().any(|entry| {
                            entry.id == id && entry.input.as_ref() == body["input"].as_object()
                        })
                    })
                })
            }),
        "answer" => {
            let Ok(command) = serde_json::from_value::<BRegProposalAnswerRequest>(body) else {
                return false;
            };
            result.asks.is_empty()
                || result
                    .asks
                    .iter()
                    .find(|ask| {
                        data.link.path
                            == format!("/v1/proposals/{}/asks/{}/answer", data.proposal_id, ask.id)
                    })
                    .and_then(|ask| ask.answer.as_ref())
                    .is_some_and(|answer| {
                        answer.text == command.text
                            && answer.additions.iter().collect::<BTreeSet<_>>()
                                == command.additions.iter().collect()
                            && answer.form_entries.iter().collect::<BTreeSet<_>>()
                                == command.form_entries.iter().collect()
                    })
        }
        _ => false,
    }
}
