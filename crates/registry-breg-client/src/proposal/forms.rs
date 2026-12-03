// SPDX-License-Identifier: Apache-2.0
use super::*;
use serde_json::json;

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BRegProposalForm {
    pub id: String,
    pub maximum_count: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub items: Option<Vec<BRegProposalFormEntry>>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub links: BTreeMap<String, BRegProposalLink>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BRegProposalFormEntry {
    pub id: String,
    pub submission_version: u32,
    pub added_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input: Option<serde_json::Map<String, Value>>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub contract_changed: bool,
}

impl BRegProposal {
    pub fn additional_forms(&self) -> &BTreeMap<String, BRegProposalForm> {
        &self.additional_forms
    }

    pub fn form_entry_id(&self) -> Option<&str> {
        self.form_entry_id.as_deref()
    }

    pub(super) fn validate_forms(&self) -> Result<(), BaseRegistryClientError> {
        if self.additional_forms.len() > 8
            || self
                .form_entry_id
                .as_deref()
                .is_some_and(|id| !canonical_proposal_id(id))
        {
            return Err(refusal());
        }
        let mut ids = std::collections::BTreeSet::new();
        for (id, form) in &self.additional_forms {
            if !identifier(id)
                || form.id != *id
                || !(1..=32).contains(&form.maximum_count)
                || form.items.is_none() && form.links.is_empty()
                || form.items.as_ref().is_some_and(|entries| {
                    entries.len() > 32
                        || entries.iter().any(|entry| {
                            !canonical_proposal_id(&entry.id)
                                || !ids.insert(&entry.id)
                                || entry.submission_version != self.submission_version
                                || proposal_instant(&entry.added_at).is_none()
                                || entry.contract_changed == entry.input.is_some()
                        })
                })
            {
                return Err(refusal());
            }
            for (name, link) in &form.links {
                validate_link(link)?;
                if name != "add"
                    || link.operation != "add"
                    || link.method != "POST"
                    || link.path != format!("/v1/proposals/{}/additional-forms/{id}", self.id)
                    || link
                        .availability
                        .as_ref()
                        .is_none_or(|value| !valid_availability(value, self.revision, self.state))
                {
                    return Err(refusal());
                }
            }
        }
        Ok(())
    }
}

impl BaseRegistryClient {
    /// Append typed inputs using the selected Proposal's advertised form link.
    pub async fn add_proposal_form_entry(
        &self,
        proposal: &BRegProposal,
        form_id: &str,
        input: &serde_json::Map<String, Value>,
        key: &BRegIdempotencyKey,
    ) -> Result<BRegComplete<BRegProposal>, BaseRegistryClientError> {
        if proposal.source.as_deref() != Some(self.source_binding().as_str())
            || proposal.state != BRegProposalState::Submitted
            || input.is_empty()
            || input.len() > 16
        {
            return Err(refusal());
        }
        let form = proposal.additional_forms.get(form_id).ok_or_else(refusal)?;
        let link = form.links.get("add").ok_or_else(refusal)?;
        if let Some(availability) = link.availability.as_ref().filter(|value| !value.available) {
            return Err(unavailable(availability));
        }
        let body = serde_json::to_vec(&json!({"input":input})).map_err(|_| refusal())?;
        if body.len() > 16_384 {
            return Err(refusal());
        }
        let response = self.proposal_exchange(link, Some(body), Some(key)).await?;
        let invalid = || {
            BaseRegistryClientError::protocol(
                200,
                BRegProtocolFailure::Body,
                Some(response.metadata.trace_id().clone()),
            )
        };
        let current =
            BRegProposal::from_response(response.value.as_bytes()).map_err(|_| invalid())?;
        let entry_id = current.form_entry_id().ok_or_else(invalid)?;
        let slot = current.additional_forms.get(form_id).ok_or_else(invalid)?;
        if current.discloses_application_actor()
            || current.id != proposal.id
            || current.action_id != proposal.action_id
            || current.action_revision != proposal.action_revision
            || current.submission_version != proposal.submission_version
            || current.state != BRegProposalState::Submitted
            || current.effect_digest != proposal.effect_digest
            || Some(current.revision) != proposal.revision.checked_add(1)
            || slot.items.as_ref().is_some_and(|entries| {
                !entries
                    .iter()
                    .any(|entry| entry.id == entry_id && entry.input.as_ref() == Some(input))
            })
        {
            return Err(invalid());
        }
        Ok(BRegComplete {
            value: current
                .bind_profile(self.source_binding(), &link.access_profile)
                .map_err(|_| invalid())?,
            metadata: response.metadata,
        })
    }
}
