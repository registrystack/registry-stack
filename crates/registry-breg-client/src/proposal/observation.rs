// SPDX-License-Identifier: Apache-2.0
//! Exact, read-only submission observations. These carry no mutation authority.
use super::*;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum BRegProposalDisposition {
    Pending,
    OpenAsk,
    ChangesRequested,
    Rejected,
    Cancelled,
    Applied,
    Blocked,
    NeedsResubmission,
    Superseded,
    ReadyToApply,
}

/// The Action and effect digests belong to the requested submission. Revision
/// is the Proposal revision observed under the owner's read lock.
#[derive(Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BRegProposalObservation {
    pub id: String,
    pub action_id: String,
    pub action_revision: String,
    pub submission_version: u32,
    pub revision: u64,
    pub effect_digest: String,
    pub disposition: BRegProposalDisposition,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ask_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decision: Option<BRegProposalDecision>,
    #[serde(default)]
    pub results: Vec<BRegProposalResultReference>,
}

impl fmt::Debug for BRegProposalObservation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("BRegProposalObservation(<redacted>)")
    }
}

impl BRegProposalObservation {
    /// The caller's exact Get reference remains available on a return even
    /// when the reviewer supplied no public instructions.
    #[must_use]
    pub fn return_reference(&self) -> Option<String> {
        (self.disposition == BRegProposalDisposition::ChangesRequested
            && canonical_proposal_id(&self.id)
            && self.submission_version > 0)
            .then(|| {
                format!(
                    "/v1/proposals/{}/submissions/{}",
                    self.id, self.submission_version
                )
            })
    }
    fn valid(&self) -> bool {
        use BRegProposalDisposition::*;
        let decision = self.decision.as_ref().map(|d| d.status);
        let valid_decision_kind = match self.disposition {
            ChangesRequested => decision == Some(BRegProposalDecisionStatus::ChangesRequested),
            Rejected => decision == Some(BRegProposalDecisionStatus::Rejected),
            _ => decision.is_none(),
        };
        let mut seen = BTreeSet::new();
        self.revision > 0
            && digest(&self.action_revision)
            && digest(&self.effect_digest)
            && (self.disposition == OpenAsk) == self.ask_id.is_some()
            && self.ask_id.as_deref().is_none_or(canonical_proposal_id)
            && valid_decision_kind
            && self.decision.as_ref().is_none_or(valid_decision)
            && (self.disposition == Applied || self.results.is_empty())
            && self.results.len() <= 16
            && self.results.iter().all(|item| {
                identifier(&item.record_type)
                    && canonical_proposal_id(&item.record_id)
                    && item.revision > 0
                    && seen.insert((&item.record_type, &item.record_id))
            })
    }
}

impl BaseRegistryClient {
    /// Observe one exact version under a Get grant, without following a
    /// successor, attempting Apply, or obtaining write authority.
    pub async fn observe_proposal_submission(
        &self,
        binding: &BRegProposalGetBinding,
        action: &str,
        id: &str,
        version: u32,
    ) -> Result<BRegComplete<BRegProposalObservation>, BaseRegistryClientError> {
        if binding.source != self.source_binding()
            || !canonical_proposal_id(id)
            || !identifier(action)
            || version == 0
        {
            return Err(refusal());
        }
        let link = BRegProposalLink {
            method: "GET".into(),
            path: format!("/v1/proposals/{id}/submissions/{version}"),
            access_profile: binding.profile.clone(),
            if_match: None,
            operation: "get".into(),
            availability: None,
        };
        let raw = self.proposal_observation_exchange(&link, None).await?;
        let invalid = || invalid_response(&raw.metadata);
        let reply = crate::strict_json::from_slice(raw.value.as_bytes())
            .map_err(|_may_quote_proposal| invalid())?;
        // An application belongs to the full submission document. It is
        // conflicting evidence here, not an additive observation field.
        if reply.get("application").is_some() {
            return Err(invalid());
        }
        let value: BRegProposalObservation =
            serde_json::from_value(reply).map_err(|_may_quote_proposal| invalid())?;
        if value.id != id
            || value.action_id != action
            || value.submission_version != version
            || !value.valid()
        {
            return Err(invalid());
        }
        Ok(BRegComplete {
            value,
            metadata: raw.metadata,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn observation_ignores_new_metadata_but_requires_a_known_disposition() {
        let mut reply = serde_json::json!({
            "id": "6b087f95-6853-47cd-b6e7-239b72a68169",
            "actionId": "address",
            "actionRevision": format!("sha256:{}", "1".repeat(64)),
            "submissionVersion": 1, "revision": 2,
            "effectDigest": format!("sha256:{}", "2".repeat(64)),
            "disposition": "pending", "futureField": 1
        });
        let observation: BRegProposalObservation = serde_json::from_value(reply.clone()).unwrap();
        assert!(observation.valid());
        reply["disposition"] = serde_json::json!("unknown");
        assert!(serde_json::from_value::<BRegProposalObservation>(reply).is_err());
    }
}
