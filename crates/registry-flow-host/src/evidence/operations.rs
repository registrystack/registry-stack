// SPDX-License-Identifier: Apache-2.0
//! Scoped operations on the private delivery origin. No portal interaction,
//! wallet instruction, credential or status list ever enters Flow.
use super::*;
use registry_evidence_client::{
    operations::{Kind, Mode as Exchange, Outcome, Receipt, Request},
    SelectorValue, VerificationError,
};
use registry_flow_core::{evidence::Until, Settlement};

/// Operator approval of the owner's installed generation. The generation
/// pins the posted grant, participant, policy, trust and store lifetime.
/// availableUntil is the independently guaranteed recovery horizon.
#[derive(Clone, Serialize, Deserialize)]
#[cfg_attr(
    feature = "schema",
    derive(schemars::JsonSchema),
    schemars(rename = "EvidenceOperations")
)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(super) struct Profile {
    purpose: ExternalId,
    generation: Digest,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    channel: Option<LocalId>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    #[serde(rename = "walletExpirySeconds")]
    expiry_seconds: Option<BoundedU32<1, 31536000>>,
    /// Unix seconds. The horizon must also be in the future at activation.
    available_until:
        registry_platform_yaml::BoundedU64<1, { DateTime::<Utc>::MAX_UTC.timestamp() as u64 }>,
}

// Private delivery uses OAuth refusals, which the public Evidence problem
// decoder classifies as protocol errors. A peer unable to confirm the pinned
// generation is a configuration failure. Keep both on an access hold so an
// authorized reconciliation can recheck the original owner after upgrade.
pub(crate) fn operation_failure(operation: &str, error: EvidenceClientError) -> Error {
    match error {
        // The client uses this for a receipt that is dated too far ahead.
        EvidenceClientError::Verification(VerificationError::Time) => {
            crate::clock::unclear(operation)
        }
        EvidenceClientError::Protocol {
            status: 401,
            code: Some(_),
            ..
        } => Error::Unauthenticated,
        EvidenceClientError::Configuration { .. }
        | EvidenceClientError::Protocol {
            status: 403,
            code: Some(_),
            ..
        } => Error::Denied,
        other => assertion::failure(other),
    }
}

pub(super) struct Expired;

#[async_trait::async_trait]
impl Owner for Expired {
    async fn permits(&self, _: &Invocation) -> bool {
        false
    }

    async fn observe(&self, _: &Invocation, _: Mode, _: Option<&Acceptance>) -> Observation {
        Observation::Denied
    }
}

impl Profile {
    fn until(&self) -> Result<DateTime<Utc>> {
        DateTime::from_timestamp(self.available_until.get() as i64, 0).ok_or(Error::Denied)
    }

    fn horizon(&self) -> Result<DateTime<Utc>> {
        self.until()
            .and_then(|t| (t > Utc::now()).then_some(t).ok_or(Error::Denied))
    }

    pub(super) fn check(&self, c: &Config, op: &Operation) -> Result<()> {
        let wallet = matches!(
            op.activity,
            Activity::OfferCredential | Activity::RequestPresentation
        );
        let status = op.activity == Activity::CheckCredentialStatus;
        let s = &c.selection;
        if !(wallet || status)
            || c.owner != s.issuer
            || self.channel != s.channel
            || self.expiry_seconds != s.expiry_seconds
            || wallet
                && (op.recovery.settlement != Some(Settlement::ByKey)
                    || s.status_policy != StatusPolicy::NotChecked)
            || !c.read.operation_fields(op)
        {
            return Err(Error::Incompatible);
        }
        Ok(())
    }

    fn request(&self, c: &Config, r: &Invocation, id: &Identity) -> Result<Request> {
        let reference = |key: &str| match id.selectors.get(key) {
            Some(SelectorValue::String(value)) => Ok(value.clone()),
            _ => Err(Error::Invalid),
        };
        let kind = if c.selection.credential.is_some() {
            Kind::Status
        } else if c.selection.until.is_some() {
            Kind::Offer
        } else {
            Kind::Presentation
        };
        let req = Request {
            key: r.operation_key.clone(),
            kind,
            subject_ref: id.binding.clone(),
            filing_ref: reference("filingRef")?,
            purpose: self.purpose.to_string(),
            audience: c.selection.audience.to_string(),
            issuer: c.selection.issuer.to_string(),
            requirement: c.question.to_string(),
            revision: c.question_digest.to_string(),
            credential_ref: (kind == Kind::Status)
                .then(|| reference("credentialRef"))
                .transpose()?,
        };
        if !req.valid()
            || req.subject_ref == req.filing_ref
            || req
                .credential_ref
                .as_ref()
                .is_some_and(|v| v == &req.subject_ref || v == &req.filing_ref)
        {
            return Err(Error::Invalid);
        }
        Ok(req)
    }

    pub(super) fn preflight(&self) -> Result<()> {
        self.horizon().map(|_| ())
    }

    pub(super) async fn access(
        &self,
        owner: &RelyingParty,
        r: &Invocation,
        id: &Identity,
    ) -> Result<()> {
        self.preflight()?;
        let req = self.request(&owner.config, r, id)?;
        // Observe checks the exact, still-live posted grant even for an
        // absent key. There is no unauthenticated catalogue of private grants.
        owner
            .client
            .operation(Exchange::Observe, &req, self.generation.as_str())
            .await
            .map_err(|error| operation_failure(&owner.operation, error))?;
        Ok(())
    }

    pub(super) async fn observe(
        &self,
        owner: &RelyingParty,
        r: &Invocation,
        mode: Mode,
        saved: Option<&Acceptance>,
    ) -> Result<Observation> {
        let (identity, prepared) = owner.context(r)?;
        let req = self.request(&owner.config, r, &identity)?;
        let status = req.kind == Kind::Status;
        // Only the owner can say that it no longer knows a key to close.
        let available_until = if mode == Mode::Close {
            self.until()?
        } else {
            self.horizon()?
        };
        let binding = |handle: &str| {
            json!({"key":r.operation_key,"requestDigest":prepared["requestDigest"],
            "profileDigest":owner.pin,"handle":handle})
        };
        if let Some(a) = saved {
            if status
                || a.due_at.is_some()
                || a.available_until != available_until
                || a.created_at >= a.available_until
                || a.binding != binding(a.binding["handle"].as_str().ok_or(Error::Invalid)?)
            {
                return Err(Error::Invalid);
            }
            crate::clock::check_moment(&owner.operation, a.created_at, Utc::now())?;
        }
        let exchange = match mode {
            Mode::Dispatch if saved.is_none() => {
                // Late restarts can still observe or prevent on the old key.
                // A new send requires the full promised receipt lifetime.
                if (available_until - Utc::now()).num_seconds()
                    < owner
                        .binding
                        .receipt_seconds
                        .max(owner.binding.recovery_seconds)
                {
                    return Err(Error::Denied);
                }
                Exchange::Create
            }
            Mode::Lookup => Exchange::Observe,
            Mode::Close if !status => Exchange::Prevent,
            _ => return Err(Error::Invalid),
        };
        let Some(receipt) = owner
            .client
            .operation(exchange, &req, self.generation.as_str())
            .await
            .map_err(|error| operation_failure(&owner.operation, error))?
        else {
            return if mode == Mode::Lookup && saved.is_none() {
                Ok(Observation::NoReceipt)
            } else {
                Err(Error::Invalid)
            };
        };
        if saved.is_some_and(|a| a.binding != binding(&receipt.handle)) {
            return Err(Error::Invalid);
        }
        let mut evidence = json!({"key":req.key,"requestDigest":prepared["requestDigest"],
            "profileDigest":owner.pin,"questionDigest":owner.config.question_digest,
            "filingDigest":identity.filing,"assertionDigest":digest(&receipt)?});
        match receipt.outcome {
            Outcome::Prevented if mode == Mode::Close && saved.is_none() => {
                evidence["prevented"] = json!(true);
                return Ok(Observation::Closed { evidence });
            }
            // The exchange ended without a result, and nothing of it can
            // follow. A stopped case needs no more than that.
            Outcome::Failed | Outcome::Abandoned | Outcome::Prevented if mode == Mode::Close => {
                evidence["ended"] = json!(true);
                return Ok(Observation::Closed { evidence });
            }
            Outcome::Unavailable => return Ok(Observation::Unknown),
            Outcome::Failed | Outcome::Abandoned | Outcome::Prevented => {
                return Err(Error::Invalid)
            }
            _ => {}
        }
        if !status && saved.is_none() {
            // Persist first authenticated observation, even if a lost reply
            // was recovered after completion. This is Flow's acceptance time,
            // never a fabricated issuer clock or the start of an expiry timer.
            return Ok(Observation::Accepted(Acceptance {
                binding: binding(&receipt.handle),
                created_at: Utc::now(),
                due_at: None,
                available_until,
            }));
        }
        let output = match (req.kind, receipt.outcome) {
            (Kind::Presentation, Outcome::VerifiedTrue | Outcome::VerifiedFalse) => {
                let (verified, until) = times(owner, &receipt)?;
                json!({"status":"verified","answer":receipt.outcome==Outcome::VerifiedTrue,
                    "verifiedAt":verified,"usableUntil":until})
            }
            (Kind::Presentation, Outcome::Declined) => json!({"status":"declined"}),
            (Kind::Presentation, Outcome::NotEstablished) => json!({"status":"not-verified"}),
            (Kind::Presentation, Outcome::Expired) => json!({"status":"presentation-expired"}),
            (Kind::Offer, Outcome::Offered | Outcome::Received | Outcome::Issued)
                if owner.config.selection.until == Some(Until::Offered) =>
            {
                json!({"status":"offered"})
            }
            (Kind::Offer, Outcome::Issued) => json!({"status":"issued"}),
            (Kind::Offer, Outcome::Expired)
                if owner.config.selection.until == Some(Until::Issued) =>
            {
                json!({"status":"offer-expired"})
            }
            (Kind::Presentation | Kind::Offer, Outcome::Pending | Outcome::Received)
            | (Kind::Offer, Outcome::Offered) => return Ok(Observation::Pending),
            (Kind::Status, Outcome::NotChecked)
                if owner.config.selection.status_policy == StatusPolicy::NotChecked =>
            {
                json!({"status":"not-checked"})
            }
            (Kind::Status, Outcome::Current | Outcome::Suspended | Outcome::Revoked)
                if owner.config.selection.status_policy == StatusPolicy::Required =>
            {
                let (verified, until) = times(owner, &receipt)?;
                evidence["verifiedAt"] = json!(verified);
                evidence["usableUntil"] = json!(until);
                json!({"status":receipt.outcome})
            }
            _ => return Err(Error::Invalid),
        };
        evidence["resultDigest"] = json!(result_digest(&output, &evidence)?);
        Ok(Observation::Confirmed {
            output,
            evidence,
            completed_at: None,
        })
    }
}

fn times(owner: &RelyingParty, receipt: &Receipt) -> Result<(DateTime<Utc>, DateTime<Utc>)> {
    let c = &owner.config;
    let now = Utc::now();
    let time = |v: Option<i64>| {
        v.and_then(|t| DateTime::from_timestamp(t, 0))
            .ok_or(Error::Invalid)
    };
    let at = time(receipt.verified_at)?;
    if !receipt.usable_at(now.timestamp()) {
        return Err(Error::Invalid);
    }
    let until = assertion::usable_until(
        &owner.operation,
        now,
        at,
        time(receipt.usable_until)?,
        c.selection.maximum_age_seconds.get(),
        c.freshness_seconds.get(),
    )?;
    // A dependent step refuses a verification that lies ahead of its clock.
    Ok((at.min(now), until))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_access_refusals_are_distinct_from_conflicting_evidence() {
        let answer = |status, code: Option<&str>| EvidenceClientError::Protocol {
            status,
            code: code.map(str::to_owned),
            trace_id: Some("a".repeat(32)),
            retry_after_seconds: None,
        };
        let protocol = |status| answer(status, Some("access_denied"));
        // A gateway can add a trace, but no code of the owner.
        for status in [200, 400, 401, 403, 404, 409, 410, 502] {
            assert_eq!(
                operation_failure("verifier.check", answer(status, None)),
                Error::Unavailable
            );
        }
        assert_eq!(
            operation_failure("verifier.check", protocol(503)),
            Error::Unavailable
        );
        assert_eq!(
            operation_failure("verifier.check", protocol(401)),
            Error::Unauthenticated
        );
        assert_eq!(
            operation_failure("verifier.check", protocol(403)),
            Error::Denied
        );
        assert_eq!(
            operation_failure(
                "verifier.check",
                EvidenceClientError::Configuration {
                    reason: "upgrade the private peer",
                }
            ),
            Error::Denied
        );
        assert_eq!(
            operation_failure("verifier.check", protocol(409)),
            Error::Invalid
        );
        assert_eq!(
            operation_failure("verifier.check", protocol(200)),
            Error::Invalid
        );
    }
}
