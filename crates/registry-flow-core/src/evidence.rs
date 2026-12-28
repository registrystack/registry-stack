// SPDX-License-Identifier: Apache-2.0
//! Immutable Evidence choices in a reviewed v2 provider export. The process
//! selects a profile. Its subject and filing are protected receipt roles.
use crate::{
    problem, Activity, Basis, Diagnostic, Method, Operation, Origin, Protection, Settlement, Type,
};
use registry_platform_yaml::{BoundedU32, ExternalId, LocalId};
use serde::{Deserialize, Deserializer, Serialize};

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Evidence {
    pub profile: LocalId,
    /// Expected signed audience. This is separate from the token's resource.
    pub audience: ExternalId,
    pub issuer: ExternalId,
    pub purpose: LocalId,
    pub maximum_age_seconds: BoundedU32<1, 31536000>,
    pub status_policy: StatusPolicy,
    /// One required proof group. Both references come from the same read.
    pub source: LocalId,
    pub applicant: ExternalId,
    pub filing: ExternalId,
    pub answer_type: AnswerType,
    pub verifier: LocalId,
    /// The installed authenticated delivery channel for a wallet interaction.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub channel: Option<LocalId>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    #[serde(rename = "walletExpirySeconds")]
    pub expiry_seconds: Option<BoundedU32<1, 31536000>>,
    /// Only offers select between creation and redemption.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub until: Option<Until>,
    /// Protected proof group supplying the credential reference, never its bytes.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub credential: Option<LocalId>,
}

// A diagnostic can name the reviewed activity without exposing the
// approved authority, audience, channel or protected reference roles.
impl std::fmt::Debug for Evidence {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str("Evidence([REDACTED])")
    }
}

fn present<'de, T: Deserialize<'de>, D: Deserializer<'de>>(d: D) -> Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(
    feature = "schema",
    derive(schemars::JsonSchema),
    schemars(rename = "EvidenceStatusPolicy")
)]
#[serde(rename_all = "kebab-case")]
pub enum StatusPolicy {
    NotChecked,
    Required,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(
    feature = "schema",
    derive(schemars::JsonSchema),
    schemars(rename = "EvidenceAnswerType")
)]
#[serde(rename_all = "kebab-case")]
pub enum AnswerType {
    Boolean,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(
    feature = "schema",
    derive(schemars::JsonSchema),
    schemars(rename = "EvidenceUntil")
)]
#[serde(rename_all = "kebab-case")]
pub enum Until {
    Offered,
    Issued,
}

/// The native loader calls this also for non-Evidence activities, so an
/// unrelated operation cannot smuggle an unused selection into a package.
pub fn check(op: &Operation, versioned: bool) -> Result<(), Diagnostic> {
    use Activity::*;
    let selected = matches!(
        op.activity,
        CheckEvidence | RequestPresentation | OfferCredential | CheckCredentialStatus
    );
    if !selected && op.evidence.is_none() {
        return Ok(());
    }
    if selected && versioned && op.evidence.as_ref().is_some_and(|e| e.valid(op)) {
        return Ok(());
    }
    Err(problem("evidence.contract", "evidence",
        "The Evidence selection, private source, output or recovery policy is incompatible.",
        "Select a v2 Evidence operation, one confirmed filing and applicant, and the reviewed result and recovery contract."))
}

impl Evidence {
    fn valid(&self, op: &Operation) -> bool {
        use Activity::*;
        let wallet = matches!(op.activity, RequestPresentation | OfferCredential);
        let status = op.activity == CheckCredentialStatus;
        if op.settings.len() != 1
            || op.settings.get("evidence").map(String::as_str) != Some(self.profile.as_str())
            || op.purpose != self.purpose
            || op.native.is_some()
            || op.http.is_some()
            || op.initiator.is_some()
            || !op.inputs.is_empty()
            || !op.origins.is_empty()
            || !op.correlates.is_empty()
            || op.exclusive_key.is_some()
            || op.enforces_expiry
            || op.deadline_required
            || op.permitted_deadline_seconds.is_some()
            || self.channel.is_some() != wallet
            || self.expiry_seconds.is_some() != wallet
            || self.until.is_some() != (op.activity == OfferCredential)
            || self.credential.is_some() != status
            || !self.sources(&op.requires)
        {
            return false;
        }
        let r = &op.recovery;
        if let Some(expiry) = self.expiry_seconds {
            if r.method != Method::Lookup
                || expiry > r.window_seconds
                || expiry > r.evidence_seconds
                || r.reconciliation_interval_seconds
                    .is_none_or(|interval| interval > r.window_seconds)
                || !matches!(
                    (r.settlement, r.protection),
                    (Some(Settlement::ByKey), Protection::BusinessKey)
                        | (
                            Some(Settlement::AfterCutoff),
                            Protection::AcceptanceDeadline
                        )
                )
            {
                return false;
            }
        } else if r.method != Method::Read
            || r.protection != Protection::None
            || r.settlement.is_some()
            || r.reconciliation_interval_seconds.is_some()
        {
            return false;
        }
        let statuses: &[&str] = match op.activity {
            CheckEvidence => &["verified", "not-established"],
            RequestPresentation => &[
                "verified",
                "declined",
                "not-verified",
                "presentation-expired",
            ],
            OfferCredential if self.until == Some(Until::Offered) => &["offered"],
            OfferCredential => &["issued", "offer-expired"],
            CheckCredentialStatus if self.status_policy == StatusPolicy::Required => {
                &["current", "suspended", "revoked"]
            }
            CheckCredentialStatus => &["not-checked"],
            _ => return false,
        };
        let answer = matches!(op.activity, CheckEvidence | RequestPresentation);
        op.outputs.len() == if answer { 4 } else { 1 }
            && op.outputs.contains_key("status")
            && op.outputs.iter().all(|(name, f)| {
                if f.basis != Basis::Confirmed || f.optional || f.constant || !f.well_formed() {
                    return false;
                }
                if name == "status" {
                    return f.kind == Type::Code
                        && f.on.is_empty()
                        && f.codes.len() == statuses.len()
                        && f.codes.iter().all(|code| statuses.contains(&code.as_str()));
                }
                answer
                    && f.on.len() == 1
                    && f.on[0].as_str() == "verified"
                    && matches!(
                        (name.as_str(), f.kind),
                        ("answer", Type::Boolean) | ("verifiedAt" | "usableUntil", Type::Instant)
                    )
            })
    }

    fn sources(&self, origins: &[Origin]) -> bool {
        let [filing, applicant, tail @ ..] = origins else {
            return false;
        };
        if self.filing == self.applicant
            || filing.field != self.filing.as_str()
            || applicant.field != self.applicant.as_str()
            || filing.provider != applicant.provider
            || filing.operation != applicant.operation
            || filing.settings != applicant.settings
            || ![filing, applicant]
                .iter()
                .all(|o| o.group == self.source && o.code.is_none() && exact(o))
        {
            return false;
        }
        match (&self.credential, tail) {
            (None, []) => true,
            // The owner may grant a separate private, audience-scoped
            // credential. It must come from this same protected filing.
            (Some(group), [proof]) if group == &self.source => {
                proof.group == *group
                    && exact(proof)
                    && proof.code.is_none()
                    && proof.field != filing.field
                    && proof.field != applicant.field
                    && proof.provider == filing.provider
                    && proof.operation == filing.operation
                    && proof.settings == filing.settings
            }
            (Some(group), [proof]) => {
                group != &self.source
                    && proof.group == *group
                    && exact(proof)
                    && proof.field == "status"
                    && matches!(
                        proof.code.as_ref().map(LocalId::as_str),
                        Some("issued" | "verified")
                    )
            }
            _ => false,
        }
    }
}

fn exact(o: &Origin) -> bool {
    o.operation.is_some()
        && o.provider.is_some()
        && !o.start
        && o.trigger.is_none()
        && o.basis.is_none()
        && o.decision.is_none()
        && o.alternative_settings.is_none()
}
