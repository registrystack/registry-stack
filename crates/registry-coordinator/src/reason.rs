// SPDX-License-Identifier: Apache-2.0
//! Closed operator reason codes and shared operator references for Coordinator recovery actions.

use std::{fmt, str::FromStr};

pub use registry_platform_audit::operator_reason::{
    reason_code, InvalidOperatorReference, MissingOperatorReference, OperatorReason,
    OperatorReference, ReasonCode, MAXIMUM_OPERATOR_REFERENCE_CHARS, OPERATOR_REFERENCE_PATTERN,
};
use serde::{Deserialize, Serialize};

use crate::{CoordinatorError, Result};

/// Why a Coordinator operator took a recovery or hold action.
#[derive(
    Clone,
    Copy,
    Debug,
    Deserialize,
    Eq,
    Hash,
    Ord,
    PartialEq,
    PartialOrd,
    Serialize,
    clap::ValueEnum,
)]
#[serde(rename_all = "kebab-case")]
pub enum CoordinatorReasonCode {
    /// The receiving product or provider answers again after an outage.
    ReceiverRecovered,
    /// A call's answer was lost, so its effect is unknown.
    ResponseLost,
    /// The effect was checked or settled in the provider's own records.
    SettledOutOfBand,
    /// The request behind the run was withdrawn or is no longer needed.
    RequestWithdrawn,
    /// A corrected run or workflow revision replaces this run.
    Superseded,
    /// A restore or point-in-time recovery of the Coordinator database.
    DatabaseRestore,
    /// Investigation of a suspected fault, duplicated effect or compromise.
    Incident,
    /// Anything else; requires an operator reference.
    Other,
}

impl CoordinatorReasonCode {
    /// The complete closed vocabulary, in documented order.
    pub const ALL: &'static [Self] = &[
        Self::ReceiverRecovered,
        Self::ResponseLost,
        Self::SettledOutOfBand,
        Self::RequestWithdrawn,
        Self::Superseded,
        Self::DatabaseRestore,
        Self::Incident,
        Self::Other,
    ];

    /// The exact wire and journal spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ReceiverRecovered => reason_code::RECEIVER_RECOVERED,
            Self::ResponseLost => "response-lost",
            Self::SettledOutOfBand => "settled-out-of-band",
            Self::RequestWithdrawn => "request-withdrawn",
            Self::Superseded => "superseded",
            Self::DatabaseRestore => "database-restore",
            Self::Incident => reason_code::INCIDENT,
            Self::Other => reason_code::OTHER,
        }
    }
}

impl ReasonCode for CoordinatorReasonCode {
    fn as_str(&self) -> &'static str {
        Self::as_str(*self)
    }

    fn requires_reference(&self) -> bool {
        matches!(self, Self::Other)
    }
}

impl fmt::Display for CoordinatorReasonCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for CoordinatorReasonCode {
    type Err = ();

    fn from_str(text: &str) -> std::result::Result<Self, Self::Err> {
        Self::ALL
            .iter()
            .copied()
            .find(|code| code.as_str() == text)
            .ok_or(())
    }
}

/// The reason an operator gives for a Coordinator recovery or hold action.
pub type CoordinatorReason = OperatorReason<CoordinatorReasonCode>;

/// Validate a typed [`CoordinatorReason`] against its code rule and whether
/// the operation unconditionally requires an `operatorReference`.
pub fn validate_reason(reason: &CoordinatorReason, require_reference: bool) -> Result<()> {
    reason.check().map_err(|_| {
        CoordinatorError::new(
            "reason-reference-required",
            "operatorReference is required for reasonCode other",
        )
    })?;
    if require_reference {
        reason.require_reference().map_err(|_| {
            CoordinatorError::new(
                "reason-reference-required",
                "operatorReference is required for this recovery operation",
            )
        })?;
    }
    Ok(())
}

/// Parse raw wire strings into a validated [`CoordinatorReason`], returning
/// distinct internal error codes so HTTP responses name the failing member in
/// `detail` without echoing any caller value.
pub fn parse_wire_reason(
    reason_code: &str,
    operator_reference: Option<&str>,
    require_reference: bool,
) -> Result<CoordinatorReason> {
    let reason_code = CoordinatorReasonCode::from_str(reason_code).map_err(|()| {
        CoordinatorError::new(
            "reason-code-invalid",
            "reasonCode must be one of Coordinator's closed operator reason codes",
        )
    })?;
    let operator_reference = match operator_reference {
        Some(reference) => Some(OperatorReference::parse(reference).map_err(|_| {
            CoordinatorError::new(
                "reason-reference-invalid",
                "operatorReference must be 1 to 64 ASCII letters, digits, and . _ : / # -, starting with a letter or a digit",
            )
        })?),
        None => None,
    };
    let reason = OperatorReason {
        reason_code,
        operator_reference,
    };
    validate_reason(&reason, require_reference)?;
    Ok(reason)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reason_codes_match_the_closed_eight_word_vocabulary() {
        let codes: Vec<&str> = CoordinatorReasonCode::ALL
            .iter()
            .map(|c| c.as_str())
            .collect();
        assert_eq!(
            codes,
            [
                "receiver-recovered",
                "response-lost",
                "settled-out-of-band",
                "request-withdrawn",
                "superseded",
                "database-restore",
                "incident",
                "other",
            ]
        );
        for code in CoordinatorReasonCode::ALL {
            assert_eq!(code.as_str().parse::<CoordinatorReasonCode>(), Ok(*code));
            assert_eq!(code.to_string(), code.as_str());
        }
        assert!("unknown-code".parse::<CoordinatorReasonCode>().is_err());
    }

    #[test]
    fn parse_wire_reason_distinguishes_code_reference_and_missing_reference() {
        let bad_code = parse_wire_reason("free-text", None, false).unwrap_err();
        assert_eq!(bad_code.code, "reason-code-invalid");

        let bad_ref = parse_wire_reason("incident", Some("has space"), false).unwrap_err();
        assert_eq!(bad_ref.code, "reason-reference-invalid");
        assert!(!bad_ref.message.contains("has space"));

        let missing_for_other = parse_wire_reason("other", None, false).unwrap_err();
        assert_eq!(missing_for_other.code, "reason-reference-required");

        let missing_for_attestation =
            parse_wire_reason("database-restore", None, true).unwrap_err();
        assert_eq!(missing_for_attestation.code, "reason-reference-required");

        let ok_bare = parse_wire_reason("response-lost", None, false).unwrap();
        assert_eq!(ok_bare.reason_code, CoordinatorReasonCode::ResponseLost);
        assert_eq!(ok_bare.operator_reference, None);

        let ok_other = parse_wire_reason("other", Some("INC-1482"), false).unwrap();
        assert_eq!(ok_other.reason_code, CoordinatorReasonCode::Other);
        assert_eq!(
            ok_other
                .operator_reference
                .as_ref()
                .map(OperatorReference::as_str),
            Some("INC-1482")
        );

        let ok_attestation = parse_wire_reason("database-restore", Some("CHG-42"), true).unwrap();
        assert_eq!(
            ok_attestation.reason_code,
            CoordinatorReasonCode::DatabaseRestore
        );
    }
}
