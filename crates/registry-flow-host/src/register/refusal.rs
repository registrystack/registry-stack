// SPDX-License-Identifier: Apache-2.0
//! When a refusal may become a business result. Actions and proposal
//! commands share these rules, so neither can accept a weaker answer.
use super::not_allowed;
use registry_breg_client::{BRegProblemCode, BaseRegistryClientError};

/// A typed failure of the send is only a candidate. Confirm it only
/// after BReg has prevented any commit on these same prepared bytes.
pub(super) enum Refusal {
    Refused,
    Conflict,
}
impl Refusal {
    pub(super) fn candidate(code: BRegProblemCode) -> Option<Self> {
        use BRegProblemCode::*;
        match code {
            PreconditionFailed | MutationConflict | ProposalSubjectChanged => Some(Self::Conflict),
            ProposalRejected
            | ActionRefused
            | ActionGuardFailed
            | FieldRuleFailed
            | AttachmentNotAllowed
            | AttachmentRequired
            | ProposalMessageLimitReached
            | AttachmentLimitReached => Some(Self::Refused),
            _ => None,
        }
    }

    pub(super) fn status(&self) -> &'static str {
        match self {
            Self::Refused => "refused",
            Self::Conflict => "conflict",
        }
    }
}

/// What a failed send says about the original command.
#[derive(Debug)]
pub(super) enum SendError {
    Problem(BRegProblemCode),
    NotAllowed,
    NotSignedIn,
    Unknown,
}
impl SendError {
    pub(super) fn from_client(error: &BaseRegistryClientError) -> Self {
        if error.is_outcome_unknown() || crate::register::foreign(error) {
            return Self::Unknown;
        }
        if not_allowed(error.status(), error.problem_code()) {
            return match error.status() {
                Some(401) => Self::NotSignedIn,
                _ => Self::NotAllowed,
            };
        }
        match error.problem_code() {
            Some(code) if Some(code.status()) == error.status() => Self::Problem(code),
            _ => Self::Unknown,
        }
    }
}
