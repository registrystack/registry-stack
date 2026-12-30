// SPDX-License-Identifier: Apache-2.0
//! Resolve the original prepared command. The only mutation permitted on
//! Stop is to prevent this key from committing. Never recover by fetching a
//! new resource link, restarting the Action or cancelling the Proposal.
use super::*;
use registry_breg_client::{
    BRegIdempotencyKey, BRegPreparedAction, BRegPreparedProposal, BRegProposalSettlement,
};

/// A typed failure of the send is only a candidate. Confirm it only
/// after BReg has prevented any commit on these same prepared bytes.
pub(super) enum Refusal {
    Refused,
    Conflict,
}
impl Refusal {
    pub(super) fn candidate(code: registry_breg_client::BRegProblemCode) -> Option<Self> {
        use registry_breg_client::BRegProblemCode::*;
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

    fn status(&self) -> &'static str {
        match self {
            Self::Refused => "refused",
            Self::Conflict => "conflict",
        }
    }
}

impl Commands {
    pub(super) async fn receipt(
        &self,
        request: &Invocation,
        mode: Mode,
        held: Option<&Handle>,
        auth: &Authority,
        refusal: Option<Refusal>,
    ) -> Result<Observation> {
        require(matches!(
            (mode, refusal.as_ref()),
            (Mode::Close | Mode::Lookup, None) | (Mode::Dispatch, Some(_))
        ))?;
        let original = self.reservation(request, held, auth)?;
        let key = BRegIdempotencyKey::parse(&request.operation_key)
            .map_err(|_invalid_idempotency_key| Error::Invalid)?;
        let command = self.export.proposal.as_ref().ok_or(Error::Incompatible)?;
        let client = auth
            .client
            .with_maximum_response_bytes(u64::from(self.config.maximum_bytes.get()))
            .map_err(|_invalid_receipt_byte_limit| Error::Invalid)?;
        let response = if command.command == Verb::Start {
            let action = auth
                .meta
                .select_action(self.config.action.as_str(), &self.profile)
                .map_err(crate::no_register_grant)?;
            let prepared = BRegPreparedAction::from_slice(original.command.as_bytes())
                .map_err(|_invalid_reserved_action| Error::Invalid)?;
            let inputs = write::inputs(command, &request.call["values"]);
            if mode == Mode::Lookup {
                client
                    .observe_proposal_start_receipt(&action, &prepared, &inputs, &key)
                    .await
            } else {
                client
                    .settle_proposal_start_receipt(&action, &prepared, &inputs, &key)
                    .await
            }
        } else {
            let prepared = BRegPreparedProposal::from_slice(original.command.as_bytes())
                .map_err(|_invalid_reserved_proposal| Error::Invalid)?;
            if mode == Mode::Lookup {
                client
                    .observe_proposal_receipt(&auth.get, &prepared, &key)
                    .await
            } else {
                client
                    .settle_proposal_receipt(&auth.get, &prepared, &key)
                    .await
            }
        };
        let observed = match response {
            Ok(reply) => reply.value,
            // A missing link, expired reply, mismatched key or transport
            // failure says nothing about whether an earlier send committed.
            Err(error) => {
                return Ok(match error.status() {
                    Some(401 | 403) if !crate::register::foreign(&error) => Observation::Denied,
                    _ => Observation::Unknown,
                })
            }
        };
        Ok(match observed {
            BRegProposalSettlement::Committed(receipt) => self
                .committed(request, held, original.prior, &receipt)
                .unwrap_or(Observation::Unknown),
            BRegProposalSettlement::Absent if mode == Mode::Lookup => Observation::NoReceipt,
            BRegProposalSettlement::Prevented if mode == Mode::Close => Observation::Closed {
                evidence: json!({"prevented":true,"key":request.operation_key}),
            },
            BRegProposalSettlement::Prevented if refusal.is_some() => {
                let status = refusal.ok_or(Error::Invalid)?.status();
                self.confirm(request, json!({"status":status}), json!({"prevented":true}))?
            }
            _ => Observation::Unknown,
        })
    }
}
