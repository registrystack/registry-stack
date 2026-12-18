//! Idempotency keys of the operator routes.
//!
//! A route claims its key before it asks for the change and records the
//! operator report once the change returns, so a repeat of the same request
//! answers the first report and a different request under the key is
//! refused. The claim and the change are separate transactions: the change
//! is the one operator write path and runs as the subcommand runs it. A
//! change that fails releases its claim, so a repeat runs it again; a process
//! that stops between the claim and the record leaves the key answering
//! [`OperatorRequestClaim::InProgress`], and the caller repeats the change
//! under a new key. Only keyed references and the value-free report are
//! stored.

use super::error::StatusError;
use super::ledger::StatusLedger;
use super::pools::ReservedPool;

/// What an idempotency key already records.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OperatorRequestClaim {
    /// The key is new and now claimed: run the change, then record it.
    Fresh,
    /// The same request already finished with this answer.
    Replay(String),
    /// The key names another request.
    KeyReused,
    /// The same request is claimed and has not finished.
    InProgress,
}

impl StatusLedger {
    /// Claim `key_reference` for `request_reference`, or read what it
    /// already records.
    pub async fn claim_operator_request(
        &self,
        pool: &ReservedPool,
        key_reference: &str,
        request_reference: &str,
    ) -> Result<OperatorRequestClaim, StatusError> {
        let client = pool.client().await?;
        let claimed = client
            .execute(
                &self.statements.claim_operator_request,
                &[&key_reference, &request_reference],
            )
            .await
            .map_err(|error| StatusError::database(&error))?;
        if claimed == 1 {
            return Ok(OperatorRequestClaim::Fresh);
        }
        let row = client
            .query_opt(&self.statements.read_operator_request, &[&key_reference])
            .await
            .map_err(|error| StatusError::database(&error))?;
        // A claim released between the insert and the read is a request
        // still settling.
        let Some(row) = row else {
            return Ok(OperatorRequestClaim::InProgress);
        };
        let recorded: String = row.get(0);
        let answer: Option<String> = row.get(1);
        Ok(if recorded != request_reference {
            OperatorRequestClaim::KeyReused
        } else {
            answer.map_or(
                OperatorRequestClaim::InProgress,
                OperatorRequestClaim::Replay,
            )
        })
    }

    /// Record the answer of the request that claimed `key_reference`.
    pub async fn complete_operator_request(
        &self,
        pool: &ReservedPool,
        key_reference: &str,
        answer: &str,
    ) -> Result<(), StatusError> {
        let client = pool.client().await?;
        let recorded = client
            .execute(
                &self.statements.complete_operator_request,
                &[&key_reference, &answer],
            )
            .await
            .map_err(|error| StatusError::database(&error))?;
        if recorded == 1 {
            Ok(())
        } else {
            Err(StatusError::InvalidInput(
                "the idempotency key holds no open claim",
            ))
        }
    }

    /// Release an unfinished claim of `key_reference`, so a repeat runs the
    /// change again.
    pub async fn release_operator_request(
        &self,
        pool: &ReservedPool,
        key_reference: &str,
    ) -> Result<(), StatusError> {
        pool.client()
            .await?
            .execute(&self.statements.release_operator_request, &[&key_reference])
            .await
            .map_err(|error| StatusError::database(&error))?;
        Ok(())
    }
}
