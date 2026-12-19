//! What the ledger deletes on a schedule, and the observation retention
//! floor.
//!
//! Two tables hold rows that are only useful for a while: the observations,
//! which are keyed pseudonyms of people, and the idempotency claims of
//! operator requests. One retention pass deletes the rows of both that are
//! past their retention, in batches that each commit on their own.
//!
//! An observation must outlive every evaluation that read the source before
//! it. An evaluation from an extract can read it as late as the extract's
//! maximum age after its publication and then commit an allocation as late
//! as the signing transaction deadline after that, so the floor adds both; a
//! requirement with only HTTP sources has no extract age to add. An
//! allocation stores its source read rounded down to the hour, and a late
//! delivery is recognised as old against that hour, so the floor adds the
//! hour too.

use std::future::Future;
use std::time::Duration;

use thiserror::Error;

use super::apply::begin;
use super::database::CredentialStatus;
use super::error::StatusError;
use super::ledger::StatusLedger;
use super::pools::ReservedPool;

/// How long an operator request's idempotency claim answers a repeat.
pub const OPERATOR_REQUEST_RETENTION: Duration = Duration::from_secs(24 * 60 * 60);

/// The most rows one purge transaction deletes.
pub const PURGE_BATCH_ROWS: u32 = 1_000;

/// The time between two retention passes.
const RETENTION_PASS_INTERVAL: Duration = Duration::from_secs(60 * 60);

/// The rounding of an allocation's stored source read.
const SOURCE_READ_ROUNDING: Duration = Duration::from_secs(60 * 60);

/// The shortest observation retention a deployment may configure.
///
/// The largest `maximumExtractAgeSeconds` among the evaluation sources of
/// status-required requirements (zero with only HTTP sources), plus the
/// signing transaction deadline, plus the clock-skew allowance, plus the hour
/// an allocation rounds its source read down to.
#[must_use]
pub fn retention_floor(
    largest_maximum_extract_age: Duration,
    signing_deadline: Duration,
    clock_skew: Duration,
) -> Duration {
    largest_maximum_extract_age
        .saturating_add(signing_deadline)
        .saturating_add(clock_skew)
        .saturating_add(SOURCE_READ_ROUNDING)
}

/// A configured observation retention below its floor.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
#[error(
    "the observation retention of {configured_seconds} s is below its floor of {floor_seconds} s"
)]
pub struct RetentionBelowFloor {
    pub configured_seconds: u64,
    pub floor_seconds: u64,
}

/// Refuse a configured observation retention below the floor. A retention
/// equal to the floor is accepted.
pub fn check_observation_retention(
    configured: Duration,
    floor: Duration,
) -> Result<(), RetentionBelowFloor> {
    if configured < floor {
        return Err(RetentionBelowFloor {
            configured_seconds: configured.as_secs(),
            floor_seconds: floor.as_secs(),
        });
    }
    Ok(())
}

impl StatusLedger {
    /// Delete the idempotency claims of operator requests made longer ago
    /// than [`OPERATOR_REQUEST_RETENTION`], `batch` rows a transaction. A
    /// repeat of a request whose claim is gone runs as a new request.
    /// Returns how many were deleted.
    pub async fn purge_operator_requests(
        &self,
        pool: &ReservedPool,
        batch: u32,
    ) -> Result<u64, StatusError> {
        self.purge_in_batches(
            pool,
            &self.statements.purge_operator_requests,
            OPERATOR_REQUEST_RETENTION,
            batch,
        )
        .await
    }

    /// Run `statement` ($1 the retention in milliseconds, $2 the most rows to
    /// delete) in a transaction of its own until one deletes fewer than
    /// `batch` rows. Returns how many were deleted.
    pub(super) async fn purge_in_batches(
        &self,
        pool: &ReservedPool,
        statement: &str,
        retention: Duration,
        batch: u32,
    ) -> Result<u64, StatusError> {
        let (retention, batch) = purge_bounds(retention, batch)?;
        let mut purged = 0;
        loop {
            let mut client = pool.client().await?;
            let transaction = begin(&mut client).await?;
            let deleted = transaction
                .execute(statement, &[&retention, &batch])
                .await
                .map_err(|error| StatusError::database(&error))?;
            transaction
                .commit()
                .await
                .map_err(|error| StatusError::database(&error))?;
            purged += deleted;
            if deleted < batch.unsigned_abs() {
                return Ok(purged);
            }
        }
    }
}

/// A purge's retention in milliseconds and its batch size, as its statement
/// takes them: both positive.
pub(super) fn purge_bounds(retention: Duration, batch: u32) -> Result<(i64, i64), StatusError> {
    let retention = i64::try_from(retention.as_millis())
        .ok()
        .filter(|milliseconds| *milliseconds > 0)
        .ok_or(StatusError::InvalidInput(
            "the retention must be positive and representable",
        ))?;
    if batch == 0 {
        return Err(StatusError::InvalidInput(
            "a purge deletes at least one row a batch",
        ));
    }
    Ok((retention, i64::from(batch)))
}

impl CredentialStatus {
    /// Delete what is past its retention now, then again every hour, until
    /// `shutdown` completes. A failed pass is logged and the next one runs
    /// an hour later. A shutdown during a pass rolls its open batch back.
    pub async fn run_retention<F>(&self, observation_retention: Duration, shutdown: F)
    where
        F: Future<Output = ()>,
    {
        let passes = async {
            loop {
                match self.purge_expired(observation_retention).await {
                    Ok((observations, operator_requests)) => tracing::info!(
                        observations,
                        operator_requests,
                        "credential status retention pass complete"
                    ),
                    Err(error) => tracing::warn!(
                        error = %error,
                        "a credential status retention pass failed; it runs again in an hour"
                    ),
                }
                tokio::time::sleep(RETENTION_PASS_INTERVAL).await;
            }
        };
        tokio::select! {
            () = shutdown => {}
            () = passes => {}
        }
    }

    /// One retention pass: the observations and the operator request claims
    /// it deleted.
    async fn purge_expired(
        &self,
        observation_retention: Duration,
    ) -> Result<(u64, u64), StatusError> {
        let (ledger, pool) = (self.ledger(), self.reserved());
        let observations = ledger
            .purge_observations(pool, observation_retention, PURGE_BATCH_ROWS)
            .await?;
        let operator_requests = ledger
            .purge_operator_requests(pool, PURGE_BATCH_ROWS)
            .await?;
        Ok((observations, operator_requests))
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{check_observation_retention, retention_floor, RetentionBelowFloor};
    use crate::status::{DEFAULT_CLOCK_SKEW, DEFAULT_SIGNING_TRANSACTION_DEADLINE};

    const SIX_HOURS: Duration = Duration::from_secs(6 * 60 * 60);

    #[test]
    fn the_floor_adds_the_signing_deadline_skew_and_read_hour_to_the_largest_extract_age() {
        assert_eq!(
            retention_floor(
                SIX_HOURS,
                DEFAULT_SIGNING_TRANSACTION_DEADLINE,
                DEFAULT_CLOCK_SKEW,
            ),
            Duration::from_secs(6 * 60 * 60 + 20 + 10 * 60 + 60 * 60)
        );
    }

    #[test]
    fn http_only_sources_have_no_extract_age_to_add() {
        assert_eq!(
            retention_floor(
                Duration::ZERO,
                DEFAULT_SIGNING_TRANSACTION_DEADLINE,
                DEFAULT_CLOCK_SKEW,
            ),
            Duration::from_secs(20 + 10 * 60 + 60 * 60)
        );
    }

    #[test]
    fn an_extract_age_below_the_signing_deadline_still_counts_both() {
        assert_eq!(
            retention_floor(
                Duration::from_secs(5),
                DEFAULT_SIGNING_TRANSACTION_DEADLINE,
                DEFAULT_CLOCK_SKEW,
            ),
            Duration::from_secs(5 + 20 + 10 * 60 + 60 * 60)
        );
    }

    #[test]
    fn a_floor_that_would_overflow_saturates() {
        assert_eq!(
            retention_floor(Duration::MAX, Duration::ZERO, Duration::from_secs(1)),
            Duration::MAX
        );
        assert_eq!(
            retention_floor(Duration::from_secs(1), Duration::MAX, Duration::ZERO),
            Duration::MAX
        );
    }

    #[test]
    fn retention_below_the_floor_is_refused_and_at_the_floor_accepted() {
        let floor = retention_floor(
            SIX_HOURS,
            DEFAULT_SIGNING_TRANSACTION_DEADLINE,
            DEFAULT_CLOCK_SKEW,
        );
        assert_eq!(check_observation_retention(floor, floor), Ok(()));
        assert_eq!(
            check_observation_retention(floor + Duration::from_secs(1), floor),
            Ok(())
        );
        let refused = check_observation_retention(floor - Duration::from_secs(1), floor);
        assert_eq!(
            refused,
            Err(RetentionBelowFloor {
                configured_seconds: 25_819,
                floor_seconds: 25_820,
            })
        );
        assert_eq!(
            refused.unwrap_err().to_string(),
            "the observation retention of 25819 s is below its floor of 25820 s"
        );
        assert!(check_observation_retention(floor - Duration::from_millis(1), floor).is_err());
    }
}
