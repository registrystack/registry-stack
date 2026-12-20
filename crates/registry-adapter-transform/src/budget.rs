// SPDX-License-Identifier: Apache-2.0

use std::time::{Duration, Instant};

/// Only compiled field paths and aliases may be attached to a refusal.
/// No source keys, values, indices or exception text cross this boundary.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
#[error("{code} at {target}")]
pub struct Refusal {
    pub code: &'static str,
    pub target: String,
}

impl Refusal {
    pub(crate) fn new(code: &'static str, target: impl Into<String>) -> Self {
        Self {
            code,
            target: target.into(),
        }
    }

    #[cfg(any(test, feature = "runtime"))]
    pub(crate) fn exhausted() -> Self {
        Self::new("mapping.budget", "")
    }
}

pub const MAXIMUM_OPERATIONS: u64 = 100_000;
pub const MAXIMUM_DOCUMENT_BYTES: usize = 1_048_576;
pub const MAXIMUM_DURATION: Duration = Duration::from_secs(2);

/// One budget covers indexing, selection, projection and script evaluation.
/// A host may supply a shorter deadline or a smaller allowance.
#[derive(Debug)]
pub struct Budget {
    pub(crate) deadline: Instant,
    pub(crate) remaining: u64,
    pub(crate) bytes: usize,
}

impl Default for Budget {
    fn default() -> Self {
        Self {
            deadline: Instant::now() + MAXIMUM_DURATION,
            remaining: MAXIMUM_OPERATIONS,
            bytes: MAXIMUM_DOCUMENT_BYTES,
        }
    }
}

impl Budget {
    #[must_use]
    pub fn new(deadline: Instant, operations: u64, maximum_bytes: usize) -> Self {
        Self {
            deadline: deadline.min(Instant::now() + MAXIMUM_DURATION),
            remaining: operations.min(MAXIMUM_OPERATIONS),
            bytes: maximum_bytes.min(MAXIMUM_DOCUMENT_BYTES),
        }
    }

    /// Effective deadline, remaining operations and maximum bytes for one document.
    #[must_use]
    pub fn limits(&self) -> (Instant, u64, usize) {
        (self.deadline, self.remaining, self.bytes)
    }

    #[cfg(any(test, feature = "runtime"))]
    pub(crate) fn charge(&mut self, units: u64) -> Result<(), Refusal> {
        if Instant::now() >= self.deadline {
            return Err(Refusal::exhausted());
        }
        self.remaining = self
            .remaining
            .checked_sub(units)
            .ok_or_else(Refusal::exhausted)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_native_charge_draws_from_a_single_capped_allowance() {
        let mut budget = Budget::new(
            Instant::now() + Duration::from_secs(60),
            u64::MAX,
            usize::MAX,
        );
        let (deadline, operations, bytes) = budget.limits();
        assert!(deadline <= Instant::now() + Duration::from_secs(2));
        assert_eq!((operations, bytes), (100_000, 1_048_576));
        budget.charge(99_999).unwrap();
        budget.charge(1).unwrap();
        assert_eq!(budget.limits().1, 0);
        assert_eq!(budget.charge(1), Err(Refusal::exhausted()));
        assert_eq!(budget.limits().1, 0);
    }
}
