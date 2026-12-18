// SPDX-License-Identifier: Apache-2.0

//! Early warning that a destination drains slower than payload retention.
//!
//! Claim refuses a payload past `payload_expires_at`, and the expiry sweep
//! then erases it and records the delivery as expired. A destination that
//! falls behind therefore loses its oldest events without notice. Each claim
//! reads the claimed row's remaining payload headroom, and a claim whose
//! headroom is at most a quarter of that row's retention window raises one
//! value-free warning, at most once per [`WARNING_INTERVAL`] per worker.

use std::sync::Mutex;
use std::time::{Duration, Instant};

/// The least time between two warnings from one delivery service.
pub(super) const WARNING_INTERVAL: Duration = Duration::from_secs(300);

/// One claim's payload headroom, in whole seconds.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct PayloadHeadroom {
    /// Seconds left before `payload_expires_at`.
    pub(super) remaining_seconds: i64,
    /// Seconds between the event's capture and `payload_expires_at`.
    pub(super) retention_seconds: i64,
}

impl PayloadHeadroom {
    /// A quarter or less of the retention window is left.
    pub(super) const fn is_near_expiry(self) -> bool {
        self.retention_seconds > 0
            && self.remaining_seconds >= 0
            && self.remaining_seconds <= self.retention_seconds / 4
    }
}

/// What one emitted warning reports.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct BacklogWarning {
    /// The least headroom among the near-expiry claims this warning covers.
    pub(super) headroom: PayloadHeadroom,
    /// Near-expiry claims since the previous warning, this one included.
    pub(super) near_expiry_claims: u64,
}

#[derive(Default)]
struct State {
    last_warning: Option<Instant>,
    near_expiry_claims: u64,
    least: Option<PayloadHeadroom>,
}

/// The per-service rate limit for the backlog warning. A claim with ample
/// headroom never takes the lock.
#[derive(Default)]
pub(super) struct BacklogExpiryGuard {
    state: Mutex<State>,
}

impl BacklogExpiryGuard {
    /// Record one claim and return the warning to emit, if one is due.
    pub(super) fn observe(
        &self,
        headroom: PayloadHeadroom,
        now: Instant,
    ) -> Option<BacklogWarning> {
        if !headroom.is_near_expiry() {
            return None;
        }
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.near_expiry_claims = state.near_expiry_claims.saturating_add(1);
        let least = match state.least {
            Some(least) if least.remaining_seconds <= headroom.remaining_seconds => least,
            _ => headroom,
        };
        state.least = Some(least);
        if state
            .last_warning
            .is_some_and(|last| now.saturating_duration_since(last) < WARNING_INTERVAL)
        {
            return None;
        }
        let warning = BacklogWarning {
            headroom: least,
            near_expiry_claims: state.near_expiry_claims,
        };
        *state = State {
            last_warning: Some(now),
            ..State::default()
        };
        Some(warning)
    }

    /// Whether this guard has emitted a warning.
    #[cfg(test)]
    pub(super) fn has_warned(&self) -> bool {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .last_warning
            .is_some()
    }

    /// Record one claim and log the warning if one is due. The log carries
    /// counts and durations only: never an event, payload, or subject value.
    pub(super) fn check(&self, headroom: PayloadHeadroom) {
        if let Some(warning) = self.observe(headroom, Instant::now()) {
            tracing::warn!(
                error_code = "hooks.delivery.backlog_near_expiry",
                remaining_seconds = warning.headroom.remaining_seconds,
                retention_seconds = warning.headroom.retention_seconds,
                suppressed = warning.near_expiry_claims.saturating_sub(1),
                "a pending hook delivery has a quarter or less of its payload retention left; \
                 its destination is draining slower than retention and the oldest events \
                 will expire undelivered"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DAY: i64 = 86_400;

    fn headroom(remaining_seconds: i64) -> PayloadHeadroom {
        PayloadHeadroom {
            remaining_seconds,
            retention_seconds: 7 * DAY,
        }
    }

    #[test]
    fn only_a_quarter_or_less_of_retention_left_is_near_expiry() {
        assert!(!headroom(7 * DAY).is_near_expiry());
        assert!(!headroom(7 * DAY / 4 + 1).is_near_expiry());
        assert!(headroom(7 * DAY / 4).is_near_expiry());
        assert!(headroom(0).is_near_expiry());
        // A clock or data anomaly is never reported as a backlog.
        assert!(!headroom(-1).is_near_expiry());
        assert!(!PayloadHeadroom {
            remaining_seconds: 0,
            retention_seconds: 0,
        }
        .is_near_expiry());
    }

    #[test]
    fn ample_headroom_never_warns_or_counts() {
        let guard = BacklogExpiryGuard::default();
        let start = Instant::now();
        assert_eq!(guard.observe(headroom(6 * DAY), start), None);
        let warning = guard.observe(headroom(DAY), start).unwrap();
        assert_eq!(warning.near_expiry_claims, 1);
    }

    #[test]
    fn warnings_are_rate_limited_and_report_the_suppressed_claims_and_least_headroom() {
        let guard = BacklogExpiryGuard::default();
        let start = Instant::now();
        assert_eq!(
            guard.observe(headroom(DAY), start),
            Some(BacklogWarning {
                headroom: headroom(DAY),
                near_expiry_claims: 1,
            })
        );
        for (offset, remaining) in [(1, 3_600), (2, 7_200), (3, 600)] {
            assert_eq!(
                guard.observe(headroom(remaining), start + Duration::from_secs(offset)),
                None,
                "no second warning inside the interval"
            );
        }
        assert_eq!(
            guard.observe(headroom(DAY), start + WARNING_INTERVAL),
            Some(BacklogWarning {
                headroom: headroom(600),
                near_expiry_claims: 4,
            })
        );
        assert_eq!(
            guard.observe(
                headroom(DAY),
                start + WARNING_INTERVAL + Duration::from_secs(1)
            ),
            None
        );
    }
}
