// SPDX-License-Identifier: Apache-2.0

//! The one clock every expiry in the service reads, so tests can move time
//! without sleeping.

use std::time::Instant;

use time::OffsetDateTime;

/// A source of monotonic and UTC wall-clock time.
pub trait Clock: Send + Sync + 'static {
    fn now(&self) -> Instant;

    /// The current UTC wall-clock time, with sub-second precision.
    fn wall_now(&self) -> OffsetDateTime;
}

/// The operating system's monotonic and wall clock.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> Instant {
        Instant::now()
    }

    fn wall_now(&self) -> OffsetDateTime {
        OffsetDateTime::now_utc()
    }
}

#[cfg(test)]
pub(crate) use manual::ManualClock;

#[cfg(test)]
mod manual {
    use std::sync::Mutex;
    use std::time::{Duration, Instant};

    use time::{OffsetDateTime, UtcOffset};

    use super::Clock;

    #[derive(Debug)]
    struct ManualState {
        elapsed: Duration,
        pending_advance: Duration,
        wall_base: OffsetDateTime,
    }

    /// A clock that moves only when a test advances it.
    #[derive(Debug)]
    pub(crate) struct ManualClock {
        start: Instant,
        state: Mutex<ManualState>,
    }

    impl ManualClock {
        pub(crate) fn new() -> Self {
            Self {
                start: Instant::now(),
                state: Mutex::new(ManualState {
                    elapsed: Duration::ZERO,
                    pending_advance: Duration::ZERO,
                    wall_base: OffsetDateTime::now_utc(),
                }),
            }
        }

        pub(crate) fn advance(&self, by: Duration) {
            self.state.lock().expect("clock lock").elapsed += by;
        }

        pub(crate) fn advance_after_next_read(&self, by: Duration) {
            self.state.lock().expect("clock lock").pending_advance = by;
        }

        pub(crate) fn set_wall_base(&self, base: OffsetDateTime) {
            self.state.lock().expect("clock lock").wall_base = base.to_offset(UtcOffset::UTC);
        }
    }

    impl Clock for ManualClock {
        fn now(&self) -> Instant {
            let mut state = self.state.lock().expect("clock lock");
            let read = self.start + state.elapsed;
            let advance = std::mem::take(&mut state.pending_advance);
            state.elapsed += advance;
            read
        }

        fn wall_now(&self) -> OffsetDateTime {
            let state = self.state.lock().expect("clock lock");
            state.wall_base + state.elapsed
        }
    }

    #[test]
    fn a_manual_clock_moves_only_when_advanced() {
        let clock = ManualClock::new();
        let first = clock.now();
        assert_eq!(clock.now(), first);
        clock.advance(Duration::from_secs(5));
        assert_eq!(clock.now() - first, Duration::from_secs(5));
    }

    #[test]
    fn a_manual_clock_wall_base_tracks_elapsed_without_moving_monotonic_time() {
        let clock = ManualClock::new();
        let start = clock.now();
        let base = OffsetDateTime::from_unix_timestamp_nanos(1_767_225_600_700_000_456)
            .expect("valid wall base");
        clock.set_wall_base(base);
        assert_eq!(clock.wall_now(), base);
        assert_eq!(clock.now(), start);

        let step_one = Duration::new(0, 400_000_123);
        clock.advance(step_one);
        assert_eq!(clock.wall_now(), base + step_one);
        assert_eq!(clock.now() - start, step_one);

        let corrected = OffsetDateTime::from_unix_timestamp_nanos(1_767_225_500_850_000_000)
            .expect("valid corrected wall base");
        clock.set_wall_base(corrected);
        assert_eq!(clock.now() - start, step_one);
        assert_eq!(clock.wall_now(), corrected + step_one);

        let step_two = Duration::from_millis(900);
        clock.advance(step_two);
        let total = step_one + step_two;
        let expected = corrected + total;
        assert_eq!(clock.now() - start, total);
        assert_eq!(clock.wall_now(), expected);
        let as_clock: &dyn Clock = &clock;
        assert_eq!(as_clock.wall_now(), expected);
    }

    #[test]
    fn a_manual_clock_wall_read_does_not_consume_advance_after_next_read() {
        let clock = ManualClock::new();
        let start = clock.now();
        let base = OffsetDateTime::from_unix_timestamp_nanos(1_767_225_600_700_000_000)
            .expect("valid wall base");
        clock.set_wall_base(base);

        let step = Duration::from_millis(500);
        clock.advance_after_next_read(step);
        assert_eq!(clock.wall_now(), base);
        assert_eq!(clock.wall_now(), base);

        assert_eq!(clock.now(), start);
        assert_eq!(clock.now() - start, step);
        assert_eq!(clock.wall_now(), base + step);
        assert_eq!(clock.now() - start, step);
    }
}

#[cfg(test)]
mod tests {
    use time::{Duration, OffsetDateTime, UtcOffset};

    use super::{Clock, SystemClock};

    #[test]
    fn system_clock_reads_fresh_utc_wall_time() {
        let direct = SystemClock.wall_now();
        let as_clock: &dyn Clock = &SystemClock;
        let dispatched = as_clock.wall_now();
        assert_eq!(direct.offset(), UtcOffset::UTC);
        assert_eq!(dispatched.offset(), UtcOffset::UTC);
        assert!((direct - OffsetDateTime::now_utc()).abs() < Duration::seconds(5));
        assert!((dispatched - OffsetDateTime::now_utc()).abs() < Duration::seconds(5));
    }
}
